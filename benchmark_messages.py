"""Measure signing runtime for small and large messages."""

import contextlib
import csv
import io
import json
import os
import statistics
import time

try:
    import psutil
except ImportError:
    psutil = None

from distributed_pq_signatures import (
    ProjectParameters,
    SigningSession,
    create_party_threads,
    ds2_keygen,
)
from distributed_pq_signatures.verification import verify


def get_cpu_frequency():
    """Get CPU frequency in Hz."""
    if psutil is not None:
        try:
            return psutil.cpu_freq().current * 1e6  # Convert MHz to Hz
        except (AttributeError, TypeError):
            return 2.4e9  # Default to 2.4 GHz if unavailable
    else:
        return 2.4e9  # Default to 2.4 GHz if psutil not available


def measure_cpu_time():
    """Get current CPU time in seconds."""
    if psutil is not None:
        process = psutil.Process(os.getpid())
        return process.cpu_times().user + process.cpu_times().system
    else:
        return os.times().user + os.times().system


def calculate_cpb(elapsed_cpu_time, message_length):
    """Calculate CPB from CPU time and message length."""
    if message_length == 0:
        return 0
    cpu_freq_hz = get_cpu_frequency()
    cycles = elapsed_cpu_time * cpu_freq_hz
    return cycles / message_length


def run_one_signature(message):
    """Run one signing session and return timing, communication, CPB, signature and keys.
    
    CPB is calculated using actual process CPU time (including both threads),
    not wall-clock time, for accurate cycle counting.
    """

    params = ProjectParameters()  # Load the assignment parameters.
    keygen_result = ds2_keygen(params=params)  # Generate vk and both secret shares.
    session = SigningSession(params.party_count, message=message, run_sign=True)  # One signing run.
    party_threads = create_party_threads(keygen_result, session)  # Local P1 and P2 threads.

    # Measure wall-clock time for performance reporting
    start_wall_time = time.perf_counter()
    start_cpu_time = measure_cpu_time()

    with contextlib.redirect_stdout(io.StringIO()):
        # Suppress the detailed per-party protocol logs during benchmarking.
        for party_thread in party_threads:
            party_thread.start()  # Start the local party.

        for party_thread in party_threads:
            party_thread.join()  # Wait until the party has produced its signature.
            if party_thread.error is not None:
                raise party_thread.error

    elapsed_wall_time = time.perf_counter() - start_wall_time
    elapsed_cpu_time = measure_cpu_time() - start_cpu_time
    
    communication = session.communication_summary()  # Message counters from the mock network.
    cpb = calculate_cpb(elapsed_cpu_time, len(message))
    signature = party_threads[0].signature # Get the final signature
    
    return elapsed_wall_time, communication, cpb, signature, keygen_result.public_key, params


def run_one_verification(message, signature, vk, params):
    """Run one verification and return timing and CPB metric."""
    
    start_wall_time = time.perf_counter()
    start_cpu_time = measure_cpu_time()
    
    # Run verification
    result = verify(message, signature, vk, params)
    
    elapsed_wall_time = time.perf_counter() - start_wall_time
    elapsed_cpu_time = measure_cpu_time() - start_cpu_time
    
    cpb = calculate_cpb(elapsed_cpu_time, len(message))
    
    return elapsed_wall_time, cpb, result


def run_case_benchmark(label, message, runs):
    """Run benchmark and return results as a list of dictionaries."""
    
    results = []
    message_size = len(message)
    
    for run_number in range(1, runs + 1):
        sign_runtime, communication, sign_cpb, signature, vk, params = run_one_signature(message)
        verify_runtime, verify_cpb, verify_result = run_one_verification(message, signature, vk, params)
        
        result_dict = {
            "message_label": label,
            "message_size_bytes": message_size,
            "run_number": run_number,
            "sign_runtime_seconds": sign_runtime,
            "sign_cpb": sign_cpb,
            "messages_sent": communication["messages_sent"],
            "verify_runtime_seconds": verify_runtime,
            "verify_cpb": verify_cpb,
            "verify_result": verify_result,
        }
        
        # Flatten messages_by_label to separate columns
        for label_name, count in communication["messages_by_label"].items():
            result_dict[f"msg_{label_name}"] = count
        
        results.append(result_dict)
    
    return results


def save_results_to_csv(all_results, filename="benchmark_results.csv"):
    """Save all benchmark results to a CSV file."""
    
    if not all_results:
        print(f"No results to save.")
        return
    
    # Base fieldnames
    base_fieldnames = ["message_label", "message_size_bytes", "run_number", 
                       "sign_runtime_seconds", "sign_cpb", "messages_sent",
                       "verify_runtime_seconds", "verify_cpb", "verify_result"]
    
    # Discover communication message labels from results
    comm_labels = set()
    for result in all_results:
        for key in result.keys():
            if key.startswith("msg_"):
                comm_labels.add(key)
    
    # Sort for consistent column order
    comm_labels = sorted(list(comm_labels))
    
    # Combine all fieldnames
    fieldnames = base_fieldnames[:6] + comm_labels + base_fieldnames[6:]
    
    with open(filename, "w", newline="") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames, restval=0)
        writer.writeheader()
        writer.writerows(all_results)
    
    print(f"Results saved to {filename}")


def print_case_summary(label, message, results):
    """Print summary for one message benchmark case."""

    print(f"{label} message ({len(message)} bytes)")  # Identify the benchmark case.
    print(
        "  Signing and verification benchmarks with timing and CPB metrics.\n"
    )

    sign_runtimes = []
    sign_cpb_values = []
    verify_runtimes = []
    verify_cpb_values = []
    message_counts = []

    for result in results:
        sign_runtimes.append(result["sign_runtime_seconds"])
        sign_cpb_values.append(result["sign_cpb"])
        verify_runtimes.append(result["verify_runtime_seconds"])
        verify_cpb_values.append(result["verify_cpb"])
        message_counts.append(result["messages_sent"])

        print(
            f"  run {result['run_number']}: "
            f"Sign {result['sign_runtime_seconds']:.3f}s (CPB: {result['sign_cpb']:.2f}), "
            f"Verify {result['verify_runtime_seconds']:.3f}s (CPB: {result['verify_cpb']:.2f}), "
            f"Result: {result['verify_result']}"
        )

    print(
        f"  average sign: {statistics.mean(sign_runtimes):.3f}s, CPB: {statistics.mean(sign_cpb_values):.2f}"
    )
    print(
        f"  average verify: {statistics.mean(verify_runtimes):.3f}s, CPB: {statistics.mean(verify_cpb_values):.2f}"
    )
    print()


def main():
    """Benchmark a tiny message and a large message."""

    small_message = b"hello"  # Small example message.
    big_message = b"A" * (1024 * 1024)  # 1 MiB message.

    all_results = []
    
    small_results = run_case_benchmark("Small", small_message, runs=10)
    all_results.extend(small_results)
    print_case_summary("Small", small_message, small_results)
    
    big_results = run_case_benchmark("Big", big_message, runs=10)
    all_results.extend(big_results)
    print_case_summary("Big", big_message, big_results)
    
    save_results_to_csv(all_results)


if __name__ == "__main__":
    main()
