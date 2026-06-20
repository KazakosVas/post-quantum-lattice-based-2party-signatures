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


def run_one_signature(message):
    """Run one signing session and return timing, communication counters, and CPB metric.
    
    CPB is calculated using actual process CPU time (including both threads),
    not wall-clock time, for accurate cycle counting.
    """

    params = ProjectParameters()  # Load the assignment parameters.
    keygen_result = ds2_keygen(params=params)  # Generate vk and both secret shares.
    session = SigningSession(params.party_count, message=message, run_sign=True)  # One signing run.
    party_threads = create_party_threads(keygen_result, session)  # Local P1 and P2 threads.

    # Measure wall-clock time for performance reporting
    start_wall_time = time.perf_counter()
    
    # Measure CPU time (user + system) - includes both threads
    if psutil is not None:
        process = psutil.Process(os.getpid())
        start_cpu_time = process.cpu_times().user + process.cpu_times().system
    else:
        start_cpu_time = os.times().user + os.times().system

    with contextlib.redirect_stdout(io.StringIO()):
        # Suppress the detailed per-party protocol logs during benchmarking.
        for party_thread in party_threads:
            party_thread.start()  # Start the local party.

        for party_thread in party_threads:
            party_thread.join()  # Wait until the party has produced its signature.
            if party_thread.error is not None:
                raise party_thread.error

    elapsed_wall_time = time.perf_counter() - start_wall_time
    
    if psutil is not None:
        elapsed_cpu_time = (process.cpu_times().user + process.cpu_times().system) - start_cpu_time
    else:
        elapsed_cpu_time = (os.times().user + os.times().system) - start_cpu_time
    
    communication = session.communication_summary()  # Message counters from the mock network.

    # Calculate CPB (Cycles Per Byte) using actual CPU time, not wall-clock time
    if psutil is not None:
        try:
            cpu_freq_hz = psutil.cpu_freq().current * 1e6  # Convert MHz to Hz
        except (AttributeError, TypeError):
            cpu_freq_hz = 2.4e9  # Default to 2.4 GHz if unavailable
    else:
        cpu_freq_hz = 2.4e9  # Default to 2.4 GHz if psutil not available
    
    cycles = elapsed_cpu_time * cpu_freq_hz
    cpb = cycles / len(message) if len(message) > 0 else 0

    return elapsed_wall_time, communication, cpb


def run_case_benchmark(label, message, runs):
    """Run benchmark and return results as a list of dictionaries."""
    
    results = []
    message_size = len(message)
    
    for run_number in range(1, runs + 1):
        runtime, communication, cpb = run_one_signature(message)
        results.append({
            "message_label": label,
            "message_size_bytes": message_size,
            "run_number": run_number,
            "runtime_seconds": runtime,
            "messages_sent": communication["messages_sent"],
            "messages_by_label": json.dumps(communication["messages_by_label"]),
            "cpb": cpb,
        })
    
    return results


def save_results_to_csv(all_results, filename="benchmark_results.csv"):
    """Save all benchmark results to a CSV file."""
    
    if not all_results:
        print(f"No results to save.")
        return
    
    fieldnames = ["message_label", "message_size_bytes", "run_number", 
                  "runtime_seconds", "messages_sent", "messages_by_label", "cpb"]
    
    with open(filename, "w", newline="") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_results)
    
    print(f"Results saved to {filename}")


def print_case_summary(label, message, results):
    """Print summary for one message benchmark case."""

    print(f"{label} message ({len(message)} bytes)")  # Identify the benchmark case.
    print(
        "  Each run signs this one message once. "
        "The time is the signing runtime, messages is the total communication, "
        "and CPB is cycles per byte of the message."
    )

    runtimes = []
    message_counts = []
    cpb_values = []

    for result in results:
        runtimes.append(result["runtime_seconds"])
        message_counts.append(result["messages_sent"])
        cpb_values.append(result["cpb"])
        messages_by_label = json.loads(result["messages_by_label"])

        print(
            f"  run {result['run_number']}: "
            f"{result['runtime_seconds']:.3f}s, "
            f"{result['messages_sent']} messages, "
            f"CPB: {result['cpb']:.2f}, "
            f"{messages_by_label}"
        )

    print(
        f"  average: "
        f"{statistics.mean(runtimes):.3f}s, "
        f"{statistics.mean(message_counts):.1f} messages, "
        f"CPB: {statistics.mean(cpb_values):.2f}"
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
