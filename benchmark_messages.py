"""Measure signing runtime for small and large messages."""

import contextlib
import io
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


def print_case_summary(label, message, runs):
    """Run and print three measurements for one message."""

    print(f"{label} message ({len(message)} bytes)")  # Identify the benchmark case.
    print(
        "  Each run signs this one message once. "
        "The time is the signing runtime, messages is the total communication, "
        "and the dictionary shows how many messages were sent in each protocol step."
    )

    runtimes = []  # Runtime for each run.
    message_counts = []  # Point-to-point message count for each run.
    cpb_values = []  # CPB (Cycles Per Byte) for each run.

    for run_number in range(1, runs + 1):
        runtime, communication, cpb = run_one_signature(message)  # Run one complete signature.
        runtimes.append(runtime)
        message_counts.append(communication["messages_sent"])
        cpb_values.append(cpb)

        print(
            f"  run {run_number}: "
            f"{runtime:.3f}s, "
            f"{communication['messages_sent']} messages, "
            f"CPB: {cpb:.2f}, "
            f"{communication['messages_by_label']}"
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

    print_case_summary("Small", small_message, runs=3)  # Three small-message runs.
    print_case_summary("Big", big_message, runs=3)  # Three big-message runs.


if __name__ == "__main__":
    main()
