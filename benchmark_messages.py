"""Measure signing runtime for small and large messages."""

import contextlib
import io
import statistics
import time

from distributed_pq_signatures import (
    ProjectParameters,
    SigningSession,
    create_party_threads,
    ds2_keygen,
)


def run_one_signature(message):
    """Run one signing session and return timing plus communication counters."""

    params = ProjectParameters()  # Load the assignment parameters.
    keygen_result = ds2_keygen(params=params)  # Generate vk and both secret shares.
    session = SigningSession(params.party_count, message=message, run_sign=True)  # One signing run.
    party_threads = create_party_threads(keygen_result, session)  # Local P1 and P2 threads.

    start_time = time.perf_counter()  # Start measuring only the signing session.

    with contextlib.redirect_stdout(io.StringIO()):
        # Suppress the detailed per-party protocol logs during benchmarking.
        for party_thread in party_threads:
            party_thread.start()  # Start the local party.

        for party_thread in party_threads:
            party_thread.join()  # Wait until the party has produced its signature.
            if party_thread.error is not None:
                raise party_thread.error

    elapsed_seconds = time.perf_counter() - start_time  # Runtime for this signature.
    communication = session.communication_summary()  # Message counters from the mock network.

    return elapsed_seconds, communication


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

    for run_number in range(1, runs + 1):
        runtime, communication = run_one_signature(message)  # Run one complete signature.
        runtimes.append(runtime)
        message_counts.append(communication["messages_sent"])

        print(
            f"  run {run_number}: "
            f"{runtime:.3f}s, "
            f"{communication['messages_sent']} messages, "
            f"{communication['messages_by_label']}"
        )

    print(
        f"  average: "
        f"{statistics.mean(runtimes):.3f}s, "
        f"{statistics.mean(message_counts):.1f} messages"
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
