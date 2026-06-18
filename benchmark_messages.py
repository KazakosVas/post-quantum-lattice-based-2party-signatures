"""Measure signing runtime for small and large messages."""

import contextlib
import io
import statistics
import time

from distributed_pq_signatures import ProjectParameters, SigningSession, create_party_threads, ds2_keygen


def run_one_signature(message):
    """Run one signing session and return timing plus communication counters."""

    params = ProjectParameters()
    keygen_result = ds2_keygen(params=params)
    session = SigningSession(params.party_count, message=message, run_sign=True)
    party_threads = create_party_threads(keygen_result, session)

    start_time = time.perf_counter()

    with contextlib.redirect_stdout(io.StringIO()):
        for party_thread in party_threads:
            party_thread.start()

        for party_thread in party_threads:
            party_thread.join()
            if party_thread.error is not None:
                raise party_thread.error

    elapsed_seconds = time.perf_counter() - start_time
    communication = session.communication_summary()

    return elapsed_seconds, communication


def print_case_summary(label, message, runs):
    """Run and print three measurements for one message."""

    print(f"{label} message ({len(message)} bytes)")

    runtimes = []
    message_counts = []

    for run_number in range(1, runs + 1):
        runtime, communication = run_one_signature(message)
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

    small_message = b"hello"
    big_message = b"A" * (1024 * 1024)

    print_case_summary("Small", small_message, runs=3)
    print_case_summary("Big", big_message, runs=3)


if __name__ == "__main__":
    main()
