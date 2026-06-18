"""Run key generation and start party threads."""
import sys
from distributed_pq_signatures import ProjectParameters, SigningSession, create_party_threads, ds2_keygen


def main(debug=False, help=False) -> None:
    """Run key generation and thread startup."""

    if help:
        print("Run with --debug flag to enable debugging information")
        return

    params = ProjectParameters()
    keygen_result = ds2_keygen(params=params)

    print("DS2.Gen key generation completed")
    print(f"parties: {params.party_count}")
    print(f"A shape: {keygen_result.public_key.public_random_matrix.shape}")
    print(f"Abar shape: {keygen_result.abar.shape}")
    print(f"t shape: {keygen_result.public_key.public_t.shape}")

    session = SigningSession(params.party_count, message=b"example message", run_sign=True, run_verify=True)
    party_threads = create_party_threads(keygen_result, session, debug=debug)

    for party_thread in party_threads:
        print(
            f"{party_thread.name} initial knowledge: "
            f"s_j={party_thread.secret_share.shape}, "
            f"t_j={party_thread.public_share.shape}"
        )

    for party_thread in party_threads:
        party_thread.start()

    for party_thread in party_threads:
        party_thread.join()
        if party_thread.error is not None:
            raise party_thread.error

    print("party threads started and synchronized")


if __name__ == "__main__":
    debug = "--debug" in sys.argv
    help = "--help" in sys.argv
    main(debug=debug, help=help)
