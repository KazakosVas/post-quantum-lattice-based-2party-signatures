import numpy as np
import secrets
import sys
import os

# Add parent directory to path so we can import distributed_pq_signatures
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from distributed_pq_signatures.keygen import ds2_keygen
from distributed_pq_signatures.parameters import ProjectParameters
from distributed_pq_signatures.party import SigningSession, create_party_threads
from distributed_pq_signatures.polynomialrings import centered_mod_q
from distributed_pq_signatures.verification import verify

    
# -----------------------------------------------------------------------------


def create_random_message(min_length=10, max_length=100):
    """Generate random bytes of varying length."""
    length = secrets.randbelow(max_length - min_length + 1) + min_length
    return secrets.token_bytes(length)

def run_signing_session(params, message=b"hello threshold signatures", debug=False):
    """Runs one full DS3.Gen + DS3.Sign session and returns the party threads."""

    keygen_result = ds2_keygen(params)

    session = SigningSession(
        party_count=params.party_count,
        message=message,
        run_sign=True,
    )

    party_threads = create_party_threads(keygen_result, session, debug=debug)

    for thread in party_threads:
        thread.start()

    for thread in party_threads:
        thread.join(timeout=30)

    return party_threads, keygen_result


def check_no_errors(party_threads):
    """Fails loudly if any party thread raised inside sign()."""
    for thread in party_threads:
        if thread.error is not None:
            raise AssertionError(f"{thread.name} raised an error: {thread.error!r}") from thread.error
        if thread.is_alive():
            raise AssertionError(f"{thread.name} did not finish (timed out / deadlocked)")


def check_signatures_present(party_threads):
    """Every party should have produced a (com, z, r) tuple."""
    for thread in party_threads:
        assert thread.signature is not None, f"{thread.name} produced no signature_share"
        com, z, r = thread.signature
        assert com is not None, f"{thread.name}: com is None"
        assert z is not None, f"{thread.name}: z is None"
        assert r is not None, f"{thread.name}: r is None"


def check_signatures_agree(party_threads):
    """All parties should agree on the same final (com, z, r) — it's the combined output."""
    first_com, first_z, first_r = party_threads[0].signature

    for thread in party_threads[1:]:
        com, z, r = thread.signature
        assert np.array_equal(com, first_com), f"{thread.name} com differs from {party_threads[0].name}"
        assert np.array_equal(z, first_z), f"{thread.name} z differs from {party_threads[0].name}"
        assert np.array_equal(r, first_r), f"{thread.name} r differs from {party_threads[0].name}"


def check_norm_bound(party_threads, params):
    """Sanity check: combined z should respect the combined bound Bn (loose check)."""
    _, z, _ = party_threads[0].signature
    z_centered = centered_mod_q(z, params.modulus_q)
    norm_z = np.sqrt(np.sum(z_centered.astype(float) ** 2))
    Bn = params.combined_l2_bound_Bn
    print(f"||z||_2 = {norm_z:.2f}, combined bound Bn = {Bn:.2f}")
    assert norm_z <= Bn, "Combined signature norm exceeds the combined bound Bn"

def check_signing_and_verification(params, iterations=100, debug=False):

    for test_nr in range(iterations):
        msg = create_random_message()
        party_threads, keygen_result = run_signing_session(params, message=msg, debug=debug)

        # Unpack the first party's signature
        first_com, first_z, first_r = party_threads[0].signature
        
        # Compare all parties against the first party
        for party_thread in party_threads[1:]:
            com, z, r = party_thread.signature
            assert np.array_equal(com, first_com), f"Party {party_thread.name} com differs"
            assert np.array_equal(z, first_z), f"Party {party_thread.name} z differs"
            assert np.array_equal(r, first_r), f"Party {party_thread.name} r differs"

        #check that a signature verification returns True for that message
        verification_result = verify(message=msg, signature=party_threads[0].signature, pk=keygen_result.public_key, params=params)
        assert verification_result, "Verification failed"
        print(f"Iteration {test_nr} passed.")

def check_incorrect_signatures(params, iterations=100, debug=False):

    for test_nr in range(iterations):
        msg = create_random_message()
        party_threads, keygen_result = run_signing_session(params, message=msg, debug=debug)

        signature = party_threads[0].signature

        new_msg = create_random_message()
        while new_msg == msg:
            print("New message is the same as the first one, creating a new message to compare against ...")
            new_msg = create_random_message()

        verification_result = verify(message=new_msg, signature=signature, pk=keygen_result.public_key, params=params)
        assert not verification_result, "Verification accepted incorrect signature"
        print(f"Iteration {test_nr} passed.")


def main(debug=False, help=False):
    if help:
        print("Run with --debug flag to enable debugging information")
        return

    params = ProjectParameters()
    print(f"Running with party_count={params.party_count}")

    party_threads, keygen_result = run_signing_session(params, debug=debug)

    check_no_errors(party_threads)
    print("OK: no party raised an exception")

    check_signatures_present(party_threads)
    print("OK: every party produced (com, z, r)")

    check_signatures_agree(party_threads)
    print("OK: all parties agree on the same (com, z, r)")

    check_norm_bound(party_threads, params)
    print("OK: norm bound check passed")

    print("Checking signing and verification ....")
    check_signing_and_verification(iterations=10, params=params, debug=debug)
    print("OK: Signign and verification passed")

    print("Checking incorrect signature detection ....")
    check_incorrect_signatures(iterations=10, params=params, debug=debug)
    print("OK: Checking incorrect signatures")


    print("\nAll checks passed.")


if __name__ == "__main__":
    debug = "--debug" in sys.argv
    help = "--help" in sys.argv
    main(debug=debug, help=help)
