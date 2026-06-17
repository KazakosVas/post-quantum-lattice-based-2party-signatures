"""DS2.Gen key generation.

This file implements the matrix generation and key-pair generation phases.
"""

import numpy as np

try:
    from .parameters import ProjectParameters
    from .polynomialrings import make_abar, matrix_vector_mul, mod_q, sample_small_poly, sample_uniform_poly
    from .random_oracles import h1_matrix_commitment, h2_public_share_commitment
except ImportError:
    from parameters import ProjectParameters
    from polynomialrings import make_abar, matrix_vector_mul, mod_q, sample_small_poly, sample_uniform_poly
    from random_oracles import h1_matrix_commitment, h2_public_share_commitment


class PublicKey:
    """pk = (A, t)."""

    def __init__(self, public_random_matrix, public_t):
        self.public_random_matrix = public_random_matrix  # A = sum of all matrix shares A_j.
        self.public_t = public_t  # t = sum of all public key shares t_j.


class PartyKeyShare:
    """Values owned by one party after key generation."""

    def __init__(self, party_id, secret_share, matrix_share, public_share, h1, h2):
        self.party_id = party_id  # j: party number.
        self.secret_share = secret_share  # s_j: private secret share.
        self.matrix_share = matrix_share  # A_j: matrix share opened during matrix generation.
        self.public_share = public_share  # t_j = Abar * s_j.
        self.h1_commitment = h1  # g_j = H1(A_j, j).
        self.h2_commitment = h2  # g'_j = H2(t_j, j).


class KeygenResult:
    """Return object for key generation."""

    def __init__(self, params, public_key, abar, party_shares):
        self.params = params  # Parameters used for this run.
        self.public_key = public_key  # Combined public key pk = (A, t).
        self.abar = abar  # Abar = [A | I].
        self.party_shares = party_shares  # One PartyKeyShare object per party.


def sample_matrix_share(params):
    """Matrix Generation step 1: sample A_j from R_q^(k x l).

    Input:
    - no protocol input, except the public parameters.

    Output:
    - matrix_share: one party's matrix share A_j.
    """

    rows = params.matrix_rows_k  # k.
    cols = params.matrix_cols_l  # l.
    degree = params.polynomial_degree  # N.
    q = params.modulus_q  # q.

    matrix_share = np.zeros((rows, cols, degree), dtype=np.int64)  # Output A_j.

    for row in range(rows):
        for col in range(cols):
            matrix_share[row, col] = sample_uniform_poly(degree, q)  # One random R_q element.

    return matrix_share


def sample_secret_share(params):
    """Key Pair Generation step 1: sample s_j from S_eta^(l+k)."""

    length = params.secret_vector_length  # l + k.
    degree = params.polynomial_degree  # N.
    eta = params.secret_infinity_norm_nu  # eta/nu.

    secret_share = np.zeros((length, degree), dtype=np.int64)  # s_j storage.

    for index in range(length):
        secret_share[index] = sample_small_poly(degree, eta)  # Coefficients in {-1, 0, 1}.

    return secret_share


def verify_h1_commitments(matrix_shares, h1_commitments, params):
    """Matrix Generation step 3a: check H1(A_j, j) == g_j."""

    for index in range(len(matrix_shares)):
        party_id = index + 1  # Paper uses parties numbered from 1.
        expected = h1_matrix_commitment(
            matrix_shares[index],
            party_id,
            params.random_oracle_l1_bits,
        )  # Recompute H1(A_j, j).

        if expected != h1_commitments[index]:
            raise ValueError("ABORT: invalid H1 matrix commitment")


def verify_h2_commitments(public_shares, h2_commitments, params):
    """Key Pair Generation step 3a: check H2(t_j, j) == g'_j."""

    for index in range(len(public_shares)):
        party_id = index + 1  # Paper uses parties numbered from 1.
        expected = h2_public_share_commitment(
            public_shares[index],
            party_id,
            params.random_oracle_l2_bits,
        )  # Recompute H2(t_j, j).

        if expected != h2_commitments[index]:
            raise ValueError("ABORT: invalid H2 public-key commitment")


def matrix_generation(params):
    """Protocol DS2.Gen: Matrix Generation."""

    matrix_shares = []  # A_1, ..., A_n.
    h1_commitments = []  # g_1, ..., g_n.

    # Step 1: each party samples A_j and sends g_j = H1(A_j, j).
    for party_id in range(1, params.party_count + 1):
        matrix_share = sample_matrix_share(params)  # A_j <- R_q^(k x l).
        h1 = h1_matrix_commitment(
            matrix_share,
            party_id,
            params.random_oracle_l1_bits,
        )  # g_j <- H1(A_j, j).

        matrix_shares.append(matrix_share)  # Store A_j.
        h1_commitments.append(h1)  # Store g_j.

    # Step 2 is the "send A_j" phase. In this mock, the values are already local.

    # Step 3a: abort if any opened A_j does not match its H1 commitment.
    verify_h1_commitments(matrix_shares, h1_commitments, params)

    # Step 3b: set A = sum_j A_j.
    public_random_matrix = mod_q(np.sum(matrix_shares, axis=0), params.modulus_q)

    # Step 3b: set Abar = [A | I].
    abar = make_abar(
        public_random_matrix,
        params.matrix_rows_k,
        params.matrix_cols_l,
        params.polynomial_degree,
        params.modulus_q,
    )

    return matrix_shares, h1_commitments, public_random_matrix, abar


def key_pair_generation(params, abar):
    """Protocol DS2.Gen: Key Pair Generation."""

    secret_shares = []  # s_1, ..., s_n.
    public_shares = []  # t_1, ..., t_n.
    h2_commitments = []  # g'_1, ..., g'_n.

    # Step 1: each party samples s_j, computes t_j, and sends g'_j = H2(t_j, j).
    for party_id in range(1, params.party_count + 1):
        secret_share = sample_secret_share(params)  # s_j <- S_eta^(l+k).
        public_share = matrix_vector_mul(
            abar,
            secret_share,
            params.modulus_q,
        )  # t_j = Abar * s_j.
        h2 = h2_public_share_commitment(
            public_share,
            party_id,
            params.random_oracle_l2_bits,
        )  # g'_j <- H2(t_j, j).

        secret_shares.append(secret_share)  # Store s_j.
        public_shares.append(public_share)  # Store t_j.
        h2_commitments.append(h2)  # Store g'_j.

    # Step 2 is the "send t_j" phase. In this mock, the values are already local.

    # Step 3a: abort if any opened t_j does not match its H2 commitment.
    verify_h2_commitments(public_shares, h2_commitments, params)

    # Step 3b: set t = sum_j t_j.
    public_t = mod_q(np.sum(public_shares, axis=0), params.modulus_q)

    return secret_shares, public_shares, h2_commitments, public_t


def ds2_keygen(params=None):
    """Run DS2.Gen key generation."""

    if params is None:
        params = ProjectParameters()  # Load the assignment parameters.

    matrix_shares, h1_commitments, public_random_matrix, abar = matrix_generation(params)
    secret_shares, public_shares, h2_commitments, public_t = key_pair_generation(params, abar)

    party_outputs = []  # Local output for each simulated party.

    for index in range(params.party_count):
        party_id = index + 1  # Paper party index j.
        party_output = PartyKeyShare(
            party_id,
            secret_shares[index],
            matrix_shares[index],
            public_shares[index],
            h1_commitments[index],
            h2_commitments[index],
        )  # P_j obtains its secret share and the common public key.
        party_outputs.append(party_output)

    public_key = PublicKey(public_random_matrix, public_t)  # pk = (A, t).

    return KeygenResult(params, public_key, abar, party_outputs)
