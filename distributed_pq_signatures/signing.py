"""Signing functions for DS3."""

import hashlib
import numpy as np
import secrets
import math

from .keygen import PublicKey
from .polynomialrings import matrix_vector_mul, mod_q, sample_discrete_gaussian_poly, scalar_vector_mul

def H4(com_n: np.array) -> bytes:
    """
    H4: Hashes the commitment to a 256-bit string.
    """
    
    # Serialize the matrices into bytes
    com_bytes = com_n.tobytes()
    
    # Hash using SHA-256 to get exactly 256 bits (32 bytes) [cite: 38]
    return hashlib.sha256(com_bytes).digest()


def H0(com_n: np.array, mu: bytes, pk: PublicKey, params) -> np.ndarray:
    """
    H0: Derives the challenge polynomial 'c' from the commitment, message, and public key.
    Returns an Nx1 vector with exactly kappa non-zero elements (+1 or -1).
    """

    pk_bytes = pk.public_random_matrix.tobytes() + pk.public_t.tobytes()
    
    # 1. Serialize the inputs to create a seed
    seed = com_n.tobytes() + mu.encode('utf-8') + pk_bytes
    
    # 2. Setup SHAKE-256 to generate deterministic randomness
    shake = hashlib.shake_256()
    shake.update(seed)
    
    # 3. Generate a massive chunk of random bytes upfront.
    # We need ~68 bytes on average to find 60 unique indices (Coupon Collector's problem),
    # plus exactly 60 bytes for the signs. 1024 bytes is statistically massive overkill.
    stream = shake.digest(1024)
    stream_idx = 0  # This is our cursor moving through the stream
    
    c = np.zeros(params.polynomial_degree, dtype=np.int64)
    
    # 4. Rejection Sampling for Indices
    chosen_indices = set()
    while len(chosen_indices) < params.challenge_weight_kappa:
        # Read the byte at the current cursor, then move the cursor forward
        rand_byte = stream[stream_idx]
        stream_idx += 1
        
        # Add to set (duplicates are automatically ignored)
        chosen_indices.add(rand_byte)
        
    # 5. Determine the Signs
    # We continue using the stream exactly where the last loop left off!
    for idx in chosen_indices:
        # Get a fresh byte for the sign, then move the cursor forward
        sign_byte = stream[stream_idx]
        stream_idx += 1
        
        # Check the lowest bit
        sign = 1 if (sign_byte & 1) else -1
        
        # Place it in the column vector
        c[idx] = sign % params.modulus_q
        
    return c

def center_mod_q(x: np.ndarray, q: int) -> np.ndarray:
    """
    Centers coefficients around 0 in the range [-q//2, q//2].
    This is required to properly calculate the L2 norm of ring elements.
    """
    # Shift values greater than q//2 into the negative range
    return np.where(x > q // 2, x - q, x)

def rejection_sampling(z_n: np.ndarray, y_n: np.ndarray, params) -> bool:
    """
    Implements Step 3.e: Gaussian Rejection Sampling.
    Returns True if accepted (send z_n), False if rejected (send RESTART).
    """
    # 1. Center the polynomials to properly calculate their norms
    z_centered = center_mod_q(z_n, params.modulus_q)
    y_centered = center_mod_q(y_n, params.modulus_q)
    
    # 2. Calculate the squared L2 norms (sum of squared coefficients)
    # Using np.sum and astype(float) to prevent integer overflow
    norm_z_sq = np.sum(z_centered.astype(float)**2)
    norm_y_sq = np.sum(y_centered.astype(float)**2)
    
    # 3. Compute the exponential part of the ratio
    # P = (1/M) * exp( (||y||^2 - ||z||^2) / (2 * sigma^2) )
    exponent = (norm_y_sq - norm_z_sq) / (2.0 * (params.gaussian_sigma ** 2))
    
    # Prevent math overflow in case exponent gets too large
    if exponent > 500:
        acceptance_ratio = 1.0
    else:
        acceptance_ratio = (1.0 / params.expected_restarts_M) * math.exp(exponent)
        
    # 4. Cap the probability at 1.0
    p_accept = min(1.0, acceptance_ratio)
    
    # 5. Make the probabilistic decision securely
    # Generate a secure random float uniformly in [0.0, 1.0)
    u = secrets.randbelow(10**9) / (10**9)
    
    if u < p_accept:
        return True   # Accept: Proceed to broadcast (z_n, r_n)
    else:
        return False  # Reject: Broadcast RESTART
    
    
def sign(party, message, session, params):
    """DS3.Sign_j for one party."""


    #3. 

    com_dict = {}
    abort = False

    ###### - from 1 - 2 #########
    y_n = np.zeros((party.params.secret_vector_length, party.params.polynomial_degree), dtype=np.int64)
    for i in range(party.params.secret_vector_length):
        y_n[i] = sample_discrete_gaussian_poly(party.params.polynomial_degree, party.params.gaussian_sigma)

    # com - tuple of matrices: m by m' and k by m'
    m = 2
    m_prime = 2*m

    np.random.seed(42)  # For reproducibility

    com1 = np.array([
        [np.random.randint(0, params.modulus_q, params.polynomial_degree) for _ in range(m_prime)]
        for _ in range(params.matrix_rows_k + m)
    ])

    com2 = np.array([
        [np.random.randint(0, params.modulus_q, params.polynomial_degree) for _ in range(m_prime)]
        for _ in range(params.matrix_rows_k + m)
    ])

    # Create the com tuple
    h2 = H4(com2)
    h1 = H4(com1)

    com_dict[h1] = com1
    com_dict[h2] = com2

    ###### - end from 1 - 2 #########

    #3.a + 3.b
    final_com = np.zeros_like(com1)
    for hash in com_dict:
        if hash != H4(com_dict[hash]):
            abort = True
        final_com = final_com + com_dict[hash]

    #TODO: send out abort - do an exception

    #3.c
    c = H0(final_com, message, party.public_key, params)


    #3.d
    z = scalar_vector_mul(c, party.secret_share, params.modulus_q) + y_n % params.modulus_q

    #3.e
    abort = rejection_sampling(z, y_n, params)



    