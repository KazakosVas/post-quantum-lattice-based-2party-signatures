"""Signing functions for DS3."""

import hashlib
import numpy as np

def H4(com_n: np.array) -> bytes:
    """
    H4: Hashes the commitment to a 256-bit string.
    """
    
    # Serialize the matrices into bytes
    com_bytes = com_n.tobytes()
    
    # Hash using SHA-256 to get exactly 256 bits (32 bytes) [cite: 38]
    return hashlib.sha256(com_bytes).digest()


def H0(com_n: np.array, mu: bytes, pk: bytes, N: int = 256, kappa: int = 60, q: int = 2**32 + 15) -> np.ndarray:
    """
    H0: Derives the challenge polynomial 'c' from the commitment, message, and public key.
    Returns an Nx1 vector with exactly kappa non-zero elements (+1 or -1).
    """
    # 1. Serialize the inputs to create a seed
    seed = com_n.tobytes() + mu + pk
    
    # 2. Setup SHAKE-256 to generate deterministic randomness
    shake = hashlib.shake_256()
    shake.update(seed)
    
    # 3. Initialize the challenge vector with all zeros
    c = np.zeros((N, 1), dtype=np.int64)
    
    # 4. Use Rejection Sampling to select exactly 'kappa' (60) distinct indices
    chosen_indices = set()
    while len(chosen_indices) < kappa:
        # Read exactly 1 byte from the stream
        rand_byte = shake.digest(1)[0] 
        
        # Since N=256, a byte (0-255) maps perfectly to an index without modulo bias
        chosen_indices.add(rand_byte)
        
    # 5. Determine the signs (+1 or -1) for those chosen indices
    # We need 'kappa' bits. We can read 'kappa' bytes and just check the lowest bit.
    sign_bytes = shake.digest(kappa)
    
    for i, idx in enumerate(chosen_indices):
        # If the lowest bit is 1, the sign is +1. If 0, the sign is -1.
        sign = 1 if (sign_bytes[i] & 1) else -1
        
        # In modular arithmetic, -1 is represented as (q - 1)
        c[idx, 0] = sign % q
        
    return c

def sign(party, message, session, params):
    """DS3.Sign_j for one party."""


    #3. 
    com_dict = {}
    abort = 0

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


    final_com = np.zeros_like(com1)
    for hash in com_dict:
        if hash != H4(com_dict[hash]):
            abort = 1
        final_com = final_com + com_dict[hash]

    #TODO: send out abort - do an exception
    yes = 1
    