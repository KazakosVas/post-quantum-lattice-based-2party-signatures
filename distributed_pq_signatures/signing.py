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


def H0(com_n: np.array, mu: bytes, pk: tuple[int, int], params) -> np.ndarray:
    """
    H0: Derives the challenge polynomial 'c' from the commitment, message, and public key.
    Returns an Nx1 vector with exactly kappa non-zero elements (+1 or -1).
    """

    # Unpack the integer tuple
    pk_1, pk_2 = pk
    
    # Convert each integer to an 8-byte (64-bit) representation.
    # We use signed=True in case the integers are negative, 
    # and byteorder='big' (standard network byte order).
    pk_bytes = pk_1.to_bytes(8, byteorder='big', signed=True) + \
               pk_2.to_bytes(8, byteorder='big', signed=True)
    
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
    
    c = np.zeros((params.polynomial_degree, 1), dtype=np.int64)
    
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
        c[idx, 0] = sign % params.modulus_q
        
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


    #3.a + 3.b
    final_com = np.zeros_like(com1)
    for hash in com_dict:
        if hash != H4(com_dict[hash]):
            abort = 1
        final_com = final_com + com_dict[hash]

    #TODO: send out abort - do an exception

    #3.c
    c = H0(final_com, message, party.public_share.shape, params)

    #3.d

    