"""Small hash helpers used as random oracles H1 and H2."""

import hashlib

import numpy as np


def _public_key_parts(public_key):
    """Return (A, t) from either a PublicKey object or a literal (A, t) tuple."""

    if isinstance(public_key, tuple):
        return public_key

    return public_key.public_random_matrix, public_key.public_t

def encode_for_hash(item):
    """Turn a Python object used by the protocol into bytes."""

    if isinstance(item, np.ndarray):
        array = np.ascontiguousarray(item.astype("<i8", copy=False))  # Use stable int64 bytes.
        shape = ",".join(str(size) for size in array.shape).encode()  # Include the array shape.
        return b"array:" + shape + b":" + array.tobytes()

    if isinstance(item, int):
        return b"int:" + str(item).encode()  # Party index j.

    if isinstance(item, str):
        return b"str:" + item.encode("utf-8")  # Domain separator.

    raise TypeError("Unsupported value for hashing")


def random_oracle(domain, output_bits, *items):
    """Use SHAKE-256 as a simple random-oracle stand-in."""

    shake = hashlib.shake_256()  # SHAKE can output as many bytes as we need.
    shake.update(encode_for_hash(domain))  # Separate H1 from H2 by domain name.

    for item in items:
        encoded = encode_for_hash(item)  # Convert the input to bytes.
        shake.update(len(encoded).to_bytes(8, "little"))  # Keep input boundaries clear.
        shake.update(encoded)  # Add the actual input bytes.

    byte_count = (output_bits + 7) // 8  # Convert bit length to byte length.
    return shake.digest(byte_count)


def h1_matrix_commitment(matrix_share, party_id, output_bits):
    """H1(A_j, j): commitment to a matrix share."""

    return random_oracle("H1 matrix share", output_bits, matrix_share, party_id)


def h2_public_share_commitment(public_share, party_id, output_bits):
    """H2(t_j, j): commitment to a public key share."""

    return random_oracle("H2 public share", output_bits, public_share, party_id)


def h3_cgen(message: bytes, public_key, params) -> dict:
    """
    Random Oracle H3 executing exactly CGen from Figure 14.
    Outputs the fully assembled commitment key ck = (A_hat_1, A_hat_2).
    """
    # create seed
    public_random_matrix, public_t = _public_key_parts(public_key)
    A_bytes = public_random_matrix.tobytes()
    t_bytes = public_t.tobytes()
    h = hashlib.sha256()
    h.update(message + A_bytes + t_bytes)
    seed_int = int.from_bytes(h.digest(), byteorder='big')
    rng = np.random.default_rng(seed_int)
    
    m = params.m
    m_prime = params.m_prime
    k = params.matrix_rows_k # k = 1
    degree = params.polynomial_degree
    q = params.modulus_q
    
    # BUILD A_HAT_1
    # Sample A'_1 (random matrix of size m x (m' - m))
    A_prime_1 = rng.integers(0, q, size=(m, m_prime - m, degree), dtype=np.int64)
    I_m = np.zeros((m, m, degree), dtype=np.int64)
    for i in range(m):
        I_m[i, i, 0] = 1 # Set the constant term of the polynomial to 1
        
    A_hat_1 = np.concatenate((I_m, A_prime_1), axis=1)
    
    # BUILD A_HAT_2
    # Sample A'_2 (random matrix of size k x (m' - m - k))
    A_prime_2 = rng.integers(0, q, size=(k, m_prime - m - k, degree), dtype=np.int64)
    Zeros_k_m = np.zeros((k, m, degree), dtype=np.int64)
    I_k = np.zeros((k, k, degree), dtype=np.int64)
    for i in range(k):
        I_k[i, i, 0] = 1
        
    A_hat_2 = np.concatenate((Zeros_k_m, I_k, A_prime_2), axis=1)
    
    #ck
    return {
        "A_hat_1": A_hat_1,
        "A_hat_2": A_hat_2
    }

def h4(com_n: np.array) -> bytes:
    """
    H4: Hashes the commitment to a 256-bit string.
    """
    
    # Serialize the matrices into bytes
    com_bytes = com_n.tobytes()
    
    # Hash using SHA-256 to get exactly 256 bits (32 bytes) [cite: 38]
    return hashlib.sha256(com_bytes).digest()


# importing PublicKey object here would cause dual import errors later
def h0(com_n: np.array, mu: bytes, pk, params) -> np.ndarray:
    """
    H0: Derives the challenge polynomial 'c' from the commitment, message, and public key.
    Returns an Nx1 vector with exactly kappa non-zero elements (+1 or -1).
    """

    public_random_matrix, public_t = _public_key_parts(pk)
    pk_bytes = public_random_matrix.tobytes() + public_t.tobytes()

    seed = com_n.tobytes() + mu + pk_bytes
    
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
