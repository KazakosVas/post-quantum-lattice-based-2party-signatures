"""Small hash helpers used as random oracles H1 and H2."""

import hashlib

import numpy as np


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
    # 1. Oracle Seed Generation
    A_bytes = public_key.public_random_matrix.tobytes()
    t_bytes = public_key.public_t.tobytes()
    
    h = hashlib.sha256()
    h.update(message + A_bytes + t_bytes)
    seed_int = int.from_bytes(h.digest(), byteorder='big')
    rng = np.random.default_rng(seed_int)
    
    # 2. Dimensions (using m=2, m'=4 as standard for this scheme)
    m = 2
    m_prime = 4
    k = params.matrix_rows_k # k = 1
    degree = params.polynomial_degree
    q = params.modulus_q
    
    # ==========================================
    # BUILD A_HAT_1
    # ==========================================
    # Sample A'_1 (random matrix of size m x (m' - m))
    A_prime_1 = rng.integers(0, q, size=(m, m_prime - m, degree), dtype=np.int64)
    
    # Create I_m (Identity matrix of size m x m over polynomials)
    I_m = np.zeros((m, m, degree), dtype=np.int64)
    for i in range(m):
        I_m[i, i, 0] = 1 # Set the constant term of the polynomial to 1
        
    # Glue them together: A_hat_1 = [ I_m | A'_1 ]
    # axis=1 means we glue them side-by-side (adding columns)
    A_hat_1 = np.concatenate((I_m, A_prime_1), axis=1)
    
    # ==========================================
    # BUILD A_HAT_2
    # ==========================================
    # Sample A'_2 (random matrix of size k x (m' - m - k))
    A_prime_2 = rng.integers(0, q, size=(k, m_prime - m - k, degree), dtype=np.int64)
    
    # Create 0^{k x m} (Zero matrix of size k x m)
    Zeros_k_m = np.zeros((k, m, degree), dtype=np.int64)
    
    # Create I_k (Identity matrix of size k x k over polynomials)
    I_k = np.zeros((k, k, degree), dtype=np.int64)
    for i in range(k):
        I_k[i, i, 0] = 1
        
    # Glue them together: A_hat_2 = [ 0^{k x m} | I_k | A'_2 ]
    A_hat_2 = np.concatenate((Zeros_k_m, I_k, A_prime_2), axis=1)
    
    # ==========================================
    # RETURN COMMITMENT KEY
    # ==========================================
    return {
        "A_hat_1": A_hat_1,
        "A_hat_2": A_hat_2
    }
