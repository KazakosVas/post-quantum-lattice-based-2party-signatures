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
