try:
    from typing import Tuple
    from .keygen import PublicKey
    from .parameters import ProjectParameters
    from .random_oracles import h0, h3_cgen
    from .polynomialrings import centered_mod_q, matrix_vector_mul, mod_q, sample_discrete_gaussian_poly, scalar_vector_mul, make_abar
    import math
    import numpy as np
    from .Lattice_based_statist_binding_comm import open_commitment
except ImportError:
    from typing import Tuple
    from keygen import PublicKey
    from parameters import ProjectParameters
    from random_oracles import h0, h3_cgen
    from polynomialrings import centered_mod_q, matrix_vector_mul, mod_q, sample_discrete_gaussian_poly, scalar_vector_mul, make_abar
    import math
    import numpy as np
    from Lattice_based_statist_binding_comm import open_commitment

def _unpack_public_key(pk):
    """Return (A, t) from either a PublicKey object or a literal (A, t) tuple."""

    if isinstance(pk, tuple):
        return pk

    return pk.public_random_matrix, pk.public_t


def verify(message, signature: Tuple[np.ndarray, np.ndarray, np.ndarray], pk, params: ProjectParameters) -> bool:
    """
    Verify a distributed signature.
    
    Args:
        message: The message that was signed
        signature: Tuple (com, z, r) from the signing protocol
        pk: Public key tuple (A, t)
        params: ProjectParameters
    
    Returns:
        True if signature is valid, False otherwise
    """
    com, z, r = signature
    public_random_matrix, t = _unpack_public_key(pk)
    abar = make_abar(
        public_random_matrix,
        params.matrix_rows_k,
        params.matrix_cols_l,
        params.polynomial_degree,
        params.modulus_q,
    )
    
    ck = h3_cgen(message, pk, params)
    c = h0(com, message, pk, params)
    
    # Compute w = Abar * z - c * t 
    w = mod_q(
        matrix_vector_mul(abar, z, params.modulus_q)
        - scalar_vector_mul(c, t, params.modulus_q),
        params.modulus_q,
    )
 
    # Check ||z||_2 <= Bn (combined bound, since z is the combined/final signature)
    z_centered = centered_mod_q(z, params.modulus_q)
    norm_z = math.sqrt(np.sum(z_centered.astype(float) ** 2))
 
    norm_ok = norm_z <= params.combined_l2_bound_Bn
    open_ok = open_commitment(ck, com, r, w, params)
 
    if not (norm_ok and open_ok):
        return False
 
    return True
