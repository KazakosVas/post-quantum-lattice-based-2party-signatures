try:
    from .polynomialrings import (
            matrix_vector_mul,
            mod_q,
            sample_discrete_gaussian_poly,
        )
except ImportError:
    from polynomialrings import (
            matrix_vector_mul,
            mod_q,
            sample_discrete_gaussian_poly,
        )
import numpy as np
import math

def commit(ck: dict, w_n: np.ndarray, params):
    """
    Step 1.b: Lattice-based statistically binding commitment (Figure 14).
    Returns (com_n, r_n) where com_n is a numpy array.
    """
    m_prime = params.m_prime
    degree = params.polynomial_degree
    q = params.modulus_q
    
    # Sample randomness 'r_n' from the discrete Gaussian D_s^{m'}
    r_n = np.zeros((m_prime, degree), dtype=np.int64)
    for i in range(m_prime):
        r_n[i] = sample_discrete_gaussian_poly(degree, params.gaussian_sigma)
        
    # A_hat_1 * r_n
    A_hat_1 = ck["A_hat_1"]
    f1 = matrix_vector_mul(A_hat_1, r_n, q)
    
    # (A_hat_2 * r_n) + w_n
    A_hat_2 = ck["A_hat_2"]
    f2_part1 = matrix_vector_mul(A_hat_2, r_n, q)
    f2 = mod_q(f2_part1 + w_n, q)
    
    # combine f1 and f2 into a single numpy array for com_n
    # f1 has shape (m, 256), f2 has shape (k, 256)
    com_n = np.vstack((f1, f2))

    return com_n, r_n

def open_commitment(ck: dict, com_j: np.ndarray, r_j: np.ndarray, w_j: np.ndarray, params) -> bool:
    """
    Open_ck(com_j, r_j, w_j) = 1 iff com_j is a valid commitment to w_j under randomness r_j.
 
    Recomputes:
        f1 = A_hat_1 * r_j
        f2 = (A_hat_2 * r_j) + w_j
        com_j' = vstack(f1, f2)
    and checks com_j' == com_j and ||r_j||_2 <= B.
    """
    q = params.modulus_q
 
    A_hat_1 = ck["A_hat_1"]
    A_hat_2 = ck["A_hat_2"]
 
    f1 = matrix_vector_mul(A_hat_1, r_j, q)
    f2_part1 = matrix_vector_mul(A_hat_2, r_j, q)
    f2 = mod_q(f2_part1 + w_j, q)
 
    com_j_prime = np.vstack((f1, f2))
    norm_r_j = math.sqrt(np.sum(r_j.astype(float) ** 2))
    norm_ok = norm_r_j <= params.commitment_randomness_l2_bound
 
    return norm_ok and np.array_equal(mod_q(com_j_prime, q), mod_q(com_j, q))
