from .polynomialrings import matrix_vector_mul, mod_q, sample_discrete_gaussian_poly
import numpy as np

def commit(ck: dict, w_n: np.ndarray, params) -> dict:
    """
    Step 1.b: Lattice-based statistically binding commitment (Figure 14).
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
    
    return {
        "f1": f1,
        "f2": f2,
        "r": r_n   # round 3 to open the safe
    }
    
def sign(party, message, session):
    """DS3.Sign_j for one party."""
    
    print(f"[{party.name}] Starting DS3 Sign on message: {message}")
    # inputs 3.
    ck = h3_cgen(message, party.public_key, party.params)
    
    # Signature Generation
    # 1.a. Sample yn and create wn
    length = party.params.secret_vector_length # l + k
    degree = party.params.polynomial_degree    # N
    q = party.params.modulus_q
    y_n = np.zeros((length, degree), dtype=np.int64)
    for i in range(length):
        y_n[i] = sample_discrete_gaussian_poly(degree, party.params.gaussian_sigma)
    # compute w_n := Abar * y_n
    w_n = matrix_vector_mul(party.abar, y_n, q)
    
    # 1.b. Compute com_n <- Commit_ck(w_n; r_n)
    com_n = commit(ck, w_n, party.params)
        
    
