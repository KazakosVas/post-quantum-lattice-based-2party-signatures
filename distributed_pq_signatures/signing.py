from .polynomialrings import matrix_vector_mul, mod_q, sample_discrete_gaussian_poly
import numpy as np
from .random_oracles import h4, h3_cgen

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
    
def sign(party, message, session):
    """DS3.Sign_j for one party."""
    
    print(f"[{party.name}] Starting DS3 Sign on message: {message}")
    
    # Inputs 3.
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
    com_n, r_n = commit(ck, w_n, party.params)
    
    h_n = h4(com_n)
    
    # 1.c. Send out h_n
    print(f"[{party.name}] Sending hash h_n to the other party...")
    party.broadcast("h4_hash", h_n)
    
    print(f"[{party.name}] Waiting to receive hashes from other party...")
    received_hashes = party.receive_from_all("h4_hash")
    for other_id, other_hash in received_hashes.items():
        print(f"[{party.name}] Received hash from P{other_id}: {other_hash.hex()[:16]}...")
    
    print(f"[{party.name}] Sending com_n to the other party...")
    party.broadcast("com_n", com_n)
    
    print(f"[{party.name}] Waiting to receive com_n...")
    received_coms = party.receive_from_all("com_n")
    
    for other_id, other_com in received_coms.items():
        print(f"[{party.name}] Received commitment from P{other_id} (Matrix shape: {other_com.shape})")
    
    return