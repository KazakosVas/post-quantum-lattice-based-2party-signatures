from .polynomialrings import matrix_vector_mul, mod_q, sample_discrete_gaussian_poly, scalar_vector_mul, centered_mod_q
import numpy as np
from .random_oracles import h0, h4, h3_cgen

import hashlib
import numpy as np
import secrets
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

def rejection_sampling(z_n: np.ndarray, y_n: np.ndarray, params) -> bool:
    """
    Implements Step 3.e: Gaussian Rejection Sampling.
    Returns True if accepted (send z_n), False if rejected (send RESTART).
    """
    # 1. Center the polynomials to properly calculate their norms
    z_centered = centered_mod_q(z_n, params.modulus_q)
    y_centered = centered_mod_q(y_n, params.modulus_q)
    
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

    print(f"[{party.name}] Beginning signing procedure ...")

    restart = True
    received_z_n_r_n_tuples = {}

    while(restart):

        abort = False
        restart = False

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
        
        com_dict = {}
        hash_dict = {}

        # 1.c. Send out h_n
        print(f"[{party.name}] Sending hash h_n to the other party...")
        party.broadcast("h4_hash", h_n)
        
        print(f"[{party.name}] Waiting to receive hashes from other party...")
        received_hashes = party.receive_from_all("h4_hash")
        for other_id, other_hash in received_hashes.items():
            print(f"[{party.name}] Received hash from P{other_id}: {other_hash.hex()[:16]}...")
            hash_dict[other_id] = other_hash

        
        # 2.
        print(f"[{party.name}] Sending com_n to the other party...")
        party.broadcast("com_n", com_n)
        
        print(f"[{party.name}] Waiting to receive com_n...")
        received_coms = party.receive_from_all("com_n")
        
        for other_id, other_com in received_coms.items():
            print(f"[{party.name}] Received commitment from P{other_id} (Matrix shape: {other_com.shape})")
            com_dict[other_id] = other_com

        #3. 

        # 3.a + 3.b
        final_com = np.zeros_like(com_n)
        
        for other_id, other_com in com_dict.items():
            # Check if the hash of the commitment matches the broadcasted hash
            if hash_dict[other_id] != h4(other_com):
                abort = True
                
            final_com = final_com + other_com

        # Raise the error if the abort flag was triggered
        if abort:
            raise RuntimeError("ABORT: Hash mismatch! A party sent an invalid commitment.")

        #3.c
        c = h0(final_com, message, party.public_key, params)


        #3.d
        z_n = (scalar_vector_mul(c, party.secret_share, params.modulus_q) + y_n) % params.modulus_q
        #turn back zn to int64 array
        z_n = z_n.astype(np.int64)

        #3.e
        local_restart = rejection_sampling(z_n, y_n, params)

        if local_restart:
            print(f"[{party.name}] Sending Restart to the other party...")
            party.broadcast("Rejection_sampling_result", "RESTART")
        else:
            print(f"[{party.name}] Sending z_n and rn to the other party...")
            party.broadcast("Rejection_sampling_result", (z_n, r_n))

        #network synchronisation

        print(f"[{party.name}] Waiting for Rejection sampling results from all other parties...")
        network_responses = party.receive_from_all("Rejection_sampling_result")

        anyone_restarted = False
        if local_restart:
            anyone_restarted = True
            
        for sender_id, network_response in network_responses.items():
            if network_response == "RESTART":
                anyone_restarted = True
                
        # Make the final decision
        if anyone_restarted:
            print(f"[{party.name}] A party aborted. Restarting the loop from Step 1...")
            restart = True
        else:
            print(f"[{party.name}] All parties succeeded! Breaking loop to finalize signature.")
            restart = False
            received_z_n_r_n_tuples = network_responses


    # print((z_n, r_n))
    #4a

    # for z_party, r_party in received_z_n_r_n_tuples:

