# Inputs: ck = {Â_1, Â_2}  (from H3/CGen), w_n ∈ R_q^k, params
# Output: (com_n, r_n)

m' ← params.m_prime
N  ← params.polynomial_degree
q  ← params.modulus_q

r_n ← D_σ^{m'}                          # m' independent discrete-Gaussian polys,
                                         # σ = params.gaussian_sigma

f1 ← Â_1 · r_n  mod q                   # matrix_vector_mul(Â_1, r_n, q)
f2 ← (Â_2 · r_n + w_n)  mod q           # matrix_vector_mul(Â_2, r_n, q) + w_n

com_n ← vstack(f1, f2)                  # shape: (m + k) rows of N coeffs

return (com_n, r_n)