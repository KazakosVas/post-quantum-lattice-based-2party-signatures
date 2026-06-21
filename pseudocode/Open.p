# Inputs: ck = {Â_1, Â_2}, com_j, r_j, w_j, params
# Output: boolean

q ← params.modulus_q

f1' ← Â_1 · r_j  mod q
f2' ← (Â_2 · r_j + w_j)  mod q
com_j' ← vstack(f1', f2')

norm_ok  ← ‖r_j‖_2 ≤ params.commitment_randomness_l2_bound   # B_r bound

return norm_ok  ∧  (com_j' mod q == com_j mod q)