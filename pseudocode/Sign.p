# Pre-signing: every party already knows all t_j from key generation (party.py / keygen.py)
t_shares ← {n: t_n} ∪ {j: receive(P_j, "public_share") for j ≠ n}   # party.py

ck ← H3(μ, pk)                                  # h3_cgen(): derives Â_1, Â_2 from
                                                 # SHA256(μ ‖ A ‖ t) as commitment key

restart ← true
while restart:
    abort ← false
    restart ← false

    # --- Step 1: first Σ-protocol message + commitment ---
    y_n ← D_s^{ℓ+k}                              # sample_discrete_gaussian_poly, per coeff
    w_n ← Ā · y_n  mod q                          # matrix_vector_mul
    (com_n, r_n) ← Commit_ck(w_n)                 # commit(): r_n ← D_s^{m'},
                                                   #   f1 = Â_1·r_n, f2 = Â_2·r_n + w_n
                                                   #   com_n = vstack(f1, f2)
    h_n ← H4(com_n)                               # SHA-256(com_n)
    broadcast(h_n)                                # label "h4_hash"

    # --- Step 2: reveal commitment only after hashes are exchanged ---
    {h_j}_{j≠n} ← receive_from_all("h4_hash")
    broadcast(com_n)                              # label "com_n"
    {com_j}_{j≠n} ← receive_from_all("com_n")

    # --- Step 3: check hash openings, combine, derive challenge, sign share ---
    com_dict ← {com_j}_{j≠n} ∪ {n: com_n}
    com ← Σ_j com_j  mod q                        # homomorphic sum
    for j ≠ n:
        if H4(com_dict[j]) ≠ h_j:  abort ← true
    if abort: raise ABORT("hash mismatch")

    c ← H0(com, μ, pk)                            # challenge ∈ C, κ nonzero ±1 coeffs
    z_n ← c·s_n + y_n  mod q                       # scalar_vector_mul + add

    accept ← RejSamp(c·s_n, z_n, y_n)              # min(1, D_s(z_n)/(M·D_{c·s_n,s}(z_n)))
    if accept:
        broadcast((z_n, r_n))                      # label "Rejection_sampling_result"
    else:
        broadcast(RESTART)

    # --- Step 4: synchronize, decide restart vs. proceed ---
    responses ← receive_from_all("Rejection_sampling_result")
    if ¬accept OR RESTART ∈ responses.values():
        restart ← true                             # go back to Step 1
    else:
        shares ← responses ∪ {n: (z_n, r_n)}
        final_com ← com

# --- Step 5: validate every share and combine (post-loop, no further interaction) ---
z ← 0 ; r ← 0
for (j, (z_j, r_j)) in shares:
    t_j ← t_shares[j]
    w_j ← Ā·z_j − c·t_j  mod q                     # reconstruct claimed first message
    ok_norm ← ‖centered(z_j)‖_2 ≤ B                # share-level bound
    ok_open ← Open_ck(com_dict[j], r_j, w_j, params)
    if ¬(ok_norm ∧ ok_open):
        broadcast("Final_result", ABORT)
        raise ABORT(f"invalid share from P{j}")
    z ← z + z_j  mod q
    r ← r + r_j

return σ = (final_com, z, r)