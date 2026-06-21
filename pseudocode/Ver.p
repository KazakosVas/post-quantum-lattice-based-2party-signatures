Ā ← [A | I]                                       # make_abar
ck ← H3(μ, pk)                                    # h3_cgen — must match signer's ck
c  ← H0(com, μ, pk)                               # h0 — recompute the challenge

w ← Ā·z − c·t  mod q                              # matrix_vector_mul − scalar_vector_mul

ok_norm ← ‖centered(z)‖_2 ≤ Bn                    # Bn = √n · B  (combined_l2_bound_Bn)
ok_open ← Open_ck(com, r, w, params)               # open_commitment(): recompute
                                                    #   f1' = Â_1·r, f2' = Â_2·r + w
                                                    #   check com == vstack(f1',f2') AND ‖r‖_2 ≤ B_r

return ok_norm ∧ ok_open