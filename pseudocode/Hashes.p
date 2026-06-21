encode_for_hash(item):
    if item is ndarray:
        return  b"array:" ‖ shape_string(item) ‖ b":" ‖ int64_bytes(item)
    if item is int:
        return  b"int:" ‖ str(item)
    if item is str:
        return  b"str:" ‖ utf8_bytes(item)
    else:
        raise TypeError


random_oracle(domain, output_bits, items...):
    state ← SHAKE-256.init()
    state.update( encode_for_hash(domain) )         # domain separator, e.g. "H1 matrix share"

    for item in items:
        enc ← encode_for_hash(item)
        state.update( len(enc) as 8-byte little-endian )   # frame each input
        state.update( enc )

    byte_len ← ceil(output_bits / 8)
    return state.squeeze(byte_len)

H0(com, μ, pk=(A,t), params):
    seed  ← bytes(com) ‖ μ ‖ bytes(A) ‖ bytes(t)
    state ← SHAKE-256.init()
    state.update(seed)
    stream ← state.squeeze(1024 bytes)        # overkill buffer for coupon-collector + signs
    cursor ← 0

    c ← zero vector of length N

    chosen_indices ← ∅
    while |chosen_indices| < κ:                # κ = params.challenge_weight_kappa
        b ← stream[cursor] ; cursor ← cursor + 1
        chosen_indices.add(b)                  # duplicates auto-ignored (set semantics)
                                                # NOTE: byte ∈ [0,255] but N=256, so index 255
                                                # corresponds to coeff 255; if N>256 this caps range

    for idx in chosen_indices:
        s ← stream[cursor] ; cursor ← cursor + 1
        c[idx] ← (+1 if (s & 1) else −1) mod q  # sign decided by LSB of next stream byte

    return c                                    # κ-sparse vector, used as ring element in R_q

H1(A_j, j, l1_bits):
    return random_oracle("H1 matrix share", l1_bits, A_j, j)

H2(t_j, j, l2_bits):
    return random_oracle("H2 public share", l2_bits, t_j, j)

H3_CGen(μ, pk=(A,t), params):
    seed   ← SHA-256( μ ‖ bytes(A) ‖ bytes(t) )
    rng    ← PRNG.seed(int(seed))                # deterministic CSPRNG from seed

    m  ← params.m
    m' ← params.m_prime          # = 2m
    k  ← params.matrix_rows_k
    N  ← params.polynomial_degree
    q  ← params.modulus_q

    # Build Â_1 = [I_m | A'_1],  A'_1 ←$ R_q^{m × (m'-m)}
    A'_1 ← rng.uniform( shape=(m, m'-m, N), range=[0,q) )
    I_m  ← identity block (m×m, each diag entry = constant-poly "1")
    Â_1  ← concat(I_m, A'_1, axis=cols)

    # Build Â_2 = [0_{k×m} | I_k | A'_2],  A'_2 ←$ R_q^{k × (m'-m-k)}
    A'_2  ← rng.uniform( shape=(k, m'-m-k, N), range=[0,q) )
    Zeros ← zero block (k×m)
    I_k   ← identity block (k×k)
    Â_2   ← concat(Zeros, I_k, A'_2, axis=cols)

    return ck = { Â_1, Â_2 }

H4(com_n):
    return SHA-256( bytes(com_n) )            # 256-bit digest

    