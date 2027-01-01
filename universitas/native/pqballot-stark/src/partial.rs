//! Proof that a trustee's partial decryption is correct.
//!
//! A trustee (or, with k-of-m trustees, the member who publishes a set's share) holds a key share `S` (n x L,
//! ternary) whose public half `B = A S + E` (|E| <= 31) is fixed before voting. After voting it publishes
//! `d = c1 S + f` for the agreed encrypted sum `(c1, c2)`, with flooding noise |f| < 2^flood_bits. The proof shows
//! exactly that, for every slot, without revealing S, E or f:
//!
//! 1. every `S_jl` is ternary and every `E_il` is in [-31, 31];
//! 2. every `f_l` is written with flood_bits / 5 signed base-32 digits, so |f_l| <= 2^flood_bits - 1;
//! 3. `B = A S + E` and `d = c1 S + f`, checked as one random linear combination per alpha, as for ballots:
//!    `sum_l sum_i alpha^(o_l + i) B_il + alpha^(o_l + n) d_l = sum_l [ sum_j S_jl alpha^(o_l) v_j(alpha)
//!    + sum_i alpha^(o_l + i) E_il + alpha^(o_l + n) f_l ]` with `v_j(alpha) = sum_i alpha^i A_ij + alpha^n c1_j`
//!    and `o_l = l (n + 1)`.
//!
//! Point 3 needs `B` to determine `S`: with A square and S ternary, any other short (S', E') with the same B would
//! be a short vector in a lattice of A, which LWE rules out. So a proven partial is the decryption with the key share
//! that was confirmed before voting, up to the bounded flooding noise. What a proof does not stop: a trustee may still
//! choose f anywhere in the range, so a publisher of s shares can move each decrypted slot by at most
//! s * (2^flood_bits - 1) (spec, section 15).
//!
//! The AIR is the ballot AIR (`BallotAir`): the same row kinds (ternary, small, 0/1, commitment randomness), weighted
//! running sums and the Ajtai commitment `h = G u` that fixes the witness before the alphas are drawn. Only the
//! periodic columns differ. Slots are proven SLOTS_PER_PROOF at a time, so the trace stays at 32,768 rows for n = 4096.

use super::*;

/// Slots in one proof. Each slot adds 2n rows (8,192 for n = 4096).
pub const SLOTS_PER_PROOF: usize = 2;
/// Bits per signed digit of the flooding noise (the AIR's small rows hold |u| <= 31).
pub(crate) const DIGIT_BITS: u32 = 5;
/// Largest proof bundle the chain accepts: 32 chunks of about 330 KiB for 64 candidates.
pub const MAX_PARTIAL_PROOF_BYTES: usize = 16 << 20;

struct PLayout {
    n: usize,
    slots: usize,
    digits: usize,
    height: usize,
}

impl PLayout {
    fn new(n: usize, slots: usize, digits: usize) -> Self {
        let used = 2 * n * slots + digits * slots + RHO_LEN;
        PLayout { n, slots, digits, height: (used + 1).next_power_of_two() }
    }
    fn s(&self, t: usize) -> usize {
        2 * self.n * t
    }
    fn e(&self, t: usize) -> usize {
        2 * self.n * t + self.n
    }
    fn f(&self, t: usize) -> usize {
        2 * self.n * self.slots + self.digits * t
    }
    fn rho(&self) -> usize {
        2 * self.n * self.slots + self.digits * self.slots
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Bundle {
    version: u8,
    chunks: Vec<Envelope>,
}

pub(crate) fn check_partial_params(p: &Params) -> Result<usize, String> {
    check_params(p)?;
    if p.flood_bits == 0 || p.flood_bits % DIGIT_BITS != 0 {
        return Err("partial decryption proofs need flood bits divisible by 5".into());
    }
    Ok((p.flood_bits / DIGIT_BITS) as usize)
}

/// Calls `f(i, row_i)` for every row of A, from the chain's in-memory CRS matrix when it applies.
pub(crate) fn rows_of_a(p: &Params, seed: &[u8], mut f: impl FnMut(usize, &[u64])) {
    let cached = cfg!(not(target_arch = "wasm32"))
        && (p.to_bytes() == CHAIN_PARAMS.to_bytes() || p.to_bytes() == DEV_PARAMS.to_bytes())
        && seed == crs_seed(p).as_slice();
    if cached {
        let m = crs_matrix(p);
        for i in 0..p.n {
            f(i, &m[i * p.n..(i + 1) * p.n]);
        }
        return;
    }
    let mut row = Vec::with_capacity(p.n);
    let mut row64 = vec![0u64; p.n];
    for i in 0..p.n {
        expand_row(seed, i as u32, p, &mut row);
        for j in 0..p.n {
            row64[j] = row[j] as u64;
        }
        f(i, &row64);
    }
}

#[allow(clippy::too_many_arguments)]
fn partial_alphas(p: &Params, key_bytes: &[u8], h: &[Val], ciphertext: &[u8], d_bytes: &[u8], chunk: usize, election: u64, trustee: &[u8; 20], set_mask: u32) -> [Val; NUM_ALPHAS] {
    let key_hash = Keccak256::digest(key_bytes);
    let ct_hash = Keccak256::digest(ciphertext);
    [1u8, 2, 3].map(|a| {
        let mut k = Keccak256::new();
        Digest::update(&mut k, b"universitas-partial-alpha-v1");
        Digest::update(&mut k, [a]);
        Digest::update(&mut k, p.to_bytes());
        Digest::update(&mut k, key_hash);
        Digest::update(&mut k, ct_hash);
        Digest::update(&mut k, (d_bytes.len() as u32).to_le_bytes());
        Digest::update(&mut k, d_bytes);
        Digest::update(&mut k, (chunk as u32).to_le_bytes());
        Digest::update(&mut k, election.to_le_bytes());
        Digest::update(&mut k, trustee);
        Digest::update(&mut k, set_mask.to_le_bytes());
        for x in h {
            Digest::update(&mut k, x.as_canonical_u64().to_le_bytes());
        }
        let digest = k.finalize();
        let mut x = shake(&[&digest]);
        field_from(&mut x)
    })
}

/// v_j(alpha) = sum_i alpha^i A_ij + alpha^n c1_j for each alpha, in one pass over A.
pub(crate) fn column_weights(p: &Params, seed: &[u8], alphas: [Val; NUM_ALPHAS], c1: &[u128]) -> [Vec<Val>; NUM_ALPHAS] {
    let n = p.n;
    let mut v: [Vec<Val>; NUM_ALPHAS] = std::array::from_fn(|_| vec![Val::ZERO; n]);
    let mut pow = [Val::ONE; NUM_ALPHAS];
    rows_of_a(p, seed, |_, row| {
        for a in 0..NUM_ALPHAS {
            let w = pow[a];
            let va = &mut v[a];
            for j in 0..n {
                va[j] += Val::new(row[j]) * w;
            }
            pow[a] *= alphas[a];
        }
    });
    // pow is now alpha^n
    for a in 0..NUM_ALPHAS {
        for j in 0..n {
            v[a][j] += pow[a] * Val::new(c1[j] as u64);
        }
    }
    v
}

/// The AIR for one chunk (global slots `first .. first + lay.slots`) and the expected weighted sums.
fn build_partial_air(p: &Params, pk: &PublicKey, lay: &PLayout, first: usize, alphas: [Val; NUM_ALPHAS], c1: &[u128], d: &[u128]) -> (BallotAir, [Val; NUM_ALPHAS]) {
    let (n, l_all) = (lay.n, pk.slots);
    let v = column_weights(p, &pk.seed, alphas, c1);
    let hgt = lay.height;
    let mut is_r = vec![Val::ZERO; hgt];
    let mut is_e = vec![Val::ZERO; hgt];
    for t in 0..lay.slots {
        for j in 0..n {
            is_r[lay.s(t) + j] = Val::ONE;
            is_e[lay.e(t) + j] = Val::ONE;
        }
        for k in 0..lay.digits {
            is_e[lay.f(t) + k] = Val::ONE;
        }
    }
    let mut w: [Vec<Val>; NUM_ALPHAS] = std::array::from_fn(|_| vec![Val::ZERO; hgt]);
    let mut sums = [Val::ZERO; NUM_ALPHAS];
    let radix = Val::new(1 << DIGIT_BITS);
    for a in 0..NUM_ALPHAS {
        let alpha = alphas[a];
        let alpha_n1 = alpha.exp_u64(n as u64 + 1);
        let mut off = Val::ONE; // alpha^(o_t)
        for t in 0..lay.slots {
            let l = first + t;
            for j in 0..n {
                w[a][lay.s(t) + j] = off * v[a][j];
            }
            let mut x = off;
            for i in 0..n {
                w[a][lay.e(t) + i] = x;
                sums[a] += x * Val::new(pk.b[i * l_all + l] as u64);
                x *= alpha;
            }
            // x = alpha^(o_t + n)
            sums[a] += x * Val::new(d[l] as u64);
            let mut scale = x;
            for k in 0..lay.digits {
                w[a][lay.f(t) + k] = scale;
                scale *= radix;
            }
            off *= alpha_n1;
        }
    }
    let mut periodic = vec![is_r, is_e, vec![Val::ZERO; hgt], selector(hgt, lay.rho()..lay.rho() + RHO_LEN)];
    periodic.extend(w);
    periodic.extend(commitment_matrix(hgt));
    debug_assert_eq!(periodic.len(), NUM_PERIODIC);
    (BallotAir { periodic }, sums)
}

pub(crate) fn centered(x: u128, q: u128) -> i128 {
    if x > q / 2 { x as i128 - q as i128 } else { x as i128 }
}

pub(crate) fn decode_secret(p: &Params, secret: &[u8]) -> Result<(usize, Vec<i32>), String> {
    let parts = pqballot_wasm::try_unpack(secret).ok_or("malformed secret share")?;
    if parts.len() != 3 || parts[1].len() != 4 {
        return Err("malformed secret share".into());
    }
    let slots = u32::from_be_bytes(parts[1].try_into().unwrap()) as usize;
    if slots == 0 || slots > MAX_SLOTS || parts[2].len() != p.n * slots {
        return Err("malformed secret share".into());
    }
    Ok((slots, parts[2].iter().map(|&x| x as i8 as i32).collect()))
}

/// Proves that `partial` (the bytes a trustee publishes, L elements) is `c1 S + f` for the secret share `secret`
/// whose public share is `key`, for the encrypted sum `ciphertext`. `set_mask` is the trustee set for k-of-m
/// trustees, 0 for an election where every trustee decrypts. `seed` is 32 secret random bytes.
#[allow(clippy::too_many_arguments)]
pub fn prove_partial(p: &Params, secret: &[u8], key: &[u8], ciphertext: &[u8], partial: &[u8], election: u64, trustee: &[u8; 20], set_mask: u32, seed: [u8; 32]) -> Result<Vec<u8>, String> {
    let digits = check_partial_params(p)?;
    let pk = pqballot_wasm::try_decode_public_key(key, p).ok_or("malformed public share")?;
    let (slots, s) = decode_secret(p, secret)?;
    let (c1, c2) = pqballot_wasm::try_decode_ciphertext(ciphertext, p).ok_or("malformed encrypted sum")?;
    let d = pqballot_wasm::try_from_bytes(partial, slots, p).ok_or("malformed partial decryption")?;
    if pk.slots != slots || c2.len() != slots {
        return Err("key, secret and sum disagree on the number of candidates".into());
    }
    let (n, q) = (p.n, p.q);
    // the witness: E = B - A S and f = d - c1 S, centered
    let mut e = vec![0i64; n * slots];
    rows_of_a(p, &pk.seed, |i, row| {
        for l in 0..slots {
            let mut acc: u128 = pk.b[i * slots + l];
            for j in 0..n {
                let sj = s[j * slots + l];
                if sj == 1 {
                    acc = (acc + q - row[j] as u128) % q;
                } else if sj == -1 {
                    acc = (acc + row[j] as u128) % q;
                }
            }
            e[i * slots + l] = centered(acc, q) as i64;
        }
    });
    if e.iter().any(|&x| x.abs() > 31) {
        return Err("the public share is not A S + E with |E| <= 31 for this secret".into());
    }
    let bound: i128 = 1i128 << p.flood_bits;
    let mut f = vec![0i128; slots];
    for l in 0..slots {
        let mut acc = d[l];
        for j in 0..n {
            let sj = s[j * slots + l];
            if sj == 1 {
                acc = (acc + q - c1[j]) % q;
            } else if sj == -1 {
                acc = (acc + c1[j]) % q;
            }
        }
        f[l] = centered(acc, q);
        if f[l].abs() >= bound {
            return Err("the partial decryption is not c1 S plus noise below 2^flood_bits".into());
        }
    }
    let mut rng = StdRng::from_seed(seed);
    let mut chunks = Vec::new();
    for (c, first) in (0..slots).step_by(SLOTS_PER_PROOF).enumerate() {
        let count = SLOTS_PER_PROOF.min(slots - first);
        let lay = PLayout::new(n, count, digits);
        let mut random = vec![0u8; pqballot_wasm::cbd_bytes(RHO_LEN, 1) + 1];
        rng.fill_bytes(&mut random);
        let rho = Bits::new(&random).cbd(RHO_LEN, 1);
        let mut u = vec![0i32; lay.height];
        for t in 0..count {
            let l = first + t;
            for j in 0..n {
                u[lay.s(t) + j] = s[j * slots + l];
                u[lay.e(t) + j] = e[j * slots + l] as i32;
            }
            let neg = f[l] < 0;
            let mut mag = f[l].unsigned_abs();
            for k in 0..digits {
                let dg = (mag & 31) as i32;
                u[lay.f(t) + k] = if neg { -dg } else { dg };
                mag >>= DIGIT_BITS;
            }
        }
        u[lay.rho()..lay.rho() + RHO_LEN].copy_from_slice(&rho);
        let g = commitment_matrix(lay.height);
        let h: Vec<Val> = g.iter().map(|gk| gk.iter().zip(&u).fold(Val::ZERO, |acc, (&x, &ui)| acc + x * to_field(ui))).collect();
        let a = partial_alphas(p, key, &h, ciphertext, partial, c, election, trustee, set_mask);
        let (air, sums) = build_partial_air(p, &pk, &lay, first, a, &c1, &d);
        let trace = trace_of(&air, &u, lay.height);
        let pv = public_values(&sums, &h, trustee, election);
        let mut mmcs_seed = [0u8; 32];
        let mut pcs_seed = [0u8; 32];
        rng.fill_bytes(&mut mmcs_seed);
        rng.fill_bytes(&mut pcs_seed);
        let proof = prove(&config(mmcs_seed, pcs_seed), &air, trace, &pv).map_err(|e| format!("proving failed: {e:?}"))?;
        chunks.push(Envelope { version: 1, commitment: h.iter().map(|x| x.as_canonical_u64()).collect(), proof });
    }
    postcard::to_allocvec(&Bundle { version: 1, chunks }).map_err(|e| e.to_string())
}

/// The trace for a witness vector u under an AIR's periodic columns (shared with the ballot prover's layout).
pub(crate) fn trace_of(air: &BallotAir, u: &[i32], height: usize) -> RowMajorMatrix<Val> {
    let mut values = Val::zero_vec(height * WIDTH);
    let mut t = vec![Val::ZERO; 1 + NUM_ALPHAS + COMMIT_ROWS];
    for i in 0..height {
        let row = &mut values[i * WIDTH..(i + 1) * WIDTH];
        let ui = u[i];
        row[C_U] = to_field(ui);
        row[C_SIGN] = if ui < 0 { Val::ONE } else { Val::ZERO };
        let mag = ui.unsigned_abs();
        for k in 0..MAX_MAG_BITS {
            row[C_BITS + k] = Val::new(((mag >> k) & 1) as u64);
        }
        row[C_MSUM] = t[0];
        for a in 0..NUM_ALPHAS {
            row[C_S + a] = t[1 + a];
        }
        for k in 0..COMMIT_ROWS {
            row[C_H + k] = t[1 + NUM_ALPHAS + k];
        }
        let uf = to_field(ui);
        t[0] += uf * air.periodic[P_IS_M][i];
        for a in 0..NUM_ALPHAS {
            t[1 + a] += uf * air.periodic[P_W + a][i];
        }
        for k in 0..COMMIT_ROWS {
            t[1 + NUM_ALPHAS + k] += uf * air.periodic[P_G + k][i];
        }
    }
    RowMajorMatrix::new(values, WIDTH)
}

/// Checks a partial decryption's proof. Returns Ok(()) when `partial` is the correct partial decryption of
/// `ciphertext` with the key share whose public half is `key`.
#[allow(clippy::too_many_arguments)]
pub fn verify_partial(p: &Params, key: &[u8], ciphertext: &[u8], partial: &[u8], proof: &[u8], election: u64, trustee: &[u8; 20], set_mask: u32) -> Result<(), String> {
    std::panic::catch_unwind(|| verify_partial_inner(p, key, ciphertext, partial, proof, election, trustee, set_mask))
        .unwrap_or_else(|_| Err("malformed key, sum, partial or proof".into()))
}

/// The chain's check: only the fixed parameter sets, keys on the common reference string, 1 to MAX_SLOTS
/// candidates, exact sizes, and proofs of the right shape before any heavy work.
#[allow(clippy::too_many_arguments)]
pub fn verify_partial_chain(p: &Params, key: &[u8], ciphertext: &[u8], partial: &[u8], proof: &[u8], election: u64, trustee: &[u8; 20], set_mask: u32, allow_dev: bool) -> Result<(), String> {
    std::panic::catch_unwind(|| {
        let allowed = p.to_bytes() == CHAIN_PARAMS.to_bytes() || (allow_dev && p.to_bytes() == DEV_PARAMS.to_bytes());
        if !allowed {
            return Err("parameters not accepted on chain".to_string());
        }
        if proof.len() > MAX_PARTIAL_PROOF_BYTES {
            return Err("proof too large".into());
        }
        let pk = pqballot_wasm::try_decode_public_key(key, p).ok_or("malformed public share")?;
        if pk.slots == 0 || pk.slots > MAX_SLOTS {
            return Err("number of candidates out of range".into());
        }
        if pk.seed.as_slice() != crs_seed(p).as_slice() {
            return Err("public share does not use the common reference string".into());
        }
        if ciphertext.len() != 16 + (p.n + pk.slots) * p.k() || partial.len() != pk.slots * p.k() {
            return Err("sum or partial decryption has the wrong length".into());
        }
        let bundle: Bundle = postcard::from_bytes(proof).map_err(|e| format!("bad proof encoding: {e}"))?;
        if bundle.chunks.len() != pk.slots.div_ceil(SLOTS_PER_PROOF) {
            return Err("proof has the wrong number of parts".into());
        }
        for env in &bundle.chunks {
            let ov = &env.proof.opened_values;
            let next_ok = ov.trace_next.as_ref().map_or(false, |t| t.len() == WIDTH);
            if ov.trace_local.len() != WIDTH || !next_ok || ov.quotient_chunks.is_empty() || ov.quotient_chunks.len() > 16 || ov.quotient_chunks.iter().any(|c| c.len() > 64) {
                return Err("proof has the wrong shape".into());
            }
        }
        verify_partial_inner(p, key, ciphertext, partial, proof, election, trustee, set_mask)
    })
    .unwrap_or_else(|_| Err("malformed key, sum, partial or proof".into()))
}

#[allow(clippy::too_many_arguments)]
fn verify_partial_inner(p: &Params, key: &[u8], ciphertext: &[u8], partial: &[u8], proof: &[u8], election: u64, trustee: &[u8; 20], set_mask: u32) -> Result<(), String> {
    let digits = check_partial_params(p)?;
    if key.len() > 64 << 20 || ciphertext.len() > 16 << 20 || proof.len() > MAX_PARTIAL_PROOF_BYTES {
        return Err("input too large".into());
    }
    let pk = pqballot_wasm::try_decode_public_key(key, p).ok_or("malformed public share")?;
    let (c1, c2) = pqballot_wasm::try_decode_ciphertext(ciphertext, p).ok_or("malformed encrypted sum")?;
    if pk.slots == 0 || pk.slots > MAX_SLOTS || c2.len() != pk.slots {
        return Err("key and sum disagree on the number of candidates".into());
    }
    let d = pqballot_wasm::try_from_bytes(partial, pk.slots, p).ok_or("malformed partial decryption")?;
    let bundle: Bundle = postcard::from_bytes(proof).map_err(|e| format!("bad proof encoding: {e}"))?;
    if bundle.version != 1 || bundle.chunks.len() != pk.slots.div_ceil(SLOTS_PER_PROOF) {
        return Err("bad proof header".into());
    }
    for (c, env) in bundle.chunks.iter().enumerate() {
        if env.version != 1 || env.commitment.len() != COMMIT_ROWS || env.commitment.iter().any(|&x| x as u128 >= GOLDILOCKS) {
            return Err("bad proof header".into());
        }
        let first = c * SLOTS_PER_PROOF;
        let lay = PLayout::new(p.n, SLOTS_PER_PROOF.min(pk.slots - first), digits);
        // fixed trace height, for the reason given in verify_ballot_inner
        if env.proof.degree_bits != lay.height.trailing_zeros() as usize + 1 {
            return Err("proof has the wrong trace height".into());
        }
        let h: Vec<Val> = env.commitment.iter().map(|&x| Val::new(x)).collect();
        let a = partial_alphas(p, key, &h, ciphertext, partial, c, election, trustee, set_mask);
        let (air, sums) = build_partial_air(p, &pk, &lay, first, a, &c1, &d);
        let pv = public_values(&sums, &h, trustee, election);
        verify(&config([0; 32], [0; 32]), &air, &env.proof, &pv).map_err(|e| format!("invalid proof (slots from {first}): {e:?}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqballot_wasm::{keygen_random_len, keygen_share, partial_decrypt, partial_random_len, tally_add};

    const TRUSTEE: [u8; 20] = [0x7e; 20];

    /// A key share on the dev CRS, a proven-format sum of two ballots and an honest partial decryption.
    fn setup(slots: usize) -> (Params, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let p = DEV_PARAMS;
        let mut rng = StdRng::seed_from_u64(11);
        let mut r = vec![0u8; keygen_random_len(&p, slots)];
        rng.fill_bytes(&mut r);
        let (secret, key) = keygen_share(&p, &crs_seed(&p), slots, &r);
        let (ct_a, _) = prove_ballot(&p, &key, Some(0), 4, &[1; 20], [1; 32]).unwrap();
        let (ct_b, _) = prove_ballot(&p, &key, Some(slots - 1), 4, &[2; 20], [2; 32]).unwrap();
        let sum = tally_add(&p, None, &ct_a, 300).unwrap();
        let sum = tally_add(&p, Some(&sum), &ct_b, 500).unwrap();
        let mut fr = vec![0u8; partial_random_len(slots)];
        rng.fill_bytes(&mut fr);
        let d = partial_decrypt(&p, &secret, &sum, &fr).unwrap();
        (p, secret, key, sum, d)
    }

    #[test]
    fn honest_partials_verify() {
        for slots in [1usize, 2, 3] {
            let (p, secret, key, sum, d) = setup(slots);
            let proof = prove_partial(&p, &secret, &key, &sum, &d, 4, &TRUSTEE, 0, [3; 32]).unwrap();
            verify_partial(&p, &key, &sum, &d, &proof, 4, &TRUSTEE, 0).unwrap();
            verify_partial_chain(&p, &key, &sum, &d, &proof, 4, &TRUSTEE, 0, true).unwrap();
        }
    }

    #[test]
    fn proof_is_bound_to_everything_public() {
        let (p, secret, key, sum, d) = setup(2);
        let proof = prove_partial(&p, &secret, &key, &sum, &d, 4, &TRUSTEE, 5, [4; 32]).unwrap();
        verify_partial(&p, &key, &sum, &d, &proof, 4, &TRUSTEE, 5).unwrap();
        assert!(verify_partial(&p, &key, &sum, &d, &proof, 5, &TRUSTEE, 5).is_err(), "other election");
        assert!(verify_partial(&p, &key, &sum, &d, &proof, 4, &[0x11; 20], 5).is_err(), "other trustee");
        assert!(verify_partial(&p, &key, &sum, &d, &proof, 4, &TRUSTEE, 6).is_err(), "other set");
        // a partial that moves a slot by one vote's worth (Delta) is refused
        let k = p.k();
        let mut vals = pqballot_wasm::try_from_bytes(&d, 2, &p).unwrap();
        vals[1] = (vals[1] + p.delta()) % p.q;
        let mut forged = Vec::new();
        for v in &vals {
            forged.extend_from_slice(&v.to_be_bytes()[16 - k..]);
        }
        assert_eq!(forged.len(), d.len());
        assert!(verify_partial(&p, &key, &sum, &forged, &proof, 4, &TRUSTEE, 5).is_err(), "shifted partial");
        // and no proof can be made for it: its noise is far outside the bound
        assert!(prove_partial(&p, &secret, &key, &sum, &forged, 4, &TRUSTEE, 5, [5; 32]).unwrap_err().contains("noise"));
        // another trustee's key share
        let mut rng = StdRng::seed_from_u64(99);
        let mut r = vec![0u8; keygen_random_len(&p, 2)];
        rng.fill_bytes(&mut r);
        let (_, other_key) = keygen_share(&p, &crs_seed(&p), 2, &r);
        assert!(verify_partial(&p, &other_key, &sum, &d, &proof, 4, &TRUSTEE, 5).is_err(), "other key share");
        assert!(prove_partial(&p, &secret, &other_key, &sum, &d, 4, &TRUSTEE, 5, [6; 32]).is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "a debug build refuses to prove broken constraints; run with --release")]
    fn noise_past_the_bound_is_rejected() {
        // a malicious prover writes f = 2^flood_bits with 9 digits: the verifier's layout has 8, so the extra digit
        // lands on a row that must be zero
        let (p, secret, key, sum, _) = setup(1);
        let (_, s) = decode_secret(&p, &secret).unwrap();
        let (c1, _) = pqballot_wasm::try_decode_ciphertext(&sum, &p).unwrap();
        let q = p.q;
        let mut cs = 0u128;
        for j in 0..p.n {
            cs = match s[j] { 1 => (cs + c1[j]) % q, -1 => (cs + q - c1[j]) % q, _ => cs };
        }
        let f: u128 = 1 << p.flood_bits;
        let d_val = (cs + f) % q;
        let d = d_val.to_be_bytes()[16 - p.k()..].to_vec();
        assert!(prove_partial(&p, &secret, &key, &sum, &d, 4, &TRUSTEE, 0, [7; 32]).is_err());
        // build the forged trace by hand
        let digits = 8usize;
        let pk = pqballot_wasm::try_decode_public_key(&key, &p).unwrap();
        let lay = PLayout::new(p.n, 1, digits);
        let mut u = vec![0i32; lay.height];
        let mut e = vec![0i32; p.n];
        rows_of_a(&p, &pk.seed, |i, row| {
            let mut acc = pk.b[i];
            for j in 0..p.n {
                acc = match s[j] { 1 => (acc + q - row[j] as u128) % q, -1 => (acc + row[j] as u128) % q, _ => acc };
            }
            e[i] = centered(acc, q) as i32;
        });
        for j in 0..p.n {
            u[lay.s(0) + j] = s[j];
            u[lay.e(0) + j] = e[j];
        }
        // digit 8 (weight 32^8 = 2^40) on the first row after the noise digits, which the verifier treats as rho
        u[lay.f(0) + digits] = 1;
        let g = commitment_matrix(lay.height);
        let h: Vec<Val> = g.iter().map(|gk| gk.iter().zip(&u).fold(Val::ZERO, |acc, (&x, &ui)| acc + x * to_field(ui))).collect();
        let a = partial_alphas(&p, &key, &h, &sum, &d, 0, 4, &TRUSTEE, 0);
        let (mut air, sums) = build_partial_air(&p, &pk, &lay, 0, a, &c1, &[d_val]);
        // the prover's own weights give that row 2^40 * alpha^n, so the sums match ...
        let x = a.map(|al| al.exp_u64(p.n as u64));
        for k in 0..NUM_ALPHAS {
            air.periodic[P_W + k][lay.f(0) + digits] = x[k] * Val::new(1 << 40);
        }
        let trace = trace_of(&air, &u, lay.height);
        let pv = public_values(&sums, &h, &TRUSTEE, 4);
        let proved = std::panic::catch_unwind(|| prove(&config([1; 32], [2; 32]), &air, trace, &pv));
        assert!(matches!(proved, Ok(Ok(_))), "the forged trace satisfies the prover's own AIR, so a proof must exist");
        if let Ok(Ok(proof)) = proved {
            let bytes = postcard::to_allocvec(&Bundle { version: 1, chunks: vec![Envelope { version: 1, commitment: h.iter().map(|x| x.as_canonical_u64()).collect(), proof }] }).unwrap();
            // ... but the verifier's weights for that row are zero, so the proof fails
            assert!(verify_partial(&p, &key, &sum, &d, &bytes, 4, &TRUSTEE, 0).is_err());
        }
    }

    #[test]
    fn chain_check_refuses_wrong_shapes() {
        let (p, secret, key, sum, d) = setup(2);
        let proof = prove_partial(&p, &secret, &key, &sum, &d, 4, &TRUSTEE, 0, [8; 32]).unwrap();
        assert!(verify_partial_chain(&p, &key, &sum, &d, &proof, 4, &TRUSTEE, 0, false).unwrap_err().contains("not accepted"));
        assert!(verify_partial_chain(&p, &key, &sum[..sum.len() - 8], &d, &proof, 4, &TRUSTEE, 0, true).is_err());
        assert!(verify_partial_chain(&p, &key, &sum, &d[..8], &proof, 4, &TRUSTEE, 0, true).is_err());
        assert!(verify_partial_chain(&p, &key, &sum, &d, &proof[..proof.len() / 2], 4, &TRUSTEE, 0, true).is_err());
        assert!(verify_partial_chain(&p, &key, &sum, &d, &[], 4, &TRUSTEE, 0, true).is_err());
    }
}
