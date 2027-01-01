//! Hidden results for anonymous elections (spec section 20).
//!
//! The totals of an anonymous election are sums of public class points, so publishing them tells how many voters of
//! each class voted and how each class voted (section 19.5). A hidden-result election publishes only the outcome
//! (the winner, or why there is none) and a proof that it is the outcome of the encrypted sum:
//!
//! 1. **Committed partial decryptions.** Each trustee (or the member who publishes a set's share) proves, as in
//!    `partial.rs`, that its key share is the one confirmed before voting (`B = A S + E`), but instead of publishing
//!    `d = c1 S + f` it computes `d` inside the trace and publishes a Poseidon2 commitment
//!    `C = Poseidon2(d_a, d_b, salt_0, salt_1, PART, election, key, chunk)[0..4]` for every chunk of two slots. The
//!    salts (128 bits) hide `d`; the trustee sends `d` and the salts to the other trustees through the channel of
//!    section 16.
//! 2. **The outcome proof.** Any trustee that has every opening proves, with the openings as the secret witness,
//!    that they open the published commitments, that `v_l = c2_l - sum_s d_sl` is `T_l * Delta` plus noise below
//!    2^42 for 20-bit totals `T_l` (so `T_l` is the decryption), and that the claimed outcome follows from the totals
//!    by the contract's rules: turnout against the quorum first, then no votes, a tie, or a single winner, with the
//!    turnout at most the cast points and at least the candidates' sum. Nothing else about the totals is public.
//!
//! The trustees still learn the totals; any k of them could already decrypt a single ballot, so this asks no more
//! trust of them than the election already does.

use super::anon::{digest_to_bytes, digest_from_bytes, external, internal, permutation_rows, round_constant, row_selector, step, Digest4, Step, ROUND_ROWS};
use super::partial::{centered, check_partial_params, column_weights, decode_secret, rows_of_a, DIGIT_BITS, SLOTS_PER_PROOF};
use super::*;

/// Domain tag in the fifth lane of a partial-decryption commitment.
pub const DOM_PARTIAL: u64 = 0x5041_5254; // "PART"
/// Envelope version of a committed partial decryption and of an outcome proof.
pub const HIDDEN_VERSION: u8 = 1;
/// The outcome proof accepts decryption noise in [-2^NOISE_BITS, 2^NOISE_BITS). That window is 2^12 wider than
/// Delta = 2^44 - 2^12, so a total is unique only while |noise| < 2^43 - 2^12. The cap on partials
/// (MAX_DECRYPTION_SETS) guarantees it whatever the trustees do: each partial's proof bounds its flooding noise below
/// 2^40, so 6 partials move a total by less than 6 * 2^40, and the ballots' own noise stays below 1.6 * 2^40 with
/// precision < 2^20 (spec, section 20.5). So every honest sum fits the window, and no group of trustees can
/// either push a total out of it or make it decode to another total.
pub const NOISE_BITS: usize = 43;
/// Most partial decryptions (trustees, or sets for k-of-m) an election may have; EncryptedElection.MAX_SETS.
pub const MAX_DECRYPTION_SETS: usize = 6;
/// Bits of a total (the plaintext modulus t = 2^20).
const T_BITS: usize = 20;
/// Bits of a checked difference (quorum products stay below 2^35).
const R_BITS: usize = 40;
/// Most partial decryptions an outcome proof sums: the election's cap, which the soundness argument needs.
pub const MAX_SETS: usize = MAX_DECRYPTION_SETS;
/// BPS of EncryptedElection (turnout in basis points).
const BPS: u64 = 10_000;

// ---------------------------------------------------------------- the Poseidon2 gadget (as in anon.rs)

/// Periodic columns for permutations starting at `starts`: init, full and partial round selectors, then 8 round
/// constants.
fn poseidon_periodic(height: usize, starts: &[usize]) -> Vec<Vec<Val>> {
    let mut cols = vec![vec![Val::ZERO; height]; 11];
    for &s in starts {
        for o in 0..ROUND_ROWS {
            match step(o) {
                Step::Init => cols[0][s + o] = Val::ONE,
                Step::Full => cols[1][s + o] = Val::ONE,
                Step::Partial => cols[2][s + o] = Val::ONE,
                Step::None => {}
            }
            for k in 0..8 {
                cols[3 + k][s + o] = round_constant(o, k);
            }
        }
    }
    cols
}

/// Constrains the 24 columns from `cp` (state, (s + rc)^3, (s + rc)^7) with the 11 periodic columns from `pq`, and
/// returns the state.
fn eval_poseidon<AB: AirBuilder<F = Val>>(builder: &mut AB, local: &[AB::Var], next: &[AB::Var], per: &[AB::Expr], cp: usize, pq: usize) -> Vec<AB::Expr> {
    let l = |c: usize| -> AB::Expr { local[c].into() };
    let state: Vec<AB::Expr> = (0..8).map(|k| l(cp + k)).collect();
    let x: Vec<AB::Expr> = (0..8).map(|k| state[k].clone() + per[pq + 3 + k].clone()).collect();
    for k in 0..8 {
        let a = l(cp + 8 + k);
        builder.assert_zero(a.clone() - x[k].clone() * x[k].clone() * x[k].clone());
        builder.assert_zero(l(cp + 16 + k) - a.clone() * a * x[k].clone());
    }
    let mut init: [AB::Expr; 8] = std::array::from_fn(|k| state[k].clone());
    external(&mut init);
    let mut full: [AB::Expr; 8] = std::array::from_fn(|k| l(cp + 16 + k));
    external(&mut full);
    let mut part: [AB::Expr; 8] = std::array::from_fn(|k| if k == 0 { l(cp + 16) } else { x[k].clone() });
    internal(&mut part);
    let (qi, qf, qp) = (per[pq].clone(), per[pq + 1].clone(), per[pq + 2].clone());
    for k in 0..8 {
        let s_next: AB::Expr = next[cp + k].into();
        builder.when_transition().assert_zero(
            qi.clone() * (s_next.clone() - init[k].clone()) + qf.clone() * (s_next.clone() - full[k].clone()) + qp.clone() * (s_next - part[k].clone()),
        );
    }
    state
}

/// Writes a state and its two auxiliary powers into a row at `cp`, for the round constants of that row.
fn fill_poseidon(row: &mut [Val], cp: usize, st: &[Val; 8], rc: impl Fn(usize) -> Val) {
    for k in 0..8 {
        row[cp + k] = st[k];
        let x = st[k] + rc(k);
        let a = x * x * x;
        row[cp + 8 + k] = a;
        row[cp + 16 + k] = a * a * x;
    }
}

fn election_field(election: u64) -> Val {
    Val::new(election % (GOLDILOCKS as u64))
}

/// The commitment to a chunk's partial decryption (one or two slots; a missing second slot is 0).
pub fn partial_commitment(d: [Val; 2], salt: [Val; 2], election: u64, key_id: u32, chunk: usize) -> Digest4 {
    let o = super::anon::permute([d[0], d[1], salt[0], salt[1], Val::new(DOM_PARTIAL), election_field(election), Val::new(key_id as u64), Val::new(chunk as u64)]);
    [o[0], o[1], o[2], o[3]]
}

// ---------------------------------------------------------------- committed partial decryptions

/// Extra main columns after the ballot AIR's: the two running sums that rebuild d, then the Poseidon2 columns.
const HC_D: usize = WIDTH;
const HC_P: usize = WIDTH + 2;
const HWIDTH: usize = HC_P + 24;
/// Extra periodic columns: d's weights (c1 on S rows, radix powers on noise digits), the Poseidon2 columns, the
/// input and the output row.
const HP_DW: usize = NUM_PERIODIC;
const HP_Q: usize = HP_DW + 2;
const HP_QIN: usize = HP_Q + 11;
const HP_QOUT: usize = HP_QIN + 1;
/// Extra public values: the key's id (trustee index, or set mask), the chunk and the commitment.
const HPV_KEY: usize = NUM_PV;
const HPV_CHUNK: usize = NUM_PV + 1;
const HPV_COM: usize = NUM_PV + 2;
const HNUM_PV: usize = NUM_PV + 6;

pub struct HiddenPartialAir {
    periodic: Vec<Vec<Val>>,
}

impl BaseAir<Val> for HiddenPartialAir {
    fn width(&self) -> usize {
        HWIDTH
    }
    fn num_public_values(&self) -> usize {
        HNUM_PV
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for HiddenPartialAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let pv: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();

        // --- the ballot AIR's witness column, ranges and running sums (lib.rs), unchanged
        let u: AB::Expr = local[C_U].into();
        let sign: AB::Expr = local[C_SIGN].into();
        builder.assert_bool(sign.clone());
        let mut mag = AB::Expr::ZERO;
        for k in 0..MAX_MAG_BITS {
            let b: AB::Expr = local[C_BITS + k].into();
            builder.assert_bool(b.clone());
            mag += b * AB::Expr::from_u64(1 << k);
        }
        builder.assert_eq(u.clone(), (AB::Expr::ONE - sign.clone() * AB::Expr::TWO) * mag);
        let (is_r, is_e, is_m, is_rho) = (per[P_IS_R].clone(), per[P_IS_E].clone(), per[P_IS_M].clone(), per[P_IS_RHO].clone());
        for k in 1..MAX_MAG_BITS {
            let b: AB::Expr = local[C_BITS + k].into();
            builder.assert_zero((is_r.clone() + is_m.clone() + is_rho.clone()) * b);
        }
        builder.assert_zero(is_e.clone() * local[C_BITS + 5].into());
        builder.assert_zero(is_m.clone() * sign);
        let padding = AB::Expr::ONE - is_r - is_e - is_m.clone() - is_rho;
        builder.assert_zero(padding * u.clone());
        let mut sums: Vec<(usize, AB::Expr)> = std::iter::once((C_MSUM, is_m))
            .chain((0..NUM_ALPHAS).map(|a| (C_S + a, per[P_W + a].clone())))
            .chain((0..COMMIT_ROWS).map(|k| (C_H + k, per[P_G + k].clone())))
            .collect();
        // --- d = c1 S + f for each of the chunk's slots, rebuilt in the trace
        sums.extend((0..2).map(|t| (HC_D + t, per[HP_DW + t].clone())));
        for (col, weight) in &sums {
            let t: AB::Expr = local[*col].into();
            let t_next: AB::Expr = next[*col].into();
            builder.when_first_row().assert_zero(t.clone());
            builder.when_transition().assert_eq(t_next, t + u.clone() * weight.clone());
        }
        {
            let mut last = builder.when_last_row();
            let msum: AB::Expr = local[C_MSUM].into();
            last.assert_zero(msum.clone() * (msum - AB::Expr::ONE));
            for a in 0..NUM_ALPHAS {
                last.assert_eq(local[C_S + a], pv[PV_C + a].clone());
            }
            for k in 0..COMMIT_ROWS {
                last.assert_eq(local[C_H + k], pv[PV_H + k].clone());
            }
        }

        // --- the commitment: Poseidon2(d_a, d_b, salt, salt, PART, election, key, chunk), first four lanes out
        let state = eval_poseidon(builder, &local, &next, &per, HC_P, HP_Q);
        let (qin, qout) = (per[HP_QIN].clone(), per[HP_QOUT].clone());
        for t in 0..2 {
            let d: AB::Expr = local[HC_D + t].into();
            builder.assert_zero(qin.clone() * (state[t].clone() - d));
        }
        builder.assert_zero(qin.clone() * (state[4].clone() - AB::Expr::from_u64(DOM_PARTIAL)));
        builder.assert_zero(qin.clone() * (state[5].clone() - pv[PV_ELECTION].clone()));
        builder.assert_zero(qin.clone() * (state[6].clone() - pv[HPV_KEY].clone()));
        builder.assert_zero(qin * (state[7].clone() - pv[HPV_CHUNK].clone()));
        for k in 0..4 {
            builder.assert_zero(qout.clone() * (state[k].clone() - pv[HPV_COM + k].clone()));
        }
    }
}

struct HLayout {
    n: usize,
    slots: usize,
    digits: usize,
    height: usize,
}

impl HLayout {
    fn new(n: usize, slots: usize, digits: usize) -> Self {
        let used = 2 * n * slots + digits * slots + RHO_LEN + ROUND_ROWS;
        HLayout { n, slots, digits, height: (used + 1).next_power_of_two() }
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
    fn perm(&self) -> usize {
        self.rho() + RHO_LEN
    }
}

#[allow(clippy::too_many_arguments)]
fn hidden_alphas(p: &Params, key_bytes: &[u8], h: &[Val], ciphertext: &[u8], com: &Digest4, chunk: usize, election: u64, trustee: &[u8; 20], key_id: u32) -> [Val; NUM_ALPHAS] {
    let key_hash = Keccak256::digest(key_bytes);
    let ct_hash = Keccak256::digest(ciphertext);
    [1u8, 2, 3].map(|a| {
        let mut k = Keccak256::new();
        Digest::update(&mut k, b"universitas-hidden-partial-alpha-v1");
        Digest::update(&mut k, [a]);
        Digest::update(&mut k, p.to_bytes());
        Digest::update(&mut k, key_hash);
        Digest::update(&mut k, ct_hash);
        Digest::update(&mut k, digest_to_bytes(com));
        Digest::update(&mut k, (chunk as u32).to_le_bytes());
        Digest::update(&mut k, election.to_le_bytes());
        Digest::update(&mut k, trustee);
        Digest::update(&mut k, key_id.to_le_bytes());
        for x in h {
            Digest::update(&mut k, x.as_canonical_u64().to_le_bytes());
        }
        let digest = k.finalize();
        let mut x = shake(&[&digest]);
        field_from(&mut x)
    })
}

/// The AIR for one chunk (slots `first .. first + lay.slots`) and the expected weighted sums: only `B = A S + E`
/// enters the alpha check; d is rebuilt from S and f by its own running sums and committed.
fn build_hidden_partial_air(p: &Params, pk: &PublicKey, lay: &HLayout, first: usize, alphas: [Val; NUM_ALPHAS], c1: &[u128]) -> (HiddenPartialAir, [Val; NUM_ALPHAS]) {
    let (n, l_all) = (lay.n, pk.slots);
    let v = column_weights(p, &pk.seed, alphas, &vec![0u128; n]); // A only: d is not in the check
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
    for a in 0..NUM_ALPHAS {
        let alpha = alphas[a];
        let alpha_n1 = alpha.exp_u64(n as u64 + 1);
        let mut off = Val::ONE;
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
            off *= alpha_n1;
        }
    }
    let mut periodic = vec![is_r, is_e, vec![Val::ZERO; hgt], selector(hgt, lay.rho()..lay.rho() + RHO_LEN)];
    periodic.extend(w);
    periodic.extend(commitment_matrix(hgt));
    debug_assert_eq!(periodic.len(), NUM_PERIODIC);
    let radix = Val::new(1 << DIGIT_BITS);
    for t in 0..2 {
        let mut dw = vec![Val::ZERO; hgt];
        if t < lay.slots {
            for j in 0..n {
                dw[lay.s(t) + j] = Val::new(c1[j] as u64);
            }
            let mut scale = Val::ONE;
            for k in 0..lay.digits {
                dw[lay.f(t) + k] = scale;
                scale *= radix;
            }
        }
        periodic.push(dw);
    }
    periodic.extend(poseidon_periodic(hgt, &[lay.perm()]));
    periodic.push(row_selector(hgt, std::iter::once(lay.perm())));
    periodic.push(row_selector(hgt, std::iter::once(lay.perm() + ROUND_ROWS - 1)));
    (HiddenPartialAir { periodic }, sums)
}

fn hidden_public_values(sums: &[Val; NUM_ALPHAS], h: &[Val], trustee: &[u8; 20], election: u64, key_id: u32, chunk: usize, com: &Digest4) -> Vec<Val> {
    let mut pv = public_values(sums, h, trustee, election);
    pv.push(Val::new(key_id as u64));
    pv.push(Val::new(chunk as u64));
    pv.extend_from_slice(com);
    pv
}

#[derive(serde::Serialize, serde::Deserialize)]
struct HBundle {
    version: u8,
    chunks: Vec<Envelope>,
}

/// A trustee's committed partial decryption: one commitment and one pair of salts per chunk of two slots, and the
/// proof. `d` and `salts` are the opening, for the other trustees only.
pub struct HiddenPartial {
    pub commitments: Vec<[u8; 32]>,
    pub salts: Vec<[u64; 2]>,
    pub proof: Vec<u8>,
}

/// Proves that the commitments open to `partial` (the trustee's partial decryption, L elements as the public
/// scheme's bytes), and that `partial` is `c1 S + f` for the key share `secret` whose public half is `key`, for the
/// encrypted sum `ciphertext`. `key_id` is the trustee's index when every trustee decrypts, or the set mask for k-of-m
/// trustees. `seed` is 32 secret random bytes; the salts come from it.
#[allow(clippy::too_many_arguments)]
pub fn prove_hidden_partial(p: &Params, secret: &[u8], key: &[u8], ciphertext: &[u8], partial: &[u8], election: u64, trustee: &[u8; 20], key_id: u32, seed: [u8; 32]) -> Result<HiddenPartial, String> {
    let digits = check_partial_params(p)?;
    let pk = pqballot_wasm::try_decode_public_key(key, p).ok_or("malformed public share")?;
    let (slots, s) = decode_secret(p, secret)?;
    let (c1, c2) = pqballot_wasm::try_decode_ciphertext(ciphertext, p).ok_or("malformed encrypted sum")?;
    let d = pqballot_wasm::try_from_bytes(partial, slots, p).ok_or("malformed partial decryption")?;
    if pk.slots != slots || c2.len() != slots {
        return Err("key, secret and sum disagree on the number of candidates".into());
    }
    let (n, q) = (p.n, p.q);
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
    let (mut chunks, mut commitments, mut salts) = (Vec::new(), Vec::new(), Vec::new());
    for (c, first) in (0..slots).step_by(SLOTS_PER_PROOF).enumerate() {
        let count = SLOTS_PER_PROOF.min(slots - first);
        let lay = HLayout::new(n, count, digits);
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
            let mut m = f[l].unsigned_abs();
            for k in 0..digits {
                let dg = (m & 31) as i32;
                u[lay.f(t) + k] = if neg { -dg } else { dg };
                m >>= DIGIT_BITS;
            }
        }
        u[lay.rho()..lay.rho() + RHO_LEN].copy_from_slice(&rho);
        let g = commitment_matrix(lay.height);
        let h: Vec<Val> = g.iter().map(|gk| gk.iter().zip(&u).fold(Val::ZERO, |acc, (&x, &ui)| acc + x * to_field(ui))).collect();
        let salt = [Val::new(rng.next_u64() % (GOLDILOCKS as u64)), Val::new(rng.next_u64() % (GOLDILOCKS as u64))];
        let dv = [Val::new(d[first] as u64), if count == 2 { Val::new(d[first + 1] as u64) } else { Val::ZERO }];
        let com = partial_commitment(dv, salt, election, key_id, c);
        let a = hidden_alphas(p, key, &h, ciphertext, &com, c, election, trustee, key_id);
        let (air, sums) = build_hidden_partial_air(p, &pk, &lay, first, a, &c1);
        let input = [dv[0], dv[1], salt[0], salt[1], Val::new(DOM_PARTIAL), election_field(election), Val::new(key_id as u64), Val::new(c as u64)];
        let trace = hidden_partial_trace(&air, &u, lay.height, lay.perm(), input);
        let pv = hidden_public_values(&sums, &h, trustee, election, key_id, c, &com);
        let mut mmcs_seed = [0u8; 32];
        let mut pcs_seed = [0u8; 32];
        rng.fill_bytes(&mut mmcs_seed);
        rng.fill_bytes(&mut pcs_seed);
        let proof = prove(&config(mmcs_seed, pcs_seed), &air, trace, &pv).map_err(|e| format!("proving failed: {e:?}"))?;
        chunks.push(Envelope { version: HIDDEN_VERSION, commitment: h.iter().map(|x| x.as_canonical_u64()).collect(), proof });
        commitments.push(digest_to_bytes(&com));
        salts.push([salt[0].as_canonical_u64(), salt[1].as_canonical_u64()]);
    }
    let proof = postcard::to_allocvec(&HBundle { version: HIDDEN_VERSION, chunks }).map_err(|e| e.to_string())?;
    Ok(HiddenPartial { commitments, salts, proof })
}

fn hidden_partial_trace(air: &HiddenPartialAir, u: &[i32], height: usize, perm: usize, input: [Val; 8]) -> RowMajorMatrix<Val> {
    let base = super::partial::trace_of(&BallotAir { periodic: air.periodic[..NUM_PERIODIC].to_vec() }, u, height);
    let rows = permutation_rows(input);
    let per = &air.periodic;
    let mut values = Val::zero_vec(height * HWIDTH);
    let mut dsum = [Val::ZERO; 2];
    for i in 0..height {
        let row = &mut values[i * HWIDTH..(i + 1) * HWIDTH];
        row[..WIDTH].copy_from_slice(&base.values[i * WIDTH..(i + 1) * WIDTH]);
        row[HC_D] = dsum[0];
        row[HC_D + 1] = dsum[1];
        let uf = to_field(u[i]);
        for t in 0..2 {
            dsum[t] += uf * per[HP_DW + t][i];
        }
        let st = if i >= perm && i < perm + ROUND_ROWS { rows[i - perm] } else { [Val::ZERO; 8] };
        fill_poseidon(row, HC_P, &st, |k| per[HP_Q + 3 + k][i]);
    }
    RowMajorMatrix::new(values, HWIDTH)
}

/// Checks a committed partial decryption: `commitments` are 32 bytes per chunk of two slots.
#[allow(clippy::too_many_arguments)]
pub fn verify_hidden_partial(p: &Params, key: &[u8], ciphertext: &[u8], commitments: &[u8], proof: &[u8], election: u64, trustee: &[u8; 20], key_id: u32) -> Result<(), String> {
    std::panic::catch_unwind(|| verify_hidden_partial_inner(p, key, ciphertext, commitments, proof, election, trustee, key_id))
        .unwrap_or_else(|_| Err("malformed key, sum, commitments or proof".into()))
}

/// The chain's check: fixed parameters, keys on the CRS, exact sizes and proof shapes before any heavy work.
#[allow(clippy::too_many_arguments)]
pub fn verify_hidden_partial_chain(p: &Params, key: &[u8], ciphertext: &[u8], commitments: &[u8], proof: &[u8], election: u64, trustee: &[u8; 20], key_id: u32, allow_dev: bool) -> Result<(), String> {
    std::panic::catch_unwind(|| {
        let allowed = p.to_bytes() == CHAIN_PARAMS.to_bytes() || (allow_dev && p.to_bytes() == DEV_PARAMS.to_bytes());
        if !allowed {
            return Err("parameters not accepted on chain".to_string());
        }
        if proof.len() > super::partial::MAX_PARTIAL_PROOF_BYTES {
            return Err("proof too large".into());
        }
        let pk = pqballot_wasm::try_decode_public_key(key, p).ok_or("malformed public share")?;
        if pk.slots == 0 || pk.slots > MAX_SLOTS + 1 {
            return Err("number of slots out of range".into());
        }
        if pk.seed.as_slice() != crs_seed(p).as_slice() {
            return Err("public share does not use the common reference string".into());
        }
        if ciphertext.len() != 16 + (p.n + pk.slots) * p.k() || commitments.len() != 32 * pk.slots.div_ceil(SLOTS_PER_PROOF) {
            return Err("sum or commitments have the wrong length".into());
        }
        let bundle: HBundle = postcard::from_bytes(proof).map_err(|e| format!("bad proof encoding: {e}"))?;
        if bundle.chunks.len() != pk.slots.div_ceil(SLOTS_PER_PROOF) {
            return Err("proof has the wrong number of parts".into());
        }
        for env in &bundle.chunks {
            let ov = &env.proof.opened_values;
            let next_ok = ov.trace_next.as_ref().map_or(false, |t| t.len() == HWIDTH);
            if ov.trace_local.len() != HWIDTH || !next_ok || ov.quotient_chunks.is_empty() || ov.quotient_chunks.len() > 16 || ov.quotient_chunks.iter().any(|c| c.len() > 64) {
                return Err("proof has the wrong shape".into());
            }
        }
        verify_hidden_partial_inner(p, key, ciphertext, commitments, proof, election, trustee, key_id)
    })
    .unwrap_or_else(|_| Err("malformed key, sum, commitments or proof".into()))
}

#[allow(clippy::too_many_arguments)]
fn verify_hidden_partial_inner(p: &Params, key: &[u8], ciphertext: &[u8], commitments: &[u8], proof: &[u8], election: u64, trustee: &[u8; 20], key_id: u32) -> Result<(), String> {
    let digits = check_partial_params(p)?;
    if key.len() > 64 << 20 || ciphertext.len() > 16 << 20 || proof.len() > super::partial::MAX_PARTIAL_PROOF_BYTES {
        return Err("input too large".into());
    }
    let pk = pqballot_wasm::try_decode_public_key(key, p).ok_or("malformed public share")?;
    let (c1, c2) = pqballot_wasm::try_decode_ciphertext(ciphertext, p).ok_or("malformed encrypted sum")?;
    if pk.slots == 0 || pk.slots > MAX_SLOTS + 1 || c2.len() != pk.slots {
        return Err("key and sum disagree on the number of slots".into());
    }
    let chunks = pk.slots.div_ceil(SLOTS_PER_PROOF);
    if commitments.len() != 32 * chunks {
        return Err("one 32-byte commitment per chunk of two slots".into());
    }
    let bundle: HBundle = postcard::from_bytes(proof).map_err(|e| format!("bad proof encoding: {e}"))?;
    if bundle.version != HIDDEN_VERSION || bundle.chunks.len() != chunks {
        return Err("bad proof header".into());
    }
    for (c, env) in bundle.chunks.iter().enumerate() {
        if env.version != HIDDEN_VERSION || env.commitment.len() != COMMIT_ROWS || env.commitment.iter().any(|&x| x as u128 >= GOLDILOCKS) {
            return Err("bad proof header".into());
        }
        let first = c * SLOTS_PER_PROOF;
        let lay = HLayout::new(p.n, SLOTS_PER_PROOF.min(pk.slots - first), digits);
        if env.proof.degree_bits != lay.height.trailing_zeros() as usize + 1 {
            return Err("proof has the wrong trace height".into());
        }
        let com = digest_from_bytes(&commitments[32 * c..32 * c + 32])?;
        let h: Vec<Val> = env.commitment.iter().map(|&x| Val::new(x)).collect();
        let a = hidden_alphas(p, key, &h, ciphertext, &com, c, election, trustee, key_id);
        let (air, sums) = build_hidden_partial_air(p, &pk, &lay, first, a, &c1);
        let pv = hidden_public_values(&sums, &h, trustee, election, key_id, c, &com);
        verify(&config([0; 32], [0; 32]), &air, &env.proof, &pv).map_err(|e| format!("invalid proof (slots from {first}): {e:?}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------- the outcome proof

/// What an election's totals decide, by EncryptedElection's rules for anonymous elections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// One candidate has more points than every other.
    Decided { winner: usize },
    /// turnout * 10,000 < precision * turnoutBps.
    LowTurnout,
    /// The most points, above zero, are shared by `first` and `second` (and maybe others).
    Tie { first: usize, second: usize },
    /// Quorum met but no candidate has a point (every ballot blank).
    NoVotes,
}

impl Outcome {
    /// The contract's view: [code, a, b] with code 0 decided, 1 low turnout, 2 tie, 3 no votes.
    pub fn to_bytes(&self) -> [u8; 3] {
        match *self {
            Outcome::Decided { winner } => [0, winner as u8, 0],
            Outcome::LowTurnout => [1, 0, 0],
            Outcome::Tie { first, second } => [2, first as u8, second as u8],
            Outcome::NoVotes => [3, 0, 0],
        }
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        match b {
            [0, w, 0] => Ok(Outcome::Decided { winner: *w as usize }),
            [1, 0, 0] => Ok(Outcome::LowTurnout),
            [2, a, b] if a < b => Ok(Outcome::Tie { first: *a as usize, second: *b as usize }),
            [3, 0, 0] => Ok(Outcome::NoVotes),
            _ => Err("unknown outcome".into()),
        }
    }
}

/// The public side of an outcome proof. `sets` lists, in the order the chain keeps them, each published partial
/// decryption's key id and its commitments (one per chunk of two slots).
#[derive(Clone, Debug, PartialEq)]
pub struct TallyStatement {
    pub outcome: Outcome,
    pub cast_points: u64,
    pub precision: u32,
    pub turnout_bps: u16,
    pub sets: Vec<(u32, Vec<Digest4>)>,
}

impl TallyStatement {
    /// `[3-byte outcome][u64 castPoints][u32 precision][u16 turnoutBps][u8 sets]` then, per set,
    /// `[u32 key id][32-byte commitment per chunk]`, all big-endian; `chunks` follows from the sum's slots.
    pub fn from_bytes(b: &[u8], chunks: usize) -> Result<Self, String> {
        if b.len() < 18 {
            return Err("statement too short".into());
        }
        let outcome = Outcome::from_bytes(&b[0..3])?;
        let cast_points = u64::from_be_bytes(b[3..11].try_into().unwrap());
        let precision = u32::from_be_bytes(b[11..15].try_into().unwrap());
        let turnout_bps = u16::from_be_bytes(b[15..17].try_into().unwrap());
        let n = b[17] as usize;
        let per = 4 + 32 * chunks;
        if n == 0 || n > MAX_SETS || b.len() != 18 + n * per {
            return Err("statement has the wrong size".into());
        }
        let mut sets = Vec::with_capacity(n);
        for s in 0..n {
            let o = 18 + s * per;
            let key = u32::from_be_bytes(b[o..o + 4].try_into().unwrap());
            let coms = (0..chunks).map(|c| digest_from_bytes(&b[o + 4 + 32 * c..o + 36 + 32 * c])).collect::<Result<Vec<_>, _>>()?;
            sets.push((key, coms));
        }
        Ok(TallyStatement { outcome, cast_points, precision, turnout_bps, sets })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.outcome.to_bytes().to_vec();
        out.extend_from_slice(&self.cast_points.to_be_bytes());
        out.extend_from_slice(&self.precision.to_be_bytes());
        out.extend_from_slice(&self.turnout_bps.to_be_bytes());
        out.push(self.sets.len() as u8);
        for (key, coms) in &self.sets {
            out.extend_from_slice(&key.to_be_bytes());
            for c in coms {
                out.extend_from_slice(&digest_to_bytes(c));
            }
        }
        out
    }

    fn digest(&self, p: &Params, ciphertext: &[u8], election: u64) -> [Val; 4] {
        let mut k = Keccak256::new();
        Digest::update(&mut k, b"universitas-outcome-v1");
        Digest::update(&mut k, p.to_bytes());
        Digest::update(&mut k, Keccak256::digest(ciphertext));
        Digest::update(&mut k, election.to_le_bytes());
        Digest::update(&mut k, self.to_bytes());
        let d = k.finalize();
        [0, 1, 2, 3].map(|i| Val::new(u64::from_le_bytes(d[8 * i..8 * i + 8].try_into().unwrap()) % (GOLDILOCKS as u64)))
    }
}

// main columns
const TC_P: usize = 0; // 24 Poseidon2 columns
const TC_A: usize = 24; // 2 chunk accumulators: the sum of the sets' d for the chunk's two slots
const TC_T: usize = 26;
const TC_TB: usize = 27; // T_BITS
const TC_NB: usize = TC_TB + T_BITS; // NOISE_BITS + 1
const TC_RB: usize = TC_NB + NOISE_BITS + 1; // R_BITS
const TC_TW: usize = TC_RB + R_BITS; // the winner's (or tie's) total, constant
const TC_TURN: usize = TC_TW + 1; // the turnout, constant
const TC_SUMT: usize = TC_TURN + 1; // running sum of the candidates' totals
pub const TALLY_WIDTH: usize = TC_SUMT + 1;
// periodic columns
const TP_Q: usize = 0; // 11 Poseidon2 columns
const TP_QIN: usize = 11;
const TP_RST: usize = 12;
const TP_QOUT: usize = 13;
const TP_FIX: usize = 14; // 4: lanes 4..8 of each permutation's input
const TP_EXP: usize = 18; // 4: each permutation's expected output (the published commitment)
const TP_QS: usize = 22; // 2: slot rows reading accumulator 0 or 1
const TP_C2: usize = 24;
const TP_CAND: usize = 25;
const TP_TURN: usize = 26;
const TP_RC: usize = 27; // range check on: K_TW TW + K_T T + K_TURN TURN + K_SUMT SUMT + K_C in [0, 2^R_BITS)
const TP_K: usize = 28; // 5 coefficients
const TP_Z: usize = 33; // zero check on: Z_TW TW + Z_T T + Z_C = 0
const TP_ZK: usize = 34; // 3 coefficients
const TALLY_PERIODIC: usize = 37;

pub struct TallyAir {
    periodic: Vec<Vec<Val>>,
    delta: u64,
}

impl BaseAir<Val> for TallyAir {
    fn width(&self) -> usize {
        TALLY_WIDTH
    }
    fn num_public_values(&self) -> usize {
        4
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for TallyAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let l = |c: usize| -> AB::Expr { local[c].into() };
        let nx = |c: usize| -> AB::Expr { next[c].into() };

        // openings: each permutation hashes a set's d for one chunk with its salts and must give its commitment
        let state = eval_poseidon(builder, &local, &next, &per, TC_P, TP_Q);
        let (qin, qout, rst) = (per[TP_QIN].clone(), per[TP_QOUT].clone(), per[TP_RST].clone());
        for k in 0..4 {
            builder.assert_zero(qin.clone() * (state[4 + k].clone() - per[TP_FIX + k].clone()));
            builder.assert_zero(qout.clone() * (state[k].clone() - per[TP_EXP + k].clone()));
        }
        // the chunk's sums over the sets, restarted at each chunk's first permutation
        for t in 0..2 {
            builder.when_first_row().assert_zero(l(TC_A + t));
            builder.when_transition().assert_eq(nx(TC_A + t), (AB::Expr::ONE - rst.clone()) * l(TC_A + t) + qin.clone() * state[t].clone());
        }

        // bits
        let bits = |from: usize, count: usize| -> AB::Expr {
            let mut v = AB::Expr::ZERO;
            for k in 0..count {
                v += l(from + k) * AB::Expr::from_u64(1 << k);
            }
            v
        };
        for c in TC_TB..TC_TW {
            builder.assert_bool(l(c));
        }
        let t = l(TC_T);
        builder.assert_eq(t.clone(), bits(TC_TB, T_BITS));

        // a slot: c2 - sum of d is T * Delta plus noise below 2^42
        let (qs0, qs1) = (per[TP_QS].clone(), per[TP_QS + 1].clone());
        let v = per[TP_C2].clone() - qs0.clone() * l(TC_A) - qs1.clone() * l(TC_A + 1);
        let noise = v - t.clone() * AB::Expr::from_u64(self.delta) + AB::Expr::from_u64(1 << NOISE_BITS);
        builder.assert_zero((qs0 + qs1) * (noise - bits(TC_NB, NOISE_BITS + 1)));

        // the winner's total and the turnout are the same on every row; the candidates' totals add up
        builder.when_transition().assert_eq(nx(TC_TW), l(TC_TW));
        builder.when_transition().assert_eq(nx(TC_TURN), l(TC_TURN));
        builder.when_first_row().assert_zero(l(TC_SUMT));
        builder.when_transition().assert_eq(nx(TC_SUMT), l(TC_SUMT) + per[TP_CAND].clone() * t.clone());
        builder.assert_zero(per[TP_TURN].clone() * (t.clone() - l(TC_TURN)));

        // the outcome's comparisons, written by the verifier from the claimed outcome
        let k = |i: usize| per[TP_K + i].clone();
        let checked = k(0) * l(TC_TW) + k(1) * t.clone() + k(2) * l(TC_TURN) + k(3) * l(TC_SUMT) + k(4);
        builder.assert_zero(per[TP_RC].clone() * (checked - bits(TC_RB, R_BITS)));
        let z = |i: usize| per[TP_ZK + i].clone();
        builder.assert_zero(per[TP_Z].clone() * (z(0) * l(TC_TW) + z(1) * t + z(2)));
    }
}

struct TallyLayout {
    slots: usize,
    chunks: usize,
    sets: usize,
    height: usize,
}

impl TallyLayout {
    fn new(slots: usize, sets: usize) -> Self {
        let chunks = slots.div_ceil(SLOTS_PER_PROOF);
        let used = chunks * sets * ROUND_ROWS + slots + 3;
        TallyLayout { slots, chunks, sets, height: (used + 1).next_power_of_two().max(256) }
    }
    /// First row of chunk c's block: its permutations, then its slot rows.
    fn block(&self, c: usize) -> usize {
        c * (self.sets * ROUND_ROWS + SLOTS_PER_PROOF)
    }
    fn perm(&self, c: usize, s: usize) -> usize {
        self.block(c) + s * ROUND_ROWS
    }
    fn slot(&self, l: usize) -> usize {
        self.block(l / SLOTS_PER_PROOF) + self.sets * ROUND_ROWS + l % SLOTS_PER_PROOF
    }
    fn checks(&self) -> usize {
        self.block(self.chunks - 1) + self.sets * ROUND_ROWS + (self.slots - (self.chunks - 1) * SLOTS_PER_PROOF)
    }
}

fn neg(x: u64) -> Val {
    -Val::new(x)
}

fn build_tally_air(p: &Params, c2: &[u128], election: u64, st: &TallyStatement, lay: &TallyLayout) -> Result<TallyAir, String> {
    let h = lay.height;
    let slots = lay.slots;
    let candidates = slots - 1;
    let starts: Vec<usize> = (0..lay.chunks).flat_map(|c| (0..lay.sets).map(move |s| (c, s))).map(|(c, s)| lay.perm(c, s)).collect();
    let mut per = poseidon_periodic(h, &starts);
    per.resize(TALLY_PERIODIC, Vec::new());
    for col in per.iter_mut().skip(11) {
        *col = vec![Val::ZERO; h];
    }
    for c in 0..lay.chunks {
        for (s, (key, coms)) in st.sets.iter().enumerate() {
            let r = lay.perm(c, s);
            per[TP_QIN][r] = Val::ONE;
            if s == 0 {
                per[TP_RST][r] = Val::ONE;
            }
            per[TP_QOUT][r + ROUND_ROWS - 1] = Val::ONE;
            let fix = [Val::new(DOM_PARTIAL), election_field(election), Val::new(*key as u64), Val::new(c as u64)];
            for k in 0..4 {
                per[TP_FIX + k][r] = fix[k];
                per[TP_EXP + k][r + ROUND_ROWS - 1] = coms[c][k];
            }
        }
    }
    for l in 0..slots {
        let r = lay.slot(l);
        per[TP_QS + l % SLOTS_PER_PROOF][r] = Val::ONE;
        per[TP_C2][r] = Val::new(c2[l] as u64);
        if l < candidates {
            per[TP_CAND][r] = Val::ONE;
        } else {
            per[TP_TURN][r] = Val::ONE;
        }
    }
    // range check: k0 TW + k1 T + k2 TURN + k3 SUMT + k4 >= 0; zero check: z0 TW + z1 T + z2 = 0
    let range = |per: &mut Vec<Vec<Val>>, r: usize, k: [Val; 5]| {
        per[TP_RC][r] = Val::ONE;
        for i in 0..5 {
            per[TP_K + i][r] = k[i];
        }
    };
    let zero = |per: &mut Vec<Vec<Val>>, r: usize, z: [Val; 3]| {
        per[TP_Z][r] = Val::ONE;
        for i in 0..3 {
            per[TP_ZK + i][r] = z[i];
        }
    };
    let (one, nil) = (Val::ONE, Val::ZERO);
    let is_winner_total = [-Val::ONE, Val::ONE, nil]; // T - TW = 0
    match st.outcome {
        Outcome::Decided { winner } => {
            if winner >= candidates {
                return Err("no such candidate".into());
            }
            for l in 0..candidates {
                let r = lay.slot(l);
                if l == winner {
                    zero(&mut per, r, is_winner_total);
                } else {
                    range(&mut per, r, [one, -one, nil, nil, -one]); // TW - T - 1 >= 0
                }
            }
        }
        Outcome::Tie { first, second } => {
            if first >= second || second >= candidates {
                return Err("no such candidates".into());
            }
            for l in 0..candidates {
                let r = lay.slot(l);
                if l == first || l == second {
                    zero(&mut per, r, is_winner_total);
                } else if l < second {
                    // first and second are the two lowest tied indexes: every other index below second is short of TW
                    range(&mut per, r, [one, -one, nil, nil, -one]); // TW - T - 1 >= 0
                } else {
                    range(&mut per, r, [one, -one, nil, nil, nil]); // TW - T >= 0
                }
            }
            range(&mut per, lay.slot(first), [one, nil, nil, nil, -one]); // TW >= 1
        }
        Outcome::NoVotes => {
            for l in 0..candidates {
                zero(&mut per, lay.slot(l), [nil, one, nil]); // T = 0
            }
        }
        Outcome::LowTurnout => {}
    }
    let c = lay.checks();
    range(&mut per, c, [nil, nil, -one, nil, Val::new(st.cast_points)]); // castPoints - TURN >= 0
    range(&mut per, c + 1, [nil, nil, one, -one, nil]); // TURN - SUMT >= 0
    let quorum = st.precision as u64 * st.turnout_bps as u64;
    if st.outcome == Outcome::LowTurnout {
        if quorum == 0 {
            return Err("a zero quorum cannot be missed".into());
        }
        range(&mut per, c + 2, [nil, nil, neg(BPS), nil, Val::new(quorum - 1)]); // quorum - 1 - BPS TURN >= 0
    } else {
        range(&mut per, c + 2, [nil, nil, Val::new(BPS), nil, neg(quorum)]); // BPS TURN - quorum >= 0
    }
    let _ = p;
    Ok(TallyAir { periodic: per, delta: p.delta() as u64 })
}

/// One published partial decryption as its publisher opens it to the other trustees: its key id, d per slot (the
/// public scheme's partial-decryption bytes) and the salts per chunk.
#[derive(Clone)]
pub struct Opening {
    pub key_id: u32,
    pub partial: Vec<u8>,
    pub salts: Vec<[u64; 2]>,
}

/// What the openings decrypt to: the totals (the last is the turnout) and the outcome by the contract's rules.
pub fn decide(p: &Params, ciphertext: &[u8], openings: &[Opening], precision: u32, turnout_bps: u16) -> Result<(Vec<u64>, Outcome), String> {
    let (_, c2) = pqballot_wasm::try_decode_ciphertext(ciphertext, p).ok_or("malformed encrypted sum")?;
    let slots = c2.len();
    if slots < 3 {
        return Err("an anonymous election has at least two candidates and the turnout".into());
    }
    let q = p.q;
    let mut totals = Vec::with_capacity(slots);
    for l in 0..slots {
        let mut v = c2[l];
        for o in openings {
            let d = pqballot_wasm::try_from_bytes(&o.partial, slots, p).ok_or("malformed opening")?;
            v = (v + q - d[l]) % q;
        }
        let t = ((v * p.t * 2 + q) / (2 * q)) % p.t; // round(v t / q)
        let noise = centered((v + q - (t * p.delta()) % q) % q, q);
        if noise.unsigned_abs() >= 1u128 << NOISE_BITS {
            return Err("the openings do not decrypt the sum (noise too large)".into());
        }
        totals.push(t as u64);
    }
    let candidates = slots - 1;
    let turnout = totals[candidates];
    if turnout * BPS < precision as u64 * turnout_bps as u64 {
        return Ok((totals, Outcome::LowTurnout));
    }
    let (mut best, mut best_i, mut tie_with) = (0u64, 0usize, None);
    for (i, &x) in totals[..candidates].iter().enumerate() {
        if x > best {
            best = x;
            best_i = i;
            tie_with = None;
        } else if x == best && tie_with.is_none() && best > 0 {
            tie_with = Some(i);
        }
    }
    let outcome = if best == 0 {
        Outcome::NoVotes
    } else if let Some(j) = tie_with {
        Outcome::Tie { first: best_i, second: j }
    } else {
        Outcome::Decided { winner: best_i }
    };
    Ok((totals, outcome))
}

/// Proves the outcome of the encrypted sum `ciphertext` from every published partial decryption's opening, in the
/// order the chain keeps them. Returns the statement (outcome, parameters and the openings' commitments) and the
/// proof; the totals stay in the witness.
#[allow(clippy::too_many_arguments)]
pub fn prove_outcome(p: &Params, ciphertext: &[u8], openings: &[Opening], election: u64, cast_points: u64, precision: u32, turnout_bps: u16, seed: [u8; 32]) -> Result<(TallyStatement, Vec<u8>), String> {
    check_params(p)?;
    let (_, c2) = pqballot_wasm::try_decode_ciphertext(ciphertext, p).ok_or("malformed encrypted sum")?;
    let slots = c2.len();
    if openings.is_empty() || openings.len() > MAX_SETS {
        return Err("1 to 64 partial decryptions".into());
    }
    let (totals, outcome) = decide(p, ciphertext, openings, precision, turnout_bps)?;
    let lay = TallyLayout::new(slots, openings.len());
    let mut ds = Vec::with_capacity(openings.len());
    let mut sets = Vec::with_capacity(openings.len());
    for o in openings {
        let d = pqballot_wasm::try_from_bytes(&o.partial, slots, p).ok_or("malformed opening")?;
        if o.salts.len() != lay.chunks {
            return Err("one pair of salts per chunk".into());
        }
        let coms = (0..lay.chunks)
            .map(|c| {
                let a = Val::new(d[2 * c] as u64);
                let b = if 2 * c + 1 < slots { Val::new(d[2 * c + 1] as u64) } else { Val::ZERO };
                partial_commitment([a, b], [Val::new(o.salts[c][0]), Val::new(o.salts[c][1])], election, o.key_id, c)
            })
            .collect();
        sets.push((o.key_id, coms));
        ds.push(d);
    }
    let st = TallyStatement { outcome, cast_points, precision, turnout_bps, sets };
    let air = build_tally_air(p, &c2, election, &st, &lay)?;
    let trace = tally_trace(&air, &lay, openings, &ds, &totals, election);
    let pv = st.digest(p, ciphertext, election).to_vec();
    let mut rng = StdRng::from_seed(seed);
    let mut mmcs_seed = [0u8; 32];
    let mut pcs_seed = [0u8; 32];
    rng.fill_bytes(&mut mmcs_seed);
    rng.fill_bytes(&mut pcs_seed);
    let proof = prove(&config(mmcs_seed, pcs_seed), &air, trace, &pv).map_err(|e| format!("proving failed: {e:?}"))?;
    let bytes = postcard::to_allocvec(&(HIDDEN_VERSION, proof)).map_err(|e| e.to_string())?;
    Ok((st, bytes))
}

fn tally_trace(air: &TallyAir, lay: &TallyLayout, openings: &[Opening], ds: &[Vec<u128>], totals: &[u64], election: u64) -> RowMajorMatrix<Val> {
    let h = lay.height;
    let per = &air.periodic;
    let slots = lay.slots;
    let mut states = vec![[Val::ZERO; 8]; h];
    for c in 0..lay.chunks {
        for (s, o) in openings.iter().enumerate() {
            let a = Val::new(ds[s][2 * c] as u64);
            let b = if 2 * c + 1 < slots { Val::new(ds[s][2 * c + 1] as u64) } else { Val::ZERO };
            let input = [a, b, Val::new(o.salts[c][0]), Val::new(o.salts[c][1]), Val::new(DOM_PARTIAL), election_field(election), Val::new(o.key_id as u64), Val::new(c as u64)];
            let r = lay.perm(c, s);
            for (i, st) in permutation_rows(input).into_iter().enumerate() {
                states[r + i] = st;
            }
        }
    }
    let candidates = slots - 1;
    let tw = match air_outcome(per, lay, totals) {
        Some(x) => x,
        None => 0,
    };
    let turnout = totals[candidates];
    let mut tot_at = vec![None; h];
    for l in 0..slots {
        tot_at[lay.slot(l)] = Some(totals[l]);
    }
    let mut values = Val::zero_vec(h * TALLY_WIDTH);
    let (mut acc, mut sumt) = ([Val::ZERO; 2], Val::ZERO);
    for i in 0..h {
        let row = &mut values[i * TALLY_WIDTH..(i + 1) * TALLY_WIDTH];
        fill_poseidon(row, TC_P, &states[i], |k| per[TP_Q + 3 + k][i]);
        row[TC_A] = acc[0];
        row[TC_A + 1] = acc[1];
        let t = tot_at[i].unwrap_or(0);
        row[TC_T] = Val::new(t);
        for k in 0..T_BITS {
            row[TC_TB + k] = Val::new((t >> k) & 1);
        }
        if per[TP_QS][i] == Val::ONE || per[TP_QS + 1][i] == Val::ONE {
            let v = per[TP_C2][i] - per[TP_QS][i] * acc[0] - per[TP_QS + 1][i] * acc[1];
            let noise = (v - Val::new(t) * Val::new(air.delta) + Val::new(1 << NOISE_BITS)).as_canonical_u64();
            for k in 0..=NOISE_BITS {
                row[TC_NB + k] = Val::new((noise >> k) & 1);
            }
        }
        row[TC_TW] = Val::new(tw);
        row[TC_TURN] = Val::new(turnout);
        row[TC_SUMT] = sumt;
        if per[TP_RC][i] == Val::ONE {
            let k = |j: usize| per[TP_K + j][i];
            let x = (k(0) * Val::new(tw) + k(1) * Val::new(t) + k(2) * Val::new(turnout) + k(3) * sumt + k(4)).as_canonical_u64();
            for b in 0..R_BITS {
                row[TC_RB + b] = Val::new((x >> b) & 1);
            }
        }
        // next row's accumulators
        let rst = per[TP_RST][i];
        let qin = per[TP_QIN][i];
        for t2 in 0..2 {
            acc[t2] = (Val::ONE - rst) * acc[t2] + qin * states[i][t2];
        }
        sumt += per[TP_CAND][i] * Val::new(t);
    }
    RowMajorMatrix::new(values, TALLY_WIDTH)
}

/// The total the zero checks compare against (the winner's, or the tie's): the largest candidate total.
fn air_outcome(_per: &[Vec<Val>], lay: &TallyLayout, totals: &[u64]) -> Option<u64> {
    totals[..lay.slots - 1].iter().copied().max()
}

/// Checks an outcome proof against the encrypted sum and the statement (the outcome and the published commitments).
pub fn verify_outcome(p: &Params, ciphertext: &[u8], statement: &TallyStatement, proof: &[u8], election: u64) -> Result<(), String> {
    std::panic::catch_unwind(|| {
        check_params(p)?;
        if ciphertext.len() > 16 << 20 || proof.len() > MAX_PROOF_BYTES {
            return Err("input too large".into());
        }
        let (_, c2) = pqballot_wasm::try_decode_ciphertext(ciphertext, p).ok_or("malformed encrypted sum")?;
        let slots = c2.len();
        if slots < 3 || slots > MAX_SLOTS + 1 {
            return Err("an anonymous election has 2 to 64 candidates and the turnout".into());
        }
        let lay = TallyLayout::new(slots, statement.sets.len());
        if statement.sets.is_empty() || statement.sets.len() > MAX_SETS || statement.sets.iter().any(|(_, c)| c.len() != lay.chunks) {
            return Err("one commitment per chunk for each of 1 to 64 partial decryptions".into());
        }
        if statement.cast_points >= 1 << 40 {
            return Err("cast points out of range".into());
        }
        let (version, proof): (u8, Proof<Config>) = postcard::from_bytes(proof).map_err(|e| format!("bad proof encoding: {e}"))?;
        if version != HIDDEN_VERSION {
            return Err("bad proof header".into());
        }
        if proof.degree_bits != lay.height.trailing_zeros() as usize + 1 {
            return Err("proof has the wrong trace height".into());
        }
        let ov = &proof.opened_values;
        let next_ok = ov.trace_next.as_ref().map_or(false, |t| t.len() == TALLY_WIDTH);
        if ov.trace_local.len() != TALLY_WIDTH || !next_ok || ov.quotient_chunks.is_empty() || ov.quotient_chunks.len() > 16 || ov.quotient_chunks.iter().any(|c| c.len() > 64) {
            return Err("proof has the wrong shape".into());
        }
        let air = build_tally_air(p, &c2, election, statement, &lay)?;
        let pv = statement.digest(p, ciphertext, election).to_vec();
        verify(&config([0; 32], [0; 32]), &air, &proof, &pv).map_err(|e| format!("invalid proof: {e:?}"))
    })
    .unwrap_or_else(|_| Err("malformed sum, statement or proof".into()))
}

/// The chain's check of an outcome proof: the chain's parameters only (and the dev set when allowed).
pub fn verify_outcome_chain(p: &Params, ciphertext: &[u8], statement_bytes: &[u8], proof: &[u8], election: u64, allow_dev: bool) -> Result<(), String> {
    std::panic::catch_unwind(|| {
        let allowed = p.to_bytes() == CHAIN_PARAMS.to_bytes() || (allow_dev && p.to_bytes() == DEV_PARAMS.to_bytes());
        if !allowed {
            return Err("parameters not accepted on chain".to_string());
        }
        let (_, c2) = pqballot_wasm::try_decode_ciphertext(ciphertext, p).ok_or("malformed encrypted sum")?;
        let st = TallyStatement::from_bytes(statement_bytes, c2.len().div_ceil(SLOTS_PER_PROOF))?;
        verify_outcome(p, ciphertext, &st, proof, election)
    })
    .unwrap_or_else(|_| Err("malformed sum, statement or proof".into()))
}

// ---------------------------------------------------------------- C ABI (same conventions as lib.rs)

/// Result on success: `[u32 chunks LE][32-byte commitment per chunk][16-byte salts per chunk][proof]`.
#[no_mangle]
pub unsafe extern "C" fn stark_hidden_partial_prove(params: *const u8, secret: *const u8, secret_len: usize, key: *const u8, key_len: usize, ct: *const u8, ct_len: usize, partial: *const u8, partial_len: usize, election: u64, trustee: *const u8, key_id: u32, seed: *const u8) -> *mut u8 {
    let p = Params::from_bytes(super::slice(params, 48));
    let trustee: [u8; 20] = super::slice(trustee, 20).try_into().unwrap();
    let seed: [u8; 32] = super::slice(seed, 32).try_into().unwrap();
    let (secret, key, ct, partial) = (super::slice(secret, secret_len), super::slice(key, key_len), super::slice(ct, ct_len), super::slice(partial, partial_len));
    let out = std::panic::catch_unwind(|| {
        let h = prove_hidden_partial(&p, secret, key, ct, partial, election, &trustee, key_id, seed)?;
        let mut out = (h.commitments.len() as u32).to_le_bytes().to_vec();
        for c in &h.commitments {
            out.extend_from_slice(c);
        }
        for s in &h.salts {
            out.extend_from_slice(&s[0].to_be_bytes());
            out.extend_from_slice(&s[1].to_be_bytes());
        }
        out.extend_from_slice(&h.proof);
        Ok(out)
    })
    .unwrap_or_else(|_| Err("malformed inputs".to_string()));
    super::result(out)
}

#[no_mangle]
pub unsafe extern "C" fn stark_hidden_partial_verify_chain(params: *const u8, key: *const u8, key_len: usize, ct: *const u8, ct_len: usize, coms: *const u8, coms_len: usize, proof: *const u8, proof_len: usize, election: u64, trustee: *const u8, key_id: u32, allow_dev: u32) -> *mut u8 {
    let p = Params::from_bytes(super::slice(params, 48));
    let trustee: [u8; 20] = super::slice(trustee, 20).try_into().unwrap();
    super::result(verify_hidden_partial_chain(&p, super::slice(key, key_len), super::slice(ct, ct_len), super::slice(coms, coms_len), super::slice(proof, proof_len), election, &trustee, key_id, allow_dev == 1).map(|_| Vec::new()))
}

/// `openings`: per set `[u32 key id BE][u32 partial length BE][partial][16-byte salts per chunk]`, concatenated.
/// Result on success: `[u32 statement length LE][statement][proof]`.
#[no_mangle]
pub unsafe extern "C" fn stark_outcome_prove(params: *const u8, ct: *const u8, ct_len: usize, openings: *const u8, openings_len: usize, election: u64, cast_points: u64, precision: u32, turnout_bps: u32, seed: *const u8) -> *mut u8 {
    let p = Params::from_bytes(super::slice(params, 48));
    let seed: [u8; 32] = super::slice(seed, 32).try_into().unwrap();
    let (ct, ob) = (super::slice(ct, ct_len), super::slice(openings, openings_len));
    let out = std::panic::catch_unwind(|| {
        let (_, c2) = pqballot_wasm::try_decode_ciphertext(ct, &p).ok_or("malformed encrypted sum")?;
        let chunks = c2.len().div_ceil(SLOTS_PER_PROOF);
        let openings = decode_openings(ob, chunks)?;
        if turnout_bps > u16::MAX as u32 {
            return Err("turnout basis points out of range".into());
        }
        let (st, proof) = prove_outcome(&p, ct, &openings, election, cast_points, precision, turnout_bps as u16, seed)?;
        let sb = st.to_bytes();
        let mut out = (sb.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&sb);
        out.extend_from_slice(&proof);
        Ok(out)
    })
    .unwrap_or_else(|_| Err("malformed inputs".to_string()));
    super::result(out)
}

pub fn decode_openings(b: &[u8], chunks: usize) -> Result<Vec<Opening>, String> {
    let mut out = Vec::new();
    let mut o = 0;
    while o < b.len() {
        if b.len() < o + 8 {
            return Err("truncated opening".into());
        }
        let key_id = u32::from_be_bytes(b[o..o + 4].try_into().unwrap());
        let len = u32::from_be_bytes(b[o + 4..o + 8].try_into().unwrap()) as usize;
        o += 8;
        if b.len() < o + len + 16 * chunks {
            return Err("truncated opening".into());
        }
        let partial = b[o..o + len].to_vec();
        o += len;
        let salts = (0..chunks)
            .map(|c| {
                let s = &b[o + 16 * c..o + 16 * c + 16];
                [u64::from_be_bytes(s[..8].try_into().unwrap()), u64::from_be_bytes(s[8..].try_into().unwrap())]
            })
            .collect::<Vec<_>>();
        if salts.iter().flatten().any(|&x| x as u128 >= GOLDILOCKS) {
            return Err("salt not below the field prime".into());
        }
        o += 16 * chunks;
        out.push(Opening { key_id, partial, salts });
    }
    if out.is_empty() || out.len() > MAX_SETS {
        return Err("1 to 64 openings".into());
    }
    Ok(out)
}

#[no_mangle]
pub unsafe extern "C" fn stark_outcome_verify_chain(params: *const u8, ct: *const u8, ct_len: usize, stmt: *const u8, stmt_len: usize, proof: *const u8, proof_len: usize, election: u64, allow_dev: u32) -> *mut u8 {
    let p = Params::from_bytes(super::slice(params, 48));
    super::result(verify_outcome_chain(&p, super::slice(ct, ct_len), super::slice(stmt, stmt_len), super::slice(proof, proof_len), election, allow_dev == 1).map(|_| Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqballot_wasm::{keygen_random_len, keygen_share, partial_decrypt, partial_random_len, tally_add};

    const TRUSTEES: [[u8; 20]; 2] = [[0x71; 20], [0x72; 20]];

    /// Two trustees' shares of a 3-slot key (two candidates and the turnout), a sum of plain ballots encrypted to
    /// the joint key with the given totals, and each trustee's partial decryption.
    fn setup(totals: [u128; 3], seed: u64) -> (Params, Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>, Vec<Vec<u8>>) {
        let p = DEV_PARAMS;
        let mut rng = StdRng::seed_from_u64(seed);
        let shares: Vec<(Vec<u8>, Vec<u8>)> = (0..2)
            .map(|_| {
                let mut r = vec![0u8; keygen_random_len(&p, 3)];
                rng.fill_bytes(&mut r);
                keygen_share(&p, &crs_seed(&p), 3, &r)
            })
            .collect();
        let mut pk = pqballot_wasm::decode_public_key(&shares[0].1, &p);
        let other = pqballot_wasm::decode_public_key(&shares[1].1, &p);
        for (x, y) in pk.b.iter_mut().zip(&other.b) {
            *x = (*x + *y) % p.q;
        }
        let mut r = vec![0u8; pqballot_wasm::encrypt_random_len(&p, 3)];
        rng.fill_bytes(&mut r);
        let ct = pqballot_wasm::encrypt(&p, &pk, &totals, &r);
        let sum = tally_add(&p, None, &ct, 1).unwrap();
        let partials = shares
            .iter()
            .map(|(secret, _)| {
                let mut fr = vec![0u8; partial_random_len(3)];
                rng.fill_bytes(&mut fr);
                partial_decrypt(&p, secret, &sum, &fr).unwrap()
            })
            .collect();
        (p, shares, sum, partials)
    }

    fn commit_all(p: &Params, shares: &[(Vec<u8>, Vec<u8>)], sum: &[u8], partials: &[Vec<u8>], election: u64) -> Vec<(HiddenPartial, Opening)> {
        shares
            .iter()
            .zip(partials)
            .enumerate()
            .map(|(i, ((secret, key), d))| {
                let h = prove_hidden_partial(p, secret, key, sum, d, election, &TRUSTEES[i], i as u32, [i as u8 + 1; 32]).unwrap();
                let coms: Vec<u8> = h.commitments.concat();
                verify_hidden_partial(p, key, sum, &coms, &h.proof, election, &TRUSTEES[i], i as u32).unwrap();
                verify_hidden_partial_chain(p, key, sum, &coms, &h.proof, election, &TRUSTEES[i], i as u32, true).unwrap();
                let o = Opening { key_id: i as u32, partial: d.clone(), salts: h.salts.clone() };
                (h, o)
            })
            .collect()
    }

    #[test]
    fn committed_partials_verify_and_bind_their_inputs() {
        let (p, shares, sum, partials) = setup([300, 0, 300], 1);
        let all = commit_all(&p, &shares, &sum, &partials, 7);
        let (h, _) = &all[0];
        let coms: Vec<u8> = h.commitments.concat();
        let key = &shares[0].1;
        assert!(verify_hidden_partial(&p, key, &sum, &coms, &h.proof, 8, &TRUSTEES[0], 0).is_err(), "other election");
        assert!(verify_hidden_partial(&p, key, &sum, &coms, &h.proof, 7, &TRUSTEES[1], 0).is_err(), "other trustee");
        assert!(verify_hidden_partial(&p, key, &sum, &coms, &h.proof, 7, &TRUSTEES[0], 1).is_err(), "other key id");
        assert!(verify_hidden_partial(&p, &shares[1].1, &sum, &coms, &h.proof, 7, &TRUSTEES[0], 0).is_err(), "other key share");
        let mut other = coms.clone();
        other[5] ^= 1;
        assert!(verify_hidden_partial(&p, key, &sum, &other, &h.proof, 7, &TRUSTEES[0], 0).is_err(), "other commitment");
        // the commitment opens to the trustee's real partial, and to nothing shifted by one vote
        let d = pqballot_wasm::try_from_bytes(&partials[0], 3, &p).unwrap();
        let salt = |c: usize| [Val::new(h.salts[c][0]), Val::new(h.salts[c][1])];
        assert_eq!(digest_to_bytes(&partial_commitment([Val::new(d[0] as u64), Val::new(d[1] as u64)], salt(0), 7, 0, 0)), h.commitments[0]);
        assert_eq!(digest_to_bytes(&partial_commitment([Val::new(d[2] as u64), Val::ZERO], salt(1), 7, 0, 1)), h.commitments[1]);
        assert_ne!(digest_to_bytes(&partial_commitment([Val::new(((d[0] + p.delta()) % p.q) as u64), Val::new(d[1] as u64)], salt(0), 7, 0, 0)), h.commitments[0]);
    }

    #[test]
    fn outcomes_are_proved_without_the_totals() {
        // (candidate totals, turnout) -> outcome, with precision 1,000 and a 50 % quorum (500 points)
        let cases: [([u128; 3], Outcome); 4] = [
            ([400, 250, 700], Outcome::Decided { winner: 0 }),
            ([300, 300, 650], Outcome::Tie { first: 0, second: 1 }),
            ([0, 0, 600], Outcome::NoVotes),
            ([100, 200, 400], Outcome::LowTurnout),
        ];
        for (i, (totals, expected)) in cases.iter().enumerate() {
            let (p, shares, sum, partials) = setup(*totals, 10 + i as u64);
            let all = commit_all(&p, &shares, &sum, &partials, 9);
            let openings: Vec<Opening> = all.iter().map(|(_, o)| o.clone()).collect();
            let (st, proof) = prove_outcome(&p, &sum, &openings, 9, 1000, 1000, 5000, [3; 32]).unwrap();
            assert_eq!(st.outcome, *expected);
            for (s, (h, _)) in st.sets.iter().zip(&all) {
                assert_eq!(s.1.iter().map(digest_to_bytes).collect::<Vec<_>>(), h.commitments);
            }
            verify_outcome(&p, &sum, &st, &proof, 9).unwrap();
            verify_outcome_chain(&p, &sum, &st.to_bytes(), &proof, 9, true).unwrap();
            // the same proof does not show any other outcome, election, quorum or commitments
            for other in [Outcome::Decided { winner: 1 }, Outcome::LowTurnout, Outcome::NoVotes, Outcome::Tie { first: 0, second: 1 }] {
                if other != *expected {
                    let lie = TallyStatement { outcome: other, ..st.clone() };
                    assert!(verify_outcome(&p, &sum, &lie, &proof, 9).is_err(), "case {i}: {other:?}");
                }
            }
            assert!(verify_outcome(&p, &sum, &st, &proof, 10).is_err());
            assert!(verify_outcome(&p, &sum, &TallyStatement { turnout_bps: 4000, ..st.clone() }, &proof, 9).is_err());
            let mut swapped = st.clone();
            swapped.sets.swap(0, 1);
            assert!(verify_outcome(&p, &sum, &swapped, &proof, 9).is_err());
        }
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "a debug build refuses to prove broken constraints; run with --release")]
    fn a_false_outcome_cannot_be_proved() {
        // the openings decide candidate 0; a prover who claims candidate 1 builds the AIR for that claim, fills the
        // trace honestly, and the range check on candidate 0's row (TW - T - 1 >= 0) has no bits that fit
        let (p, shares, sum, partials) = setup([400, 250, 700], 20);
        let all = commit_all(&p, &shares, &sum, &partials, 9);
        let openings: Vec<Opening> = all.iter().map(|(_, o)| o.clone()).collect();
        let (st, _) = prove_outcome(&p, &sum, &openings, 9, 1000, 1000, 5000, [3; 32]).unwrap();
        let lie = TallyStatement { outcome: Outcome::Decided { winner: 1 }, ..st.clone() };
        let (_, c2) = pqballot_wasm::try_decode_ciphertext(&sum, &p).unwrap();
        let lay = TallyLayout::new(3, 2);
        let air = build_tally_air(&p, &c2, 9, &lie, &lay).unwrap();
        let ds: Vec<Vec<u128>> = openings.iter().map(|o| pqballot_wasm::try_from_bytes(&o.partial, 3, &p).unwrap()).collect();
        let trace = tally_trace(&air, &lay, &openings, &ds, &[400, 250, 700], 9);
        let pv = lie.digest(&p, &sum, 9).to_vec();
        let proved = std::panic::catch_unwind(|| prove(&config([1; 32], [2; 32]), &air, trace, &pv));
        if let Ok(Ok(proof)) = proved {
            let bytes = postcard::to_allocvec(&(HIDDEN_VERSION, proof)).unwrap();
            assert!(verify_outcome(&p, &sum, &lie, &bytes, 9).is_err());
        }
        // and the honest prover refuses openings that do not decrypt the sum
        let mut bad = openings.clone();
        let mut d = pqballot_wasm::try_from_bytes(&bad[0].partial, 3, &p).unwrap();
        d[0] = (d[0] + p.delta()) % p.q;
        bad[0].partial = d.iter().flat_map(|v| v.to_be_bytes()[16 - p.k()..].to_vec()).collect();
        let (st_bad, proof_bad) = prove_outcome(&p, &sum, &bad, 9, 1000, 1000, 5000, [4; 32]).unwrap();
        // it proves an outcome for the shifted opening, but that opening's commitment is not the published one
        assert_ne!(st_bad.sets[0].1, st.sets[0].1);
        assert!(verify_outcome(&p, &sum, &TallyStatement { outcome: st_bad.outcome, ..st.clone() }, &proof_bad, 9).is_err());
    }

    /// `shares` trustee shares (k = m), a sum encrypting `totals`, and each trustee's partial with its flooding noise
    /// pushed to the proof's bound: -(2^40 - 1) on slot 0 and +(2^40 - 1) on slot 1. This is the worst any group of
    /// trustees can do within their proofs (the review of January 1, 2027).
    fn worst_case(totals: &[u128], shares: usize, seed: u64, shift: bool) -> (Params, Vec<u8>, Vec<Opening>, Vec<Opening>) {
        let p = DEV_PARAMS;
        let slots = totals.len();
        let mut rng = StdRng::seed_from_u64(seed);
        let keys: Vec<(Vec<u8>, Vec<u8>)> = (0..shares)
            .map(|_| {
                let mut r = vec![0u8; keygen_random_len(&p, slots)];
                rng.fill_bytes(&mut r);
                keygen_share(&p, &crs_seed(&p), slots, &r)
            })
            .collect();
        let mut pk = pqballot_wasm::decode_public_key(&keys[0].1, &p);
        for k in &keys[1..] {
            let o = pqballot_wasm::decode_public_key(&k.1, &p);
            for (x, y) in pk.b.iter_mut().zip(&o.b) {
                *x = (*x + *y) % p.q;
            }
        }
        let mut r = vec![0u8; pqballot_wasm::encrypt_random_len(&p, slots)];
        rng.fill_bytes(&mut r);
        let sum = tally_add(&p, None, &pqballot_wasm::encrypt(&p, &pk, totals, &r), 1).unwrap();
        let (c1, _) = pqballot_wasm::try_decode_ciphertext(&sum, &p).unwrap();
        let bound: i128 = (1i128 << 40) - 1;
        let (mut shifted, mut honest) = (Vec::new(), Vec::new());
        for (i, (secret, key)) in keys.iter().enumerate() {
            let mut fr = vec![0u8; partial_random_len(slots)];
            rng.fill_bytes(&mut fr);
            let h = partial_decrypt(&p, secret, &sum, &fr).unwrap();
            let (_, sk) = decode_secret(&p, secret).unwrap();
            let mut d = pqballot_wasm::try_from_bytes(&h, slots, &p).unwrap();
            for l in 0..if shift { 2 } else { 0 } {
                let mut acc: u128 = 0;
                for j in 0..p.n {
                    match sk[j * slots + l] {
                        1 => acc = (acc + c1[j]) % p.q,
                        -1 => acc = (acc + p.q - c1[j]) % p.q,
                        _ => {}
                    }
                }
                let f = if l == 0 { -bound } else { bound };
                d[l] = ((acc as i128 + f).rem_euclid(p.q as i128)) as u128;
            }
            let partial: Vec<u8> = d.iter().flat_map(|v| v.to_be_bytes()[16 - p.k()..].to_vec()).collect();
            let trustee = [0x40 + i as u8; 20];
            let hp = prove_hidden_partial(&p, secret, key, &sum, &partial, 42, &trustee, i as u32, [i as u8 + 9; 32]).unwrap();
            verify_hidden_partial_chain(&p, key, &sum, &hp.commitments.concat(), &hp.proof, 42, &trustee, i as u32, true).unwrap();
            shifted.push(Opening { key_id: i as u32, partial, salts: hp.salts.clone() });
            honest.push(Opening { key_id: i as u32, partial: h, salts: hp.salts });
        }
        (p, sum, shifted, honest)
    }

    #[test]
    fn trustees_at_the_noise_bound_can_neither_move_nor_block_the_outcome() {
        // candidate 1 wins by one point; six partials, every one at the bound, move slot 0 up and slot 1 down by
        // almost 6 * 2^40, which stays inside the window and short of a whole point (Delta = 2^44 - 2^12)
        let (p, sum, shifted, honest) = worst_case(&[300, 301, 650], MAX_DECRYPTION_SETS, 77, true);
        assert_eq!(decide(&p, &sum, &honest, 1000, 5000).unwrap().1, Outcome::Decided { winner: 1 });
        let (totals, outcome) = decide(&p, &sum, &shifted, 1000, 5000).unwrap();
        assert_eq!((totals, outcome), (vec![300, 301, 650], Outcome::Decided { winner: 1 }));
        let (st, proof) = prove_outcome(&p, &sum, &shifted, 42, 1000, 1000, 5000, [5; 32]).unwrap();
        assert_eq!(st.outcome, Outcome::Decided { winner: 1 });
        verify_outcome_chain(&p, &sum, &st.to_bytes(), &proof, 42, true).unwrap();
    }

    #[test]
    fn more_partials_than_the_cap_are_refused() {
        let (p, sum, shifted, _) = worst_case(&[300, 301, 650], MAX_DECRYPTION_SETS + 1, 78, true);
        assert!(prove_outcome(&p, &sum, &shifted, 42, 1000, 1000, 5000, [5; 32]).is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "a debug build refuses to prove broken constraints; run with --release")]
    fn a_tie_names_the_two_lowest_tied_candidates() {
        // three candidates all at 200: the tie is (0, 1), and a prover who claims (1, 2) cannot prove it
        let (p, sum, openings, _) = worst_case(&[200, 200, 200, 650], 2, 31, false);
        let (st, proof) = prove_outcome(&p, &sum, &openings, 42, 1000, 1000, 5000, [3; 32]).unwrap();
        assert_eq!(st.outcome, Outcome::Tie { first: 0, second: 1 });
        verify_outcome(&p, &sum, &st, &proof, 42).unwrap();
        let lie = TallyStatement { outcome: Outcome::Tie { first: 1, second: 2 }, ..st.clone() };
        let (_, c2) = pqballot_wasm::try_decode_ciphertext(&sum, &p).unwrap();
        let lay = TallyLayout::new(4, 2);
        let air = build_tally_air(&p, &c2, 42, &lie, &lay).unwrap();
        let ds: Vec<Vec<u128>> = openings.iter().map(|o| pqballot_wasm::try_from_bytes(&o.partial, 4, &p).unwrap()).collect();
        let trace = tally_trace(&air, &lay, &openings, &ds, &[200, 200, 200, 650], 42);
        let pv = lie.digest(&p, &sum, 42).to_vec();
        let proved = std::panic::catch_unwind(|| prove(&config([1; 32], [2; 32]), &air, trace, &pv));
        if let Ok(Ok(proof)) = proved {
            let bytes = postcard::to_allocvec(&(HIDDEN_VERSION, proof)).unwrap();
            assert!(verify_outcome(&p, &sum, &lie, &bytes, 42).is_err());
        }
    }
}

