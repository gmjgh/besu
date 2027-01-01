//! Zero-knowledge STARK proof that a Universitas LWE ballot is valid.
//!
//! A ballot is `c1 = r A + e1`, `c2 = r B + e2 + floor(q/t) m` over the Goldilocks prime q = 2^64 - 2^32 + 1, so
//! the encryption arithmetic is the STARK field itself. The voter proves, without revealing anything else:
//!
//! 1. `m` has one 1 at most (one candidate, or a blank ballot), every other slot 0;
//! 2. `r` is ternary and every error coefficient is in [-31, 31] (the scheme samples [-21, 21]);
//! 3. the ciphertext is the encryption of that `m` with that `r`, `e1`, `e2`.
//!
//! Step 3 is an n x n matrix product. Proving it row by row would make a huge trace, so the proof checks one random
//! linear combination instead: with `alpha` derived from the ballot, `sum_j alpha^j c_j` must equal
//! `sum_i r_i v_i + sum_j alpha^j x_j`, where `v_i = sum_j M_ij alpha^j` is computed by prover and verifier from
//! the public matrix `M = [A | B]` and `x = [e1 | e2 + Delta m]`. A wrong ciphertext passes for at most
//! (n + slots) of the field's 2^64 values of alpha, and three independent alphas are checked (about 2^-156 together).
//!
//! `alpha` must not be chosen after the witness, so the witness is first bound by a lattice (Ajtai) commitment
//! `h = G u` with a public random G and the short vector `u = (r, e1, e2, m, rho)`; `rho` is fresh short randomness
//! that makes `h` statistically hiding. `alpha` is derived from `h`, the ciphertext, the election and the voter, and
//! the trace recomputes `h` from the same `u`. The STARK is zero-knowledge (Plonky3's hiding FRI and Merkle trees).

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::Goldilocks;
use p3_keccak::{Keccak256Hash, KeccakF, VECTOR_LEN};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{prove, verify, Proof, StarkConfig};
use pqballot_wasm::{decode_public_key, encode_ciphertext, expand_row, Bits, Params, PublicKey};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Keccak256, Shake128};

pub type Val = Goldilocks;
/// Degree-5 extension (320 bits): with the quadratic one the field size capped soundness at about 107 bits.
type Challenge = BinomialExtensionField<Val, 5>;
type ByteHash = Keccak256Hash;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type ValMmcs = MerkleTreeHidingMmcs<[Val; VECTOR_LEN], [u64; VECTOR_LEN], FieldHash, Compress, StdRng, 2, 4, 4>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = SerializingChallenger64<Val, HashChallenger<u8, ByteHash, 32>>;
type Dft = Radix2DitParallel<Val>;
type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;

pub const GOLDILOCKS: u128 = 0xFFFF_FFFF_0000_0001;
/// Rows of the commitment matrix G: h has COMMIT_ROWS * 64 bits. Binding rests on SIS/ISIS with COMMIT_ROWS (plus
/// three alpha) equations over Goldilocks and witness entries up to 31. 32 rows gave only about 2^90 (core-SVP
/// estimate); a rough core-SVP estimate for 64 rows is about 2^146 classical and 2^132 quantum, which still needs
/// the lattice estimator (spec, section 13.2).
pub const COMMIT_ROWS: usize = 64;
/// Length of the commitment randomness rho (ternary, CBD(1)). For the leftover hash lemma what counts is its
/// collision entropy, -log2(1/16 + 1/4 + 1/16) = 1.415 bits per entry: 4096 * 1.415 = 5796 > 64 * 64 + 2 * 128 = 4352.
pub const RHO_LEN: usize = 4096;
const MAX_MAG_BITS: usize = 6;

/// FRI blowup, queries and query grinding. Plonky3's own calculator (test `security::security_report`) gives
/// 128 bits conjectured (capped by Keccak's collision resistance) and 103 bits proven (list decoding) for n = 4096.
pub const LOG_BLOWUP: usize = 3;
pub const NUM_QUERIES: usize = 56;
pub const QUERY_POW_BITS: usize = 20;
/// Random codewords the hiding PCS mixes in: at least the extension degree.
pub const NUM_RANDOM_CODEWORDS: usize = 5;

/// Prover configuration. The two seeds drive the hiding salts of the Merkle trees and the random codewords of the
/// hiding PCS: they must be 256-bit secrets, because anyone who guesses them can strip the masks off the opened values
/// and read the trace, and with it the vote. The verifier never uses them.
pub fn config(mmcs_seed: [u8; 32], pcs_seed: [u8; 32]) -> Config {
    let u64_hash = U64Hash::new(KeccakF {});
    let mmcs = ValMmcs::new(FieldHash::new(u64_hash), Compress::new(u64_hash), 0, StdRng::from_seed(mmcs_seed));
    let challenge_mmcs = ChallengeMmcs::new(mmcs.clone());
    let fri = FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: 3,
        num_queries: NUM_QUERIES,
        batch_proof_of_work_bits: 10,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(Dft::default(), mmcs, fri, NUM_RANDOM_CODEWORDS, StdRng::from_seed(pcs_seed));
    Config::new(pcs, Challenger::from_hasher(b"universitas-ballot-stark-v1".to_vec(), ByteHash {}))
}

// ---------------------------------------------------------------- the AIR

/// Periodic (public) columns, per row.
const P_IS_R: usize = 0;
const P_IS_E: usize = 1;
const P_IS_M: usize = 2;
const P_IS_RHO: usize = 3;
/// Independent challenges for the ciphertext check: each catches a false ciphertext except with probability about
/// (n + K) / 2^64, so three give about 2^-156, above the 128-bit level of the rest of the proof.
pub const NUM_ALPHAS: usize = 3;
const P_W: usize = 4; // NUM_ALPHAS weight columns
const P_G: usize = P_W + NUM_ALPHAS;
const NUM_PERIODIC: usize = P_G + COMMIT_ROWS;

/// Main (secret) columns.
const C_U: usize = 0;
const C_SIGN: usize = 1;
const C_BITS: usize = 2; // 6 magnitude bits
const C_MSUM: usize = C_BITS + MAX_MAG_BITS;
const C_S: usize = C_MSUM + 1; // NUM_ALPHAS running sums
const C_H: usize = C_S + NUM_ALPHAS;
const WIDTH: usize = C_H + COMMIT_ROWS;

/// Public values: the combined ciphertext checks, the commitment, the voter (3 limbs) and the election.
const PV_C: usize = 0;
const PV_H: usize = NUM_ALPHAS;
const PV_VOTER: usize = PV_H + COMMIT_ROWS;
const PV_ELECTION: usize = PV_VOTER + 3;
const NUM_PV: usize = PV_ELECTION + 1;

pub struct BallotAir {
    periodic: Vec<Vec<Val>>,
}

impl BaseAir<Val> for BallotAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        NUM_PV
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

impl<AB: AirBuilder<F = Val>> Air<AB> for BallotAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let pv: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();

        let u: AB::Expr = local[C_U].into();
        let sign: AB::Expr = local[C_SIGN].into();
        // bits are boolean, u = (1 - 2 sign) * magnitude
        builder.assert_bool(sign.clone());
        let mut mag = AB::Expr::ZERO;
        for k in 0..MAX_MAG_BITS {
            let b: AB::Expr = local[C_BITS + k].into();
            builder.assert_bool(b.clone());
            mag += b * AB::Expr::from_u64(1 << k);
        }
        builder.assert_eq(u.clone(), (AB::Expr::ONE - sign.clone() * AB::Expr::TWO) * mag);

        // ranges by row kind
        let (is_r, is_e, is_m, is_rho) = (per[P_IS_R].clone(), per[P_IS_E].clone(), per[P_IS_M].clone(), per[P_IS_RHO].clone());
        for k in 1..MAX_MAG_BITS {
            let b: AB::Expr = local[C_BITS + k].into();
            builder.assert_zero((is_r.clone() + is_m.clone() + is_rho.clone()) * b); // ternary, or 0/1
        }
        builder.assert_zero(is_e.clone() * local[C_BITS + 5].into()); // |e| <= 31
        builder.assert_zero(is_m.clone() * sign.clone()); // m >= 0
        let padding = AB::Expr::ONE - is_r - is_e - is_m.clone() - is_rho;
        builder.assert_zero(padding * u.clone());

        // exclusive running sums: T_next = T + u * weight
        let sums: Vec<(usize, AB::Expr)> = std::iter::once((C_MSUM, is_m))
            .chain((0..NUM_ALPHAS).map(|a| (C_S + a, per[P_W + a].clone())))
            .chain((0..COMMIT_ROWS).map(|k| (C_H + k, per[P_G + k].clone())))
            .collect();
        for (col, weight) in &sums {
            let t: AB::Expr = local[*col].into();
            let t_next: AB::Expr = next[*col].into();
            builder.when_first_row().assert_zero(t.clone());
            builder.when_transition().assert_eq(t_next, t + u.clone() * weight.clone());
        }
        // the last row is padding (u = 0), so the running sums there are the totals
        let mut last = builder.when_last_row();
        let msum: AB::Expr = local[C_MSUM].into();
        last.assert_zero(msum.clone() * (msum - AB::Expr::ONE)); // at most one candidate
        for a in 0..NUM_ALPHAS {
            last.assert_eq(local[C_S + a], pv[PV_C + a].clone());
        }
        for k in 0..COMMIT_ROWS {
            last.assert_eq(local[C_H + k], pv[PV_H + k].clone());
        }
    }
}

// ---------------------------------------------------------------- layout and public data

struct Layout {
    n: usize,
    slots: usize,
    /// Rows for the weight-class selector of anonymous ballots (anon.rs), between m and rho; 0 otherwise.
    groups: usize,
    height: usize,
}

impl Layout {
    fn new(n: usize, slots: usize) -> Self {
        Self::with_groups(n, slots, 0)
    }
    fn with_groups(n: usize, slots: usize, groups: usize) -> Self {
        let used = 2 * n + 2 * slots + groups + RHO_LEN;
        Layout { n, slots, groups, height: (used + 1).next_power_of_two() }
    }
    fn grp(&self) -> usize {
        2 * self.n + 2 * self.slots
    }
    fn e1(&self) -> usize {
        self.n
    }
    fn e2(&self) -> usize {
        2 * self.n
    }
    fn m(&self) -> usize {
        2 * self.n + self.slots
    }
    fn rho(&self) -> usize {
        2 * self.n + 2 * self.slots + self.groups
    }
}

fn shake(parts: &[&[u8]]) -> impl XofReader {
    let mut h = Shake128::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof()
}

fn field_from(reader: &mut impl XofReader) -> Val {
    let mut b = [0u8; 8];
    loop {
        reader.read(&mut b);
        let v = u64::from_le_bytes(b);
        if (v as u128) < GOLDILOCKS {
            return Val::new(v);
        }
    }
}

/// The public commitment matrix G, the same for every ballot.
fn commitment_matrix(height: usize) -> Vec<Vec<Val>> {
    (0..COMMIT_ROWS)
        .map(|k| {
            let mut x = shake(&[b"universitas-ballot-commit-v1", &(k as u32).to_le_bytes(), &(height as u64).to_le_bytes()]);
            (0..height).map(|_| field_from(&mut x)).collect()
        })
        .collect()
}

fn voter_limbs(voter: &[u8; 20]) -> [Val; 3] {
    let mut w = [0u8; 24];
    w[4..].copy_from_slice(voter);
    [0, 1, 2].map(|i| Val::new(u64::from_be_bytes(w[i * 8..i * 8 + 8].try_into().unwrap())))
}

/// The NUM_ALPHAS challenges, bound to the commitment, the ciphertext, the election and the voter.
fn alphas(p: &Params, pk_bytes: &[u8], h: &[Val], ciphertext: &[u8], election: u64, voter: &[u8; 20]) -> [Val; NUM_ALPHAS] {
    let pk_hash = Keccak256::digest(pk_bytes);
    [1u8, 2, 3].map(|a| {
        let mut k = Keccak256::new();
        Digest::update(&mut k, b"universitas-ballot-alpha-v3");
        Digest::update(&mut k, [a]);
        Digest::update(&mut k, p.to_bytes());
        Digest::update(&mut k, pk_hash);
        Digest::update(&mut k, election.to_le_bytes());
        Digest::update(&mut k, voter);
        for x in h {
            Digest::update(&mut k, x.as_canonical_u64().to_le_bytes());
        }
        Digest::update(&mut k, ciphertext);
        let d = k.finalize();
        let mut x = shake(&[&d]);
        field_from(&mut x)
    })
}

/// Weights per row for both alphas, in one pass over the rows of A (expanding A dominates the cost):
/// v_i = sum_j M_ij alpha^j on the r rows, alpha^j on the error rows, Delta * alpha^(n+l) on the m rows.
/// Also returns sum_j alpha^j c_j for each alpha.
/// Seed of the public matrix A shared by every election of a parameter set (a common reference string, derived from a
/// fixed label so nobody chose it). Keys made with it let a verifier keep A in memory, so checking a ballot does not
/// expand n^2 values from SHAKE128 each time; the chain's verifier accepts only such keys.
pub fn crs_seed(p: &Params) -> [u8; 32] {
    let mut k = Keccak256::new();
    Digest::update(&mut k, b"universitas-lwe-crs-v1");
    Digest::update(&mut k, p.to_bytes());
    k.finalize().into()
}

/// The CRS matrix A for one parameter set, expanded once and kept (128 MiB for n = 4096).
pub(crate) fn crs_matrix(p: &Params) -> std::sync::Arc<Vec<u64>> {
    use std::sync::{Arc, Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<Vec<([u8; 48], Arc<Vec<u64>>)>>> = OnceLock::new();
    let key = p.to_bytes();
    let cache = CACHE.get_or_init(|| Mutex::new(Vec::new()));
    if let Some((_, m)) = cache.lock().unwrap().iter().find(|(k, _)| *k == key) {
        return m.clone();
    }
    let seed = crs_seed(p);
    let mut m = Vec::with_capacity(p.n * p.n);
    let mut row = Vec::with_capacity(p.n);
    for i in 0..p.n {
        expand_row(&seed, i as u32, p, &mut row);
        m.extend(row.iter().map(|&x| x as u64));
    }
    let m = Arc::new(m);
    let mut c = cache.lock().unwrap();
    if let Some((_, existing)) = c.iter().find(|(k, _)| *k == key) {
        return existing.clone(); // another thread expanded it meanwhile
    }
    if c.len() >= 2 {
        c.remove(0);
    }
    c.push((key, m.clone()));
    m
}

fn weights(p: &Params, pk: &PublicKey, lay: &Layout, alphas: [Val; NUM_ALPHAS], c1: &[u128], c2: &[u128]) -> ([Vec<Val>; NUM_ALPHAS], [Val; NUM_ALPHAS]) {
    let (n, l) = (lay.n, lay.slots);
    let powers = |alpha: Val| {
        let mut pow = Vec::with_capacity(n + l);
        let mut x = Val::ONE;
        for _ in 0..n + l {
            pow.push(x);
            x *= alpha;
        }
        pow
    };
    let pw = alphas.map(powers);
    let mut w: [Vec<Val>; NUM_ALPHAS] = std::array::from_fn(|_| vec![Val::ZERO; lay.height]);
    let cached = cfg!(not(target_arch = "wasm32"))
        && (p.to_bytes() == CHAIN_PARAMS.to_bytes() || p.to_bytes() == DEV_PARAMS.to_bytes())
        && pk.seed.as_slice() == crs_seed(p).as_slice();
    // only the native chain verifier keeps A in memory: a browser prover would hold 128 MiB for nothing
    let crs = if cached { Some(crs_matrix(p)) } else { None };
    let mut row = Vec::with_capacity(n);
    let mut row64 = vec![0u64; n];
    for i in 0..n {
        let r: &[u64] = match &crs {
            Some(m) => &m[i * n..(i + 1) * n],
            None => {
                expand_row(&pk.seed, i as u32, p, &mut row);
                for j in 0..n {
                    row64[j] = row[j] as u64;
                }
                &row64
            }
        };
        for a in 0..NUM_ALPHAS {
            let pow = &pw[a];
            let mut acc = Val::ZERO;
            for j in 0..n {
                acc += Val::new(r[j]) * pow[j];
            }
            for s in 0..l {
                acc += Val::new(pk.b[i * l + s] as u64) * pow[n + s];
            }
            w[a][i] = acc;
        }
    }
    let delta = Val::new((GOLDILOCKS / p.t) as u64);
    let mut sums = [Val::ZERO; NUM_ALPHAS];
    for a in 0..NUM_ALPHAS {
        let pow = &pw[a];
        for j in 0..n {
            w[a][lay.e1() + j] = pow[j];
            sums[a] += Val::new(c1[j] as u64) * pow[j];
        }
        for s in 0..l {
            w[a][lay.e2() + s] = pow[n + s];
            w[a][lay.m() + s] = delta * pow[n + s];
            sums[a] += Val::new(c2[s] as u64) * pow[n + s];
        }
    }
    (w, sums)
}

fn selector(height: usize, range: std::ops::Range<usize>) -> Vec<Val> {
    (0..height).map(|i| if range.contains(&i) { Val::ONE } else { Val::ZERO }).collect()
}

fn build_air(p: &Params, pk: &PublicKey, lay: &Layout, a: [Val; NUM_ALPHAS], c1: &[u128], c2: &[u128]) -> (BallotAir, [Val; NUM_ALPHAS]) {
    let (w, sums) = weights(p, pk, lay, a, c1, c2);
    let mut periodic = vec![
        selector(lay.height, 0..lay.n),
        selector(lay.height, lay.e1()..lay.m()),
        selector(lay.height, lay.m()..lay.rho()),
        selector(lay.height, lay.rho()..lay.rho() + RHO_LEN),
    ];
    periodic.extend(w);
    periodic.extend(commitment_matrix(lay.height));
    debug_assert_eq!(periodic.len(), NUM_PERIODIC);
    (BallotAir { periodic }, sums)
}

fn to_field(v: i32) -> Val {
    if v >= 0 { Val::new(v as u64) } else { -Val::new((-v) as u64) }
}

// ---------------------------------------------------------------- prove and verify

#[derive(serde::Serialize, serde::Deserialize)]
struct Envelope {
    version: u8,
    commitment: Vec<u64>,
    proof: Proof<Config>,
}

fn check_params(p: &Params) -> Result<(), String> {
    if p.q != GOLDILOCKS {
        return Err("ballot proofs need the Goldilocks modulus".into());
    }
    if p.eta_s != 1 || p.eta_e > 31 {
        return Err("ballot proofs need ternary secrets and errors below 32".into());
    }
    // bounds on the work a caller can ask for: the general check is reachable with caller-chosen parameters
    // (n is quadratic in the CRS expansion), and t = 0 would divide by zero
    if p.n == 0 || p.n > 8192 || !p.n.is_power_of_two() {
        return Err("ballot proofs need n a power of two up to 8192".into());
    }
    if p.t < 2 || p.t > 1 << 20 || p.flood_bits > 60 {
        return Err("ballot proofs need 2 <= t <= 2^20 and flood bits up to 60".into());
    }
    Ok(())
}

/// Encrypts the choice (None = blank) and proves the ballot valid. Returns (ciphertext, proof), both in the byte
/// formats of @universitas/pqballot.
/// `seed` is 32 random bytes from the caller (crypto.getRandomValues in a browser); everything secret derives from it.
pub fn prove_ballot(p: &Params, pk_bytes: &[u8], choice: Option<usize>, election: u64, voter: &[u8; 20], seed: [u8; 32]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let slots = decode_public_key(pk_bytes, p).slots;
    if matches!(choice, Some(c) if c >= slots) {
        return Err("no such candidate".into());
    }
    let m: Vec<u128> = (0..slots).map(|s| if Some(s) == choice { 1 } else { 0 }).collect();
    prove_plaintext(p, pk_bytes, &m, election, voter, seed)
}

/// Proves an arbitrary plaintext vector. Only valid ballots (at most one 1, all else 0) yield a proof that
/// verifies; tests use this to check that invalid ones are rejected.
pub fn prove_plaintext(p: &Params, pk_bytes: &[u8], m: &[u128], election: u64, voter: &[u8; 20], seed: [u8; 32]) -> Result<(Vec<u8>, Vec<u8>), String> {
    check_params(p)?;
    let pk = decode_public_key(pk_bytes, p);
    let (n, l) = (p.n, pk.slots);
    if m.len() != l {
        return Err("wrong number of slots".into());
    }
    let lay = Layout::new(n, l);
    let mut rng = StdRng::from_seed(seed);
    let Encryption { ciphertext, c1, c2, r, e1, e2, rho } = encrypt_with_witness(p, &pk, m, &mut rng);

    // the witness vector u, row by row
    let mut u = vec![0i32; lay.height];
    u[..n].copy_from_slice(&r);
    u[lay.e1()..lay.e1() + n].copy_from_slice(&e1);
    u[lay.e2()..lay.e2() + l].copy_from_slice(&e2);
    for s in 0..l {
        u[lay.m() + s] = (m[s] % p.t) as i32;
    }
    u[lay.rho()..lay.rho() + RHO_LEN].copy_from_slice(&rho);

    // commitment h = G u, then the challenges
    let g = commitment_matrix(lay.height);
    let h: Vec<Val> = g.iter().map(|gk| gk.iter().zip(&u).fold(Val::ZERO, |acc, (&x, &ui)| acc + x * to_field(ui))).collect();
    let a = alphas(p, pk_bytes, &h, &ciphertext, election, voter);
    let (air, sums) = build_air(p, &pk, &lay, a, &c1, &c2);

    // the trace
    let mut values = Val::zero_vec(lay.height * WIDTH);
    let mut t = vec![Val::ZERO; 1 + NUM_ALPHAS + COMMIT_ROWS];
    for i in 0..lay.height {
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
    debug_assert_eq!(t[1], sums[0]);
    let trace = RowMajorMatrix::new(values, WIDTH);
    let pv = public_values(&sums, &h, voter, election);
    let mut mmcs_seed = [0u8; 32];
    let mut pcs_seed = [0u8; 32];
    rng.fill_bytes(&mut mmcs_seed);
    rng.fill_bytes(&mut pcs_seed);
    let cfg = config(mmcs_seed, pcs_seed);
    let proof = prove(&cfg, &air, trace, &pv).map_err(|e| format!("proving failed: {e:?}"))?;
    let env = Envelope { version: 1, commitment: h.iter().map(|x| x.as_canonical_u64()).collect(), proof };
    let bytes = postcard::to_allocvec(&env).map_err(|e| e.to_string())?;
    Ok((ciphertext, bytes))
}

/// A ciphertext together with the witness that made it.
struct Encryption {
    ciphertext: Vec<u8>,
    c1: Vec<u128>,
    c2: Vec<u128>,
    r: Vec<i32>,
    e1: Vec<i32>,
    e2: Vec<i32>,
    rho: Vec<i32>,
}

/// Samples r, e1, e2 and the commitment randomness rho from `rng` and encrypts `m` with exactly them.
fn encrypt_with_witness(p: &Params, pk: &PublicKey, m: &[u128], rng: &mut StdRng) -> Encryption {
    let (n, l) = (p.n, pk.slots);
    let mut random = vec![0u8; pqballot_wasm::encrypt_random_len(p, l) + RHO_LEN];
    rng.fill_bytes(&mut random);
    let mut bits = Bits::new(&random);
    let r = bits.cbd(n, p.eta_s);
    let e1 = bits.cbd(n, p.eta_e);
    let e2 = bits.cbd(l, p.eta_e);
    let rho = bits.cbd(RHO_LEN, 1);
    let q = p.q;
    let fs = |v: i32| if v >= 0 { v as u128 } else { q - (-v) as u128 };
    let mut c1: Vec<u128> = e1.iter().map(|&x| fs(x)).collect();
    let mut c2: Vec<u128> = (0..l).map(|s| (fs(e2[s]) + p.delta() * m[s]) % q).collect();
    let mut row = Vec::with_capacity(n);
    for i in 0..n {
        if r[i] == 0 {
            continue;
        }
        expand_row(&pk.seed, i as u32, p, &mut row);
        let neg = r[i] < 0;
        for j in 0..n {
            c1[j] = if neg { (c1[j] + q - row[j]) % q } else { (c1[j] + row[j]) % q };
        }
        for s in 0..l {
            let b = pk.b[i * l + s];
            c2[s] = if neg { (c2[s] + q - b) % q } else { (c2[s] + b) % q };
        }
    }
    let ciphertext = encode_ciphertext(&c1, &c2, p);
    Encryption { ciphertext, c1, c2, r, e1, e2, rho }
}

fn public_values(sums: &[Val; NUM_ALPHAS], h: &[Val], voter: &[u8; 20], election: u64) -> Vec<Val> {
    let mut pv = sums.to_vec();
    pv.extend_from_slice(h);
    pv.extend_from_slice(&voter_limbs(voter));
    pv.push(Val::new(election % (GOLDILOCKS as u64)));
    pv
}

/// The parameter set the chain accepts (lwe-regev-v1:n4096-goldilocks), and the insecure dev set for tests.
pub const CHAIN_PARAMS: Params = Params { n: 4096, q: GOLDILOCKS, t: 1 << 20, eta_s: 1, eta_e: 21, flood_bits: 40 };
pub const DEV_PARAMS: Params = Params { n: 64, q: GOLDILOCKS, t: 1 << 20, eta_s: 1, eta_e: 21, flood_bits: 40 };
/// Most candidates (slots) a chain-checked ballot may have, and the largest proof accepted.
pub const MAX_SLOTS: usize = 64;
pub const MAX_PROOF_BYTES: usize = 1 << 20;
/// Bumped whenever the verifier's verdicts could change; the Besu precompile refuses another version.
pub const ABI_VERSION: u32 = 8;

/// The verification the chain runs. Unlike `verify_ballot`, it refuses everything but the fixed parameter sets,
/// keys made with the CRS seed, 1 to MAX_SLOTS candidates and inputs of exactly the right size, and it checks the
/// proof's shape before doing the n^2 work, so a caller cannot make validators do unbounded or unpriced work.
pub fn verify_ballot_chain(p: &Params, pk_bytes: &[u8], ciphertext: &[u8], proof: &[u8], election: u64, voter: &[u8; 20], allow_dev: bool) -> Result<(), String> {
    std::panic::catch_unwind(|| {
        let allowed = p.to_bytes() == CHAIN_PARAMS.to_bytes() || (allow_dev && p.to_bytes() == DEV_PARAMS.to_bytes());
        if !allowed {
            return Err("parameters not accepted on chain".to_string());
        }
        if proof.len() > MAX_PROOF_BYTES {
            return Err("proof too large".into());
        }
        let pk = pqballot_wasm::try_decode_public_key(pk_bytes, p).ok_or("malformed public key")?;
        if pk.slots == 0 || pk.slots > MAX_SLOTS {
            return Err("number of candidates out of range".into());
        }
        if pk.seed.as_slice() != crs_seed(p).as_slice() {
            return Err("public key does not use the common reference string".into());
        }
        // pack([u32 slots, elements]): 4-byte count, two 4-byte lengths, 4-byte slots, then the elements
        if ciphertext.len() != 16 + (p.n + pk.slots) * p.k() {
            return Err("ciphertext has the wrong length".into());
        }
        let env: Envelope = postcard::from_bytes(proof).map_err(|e| format!("bad proof encoding: {e}"))?;
        let ov = &env.proof.opened_values;
        let next_ok = ov.trace_next.as_ref().map_or(false, |t| t.len() == WIDTH);
        if ov.trace_local.len() != WIDTH || !next_ok || ov.quotient_chunks.is_empty() || ov.quotient_chunks.len() > 16 || ov.quotient_chunks.iter().any(|c| c.len() > 64) {
            return Err("proof has the wrong shape".into());
        }
        verify_ballot_inner(p, pk_bytes, ciphertext, proof, election, voter)
    })
    .unwrap_or_else(|_| Err("malformed key, ciphertext or proof".into()))
}

/// Checks a ballot's proof against the election's public key, the election id and the voter.
pub fn verify_ballot(p: &Params, pk_bytes: &[u8], ciphertext: &[u8], proof: &[u8], election: u64, voter: &[u8; 20]) -> Result<(), String> {
    // A malformed key, ciphertext or proof must give an error, never a crash: the chain's precompile calls this.
    std::panic::catch_unwind(|| verify_ballot_inner(p, pk_bytes, ciphertext, proof, election, voter))
        .unwrap_or_else(|_| Err("malformed key, ciphertext or proof".into()))
}

fn verify_ballot_inner(p: &Params, pk_bytes: &[u8], ciphertext: &[u8], proof: &[u8], election: u64, voter: &[u8; 20]) -> Result<(), String> {
    check_params(p)?;
    if pk_bytes.len() > 64 << 20 || ciphertext.len() > 16 << 20 || proof.len() > MAX_PROOF_BYTES {
        return Err("input too large".into());
    }
    let env: Envelope = postcard::from_bytes(proof).map_err(|e| format!("bad proof encoding: {e}"))?;
    if env.version != 1 || env.commitment.len() != COMMIT_ROWS || env.commitment.iter().any(|&x| x as u128 >= GOLDILOCKS) {
        return Err("bad proof header".into());
    }
    // decoders that never panic or allocate from an untrusted header: a WebAssembly trap leaks memory, and a huge
    // allocation aborts the whole process (the Besu node) where catch_unwind cannot help
    let pk = pqballot_wasm::try_decode_public_key(pk_bytes, p).ok_or("malformed public key")?;
    let (c1, c2) = pqballot_wasm::try_decode_ciphertext(ciphertext, p).ok_or("malformed ciphertext")?;
    if pk.slots == 0 || pk.slots > MAX_SLOTS || c2.len() != pk.slots {
        return Err("ciphertext and key disagree on the number of candidates".into());
    }
    let lay = Layout::new(p.n, pk.slots);
    let h: Vec<Val> = env.commitment.iter().map(|&x| Val::new(x)).collect();
    let a = alphas(p, pk_bytes, &h, ciphertext, election, voter);
    // The trace height is fixed by the parameters. Plonky3 takes it from the proof and only checks that the periodic
    // columns divide it, so a taller trace would repeat them and let a prover add up several copies of the witness,
    // multiplying every bound. With zero knowledge the committed domain is one bit larger than the trace.
    if env.proof.degree_bits != lay.height.trailing_zeros() as usize + 1 {
        return Err("proof has the wrong trace height".into());
    }
    let (air, sums) = build_air(p, &pk, &lay, a, &c1, &c2);
    let pv = public_values(&sums, &h, voter, election);
    verify(&config([0; 32], [0; 32]), &air, &env.proof, &pv).map_err(|e| format!("invalid proof: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqballot_wasm::{keygen_random_len, keygen_share};

    fn params(n: usize) -> Params {
        Params { n, q: GOLDILOCKS, t: 1 << 20, eta_s: 1, eta_e: 21, flood_bits: 40 }
    }

    fn key(p: &Params, slots: usize) -> Vec<u8> {
        let mut rng = StdRng::seed_from_u64(7);
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut r = vec![0u8; keygen_random_len(p, slots)];
        rng.fill_bytes(&mut r);
        keygen_share(p, &seed, slots, &r).1
    }

    const VOTER: [u8; 20] = [0xab; 20];

    #[test]
    fn honest_ballots_verify() {
        let p = params(64);
        let pk = key(&p, 3);
        for choice in [Some(0), Some(2), None] {
            let (ct, proof) = prove_ballot(&p, &pk, choice, 7, &VOTER, [1; 32]).unwrap();
            verify_ballot(&p, &pk, &ct, &proof, 7, &VOTER).unwrap();
        }
    }

    #[test]
    fn proof_is_bound_to_voter_election_and_ciphertext() {
        let p = params(64);
        let pk = key(&p, 2);
        let (ct, proof) = prove_ballot(&p, &pk, Some(1), 7, &VOTER, [2; 32]).unwrap();
        assert!(verify_ballot(&p, &pk, &ct, &proof, 8, &VOTER).is_err(), "other election");
        assert!(verify_ballot(&p, &pk, &ct, &proof, 7, &[0xcd; 20]).is_err(), "other voter");
        let (other_ct, _) = prove_ballot(&p, &pk, Some(0), 7, &VOTER, [3; 32]).unwrap();
        assert!(verify_ballot(&p, &pk, &other_ct, &proof, 7, &VOTER).is_err(), "swapped ciphertext");
        let other_key = { let mut k = key(&p, 2); let last = k.len() - 1; k[last] ^= 1; k };
        assert!(verify_ballot(&p, &pk.clone(), &ct, &proof, 7, &VOTER).is_ok());
        assert!(verify_ballot(&p, &other_key, &ct, &proof, 7, &VOTER).is_err(), "other public key");
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "a debug build refuses to prove broken constraints; run with --release")]
    fn invalid_plaintexts_do_not_verify() {
        let p = params(64);
        let pk = key(&p, 3);
        let mut checked = 0;
        for bad in [vec![1u128, 1, 0], vec![2, 0, 0], vec![0, (1 << 20) - 1, 1]] {
            // a debug build refuses to prove broken constraints; a release build makes a proof that must fail
            let proved = std::panic::catch_unwind(|| prove_plaintext(&p, &pk, &bad, 7, &VOTER, [4; 32]));
            if let Ok(Ok((ct, proof))) = proved {
                assert!(verify_ballot(&p, &pk, &ct, &proof, 7, &VOTER).is_err(), "{bad:?} must not verify");
                checked += 1;
            }
        }
        assert_eq!(checked, 3, "every invalid plaintext must reach the verifier");
    }

    #[test]
    fn ballots_decrypt_like_any_other() {
        // the proved ballot is an ordinary LWE ciphertext: tally and decrypt it with the shared code
        let p = params(64);
        let mut rng = StdRng::seed_from_u64(9);
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut r = vec![0u8; keygen_random_len(&p, 2)];
        rng.fill_bytes(&mut r);
        let (secret, pk) = keygen_share(&p, &seed, 2, &r);
        let (ct, _) = prove_ballot(&p, &pk, Some(1), 1, &VOTER, [5; 32]).unwrap();
        let sum = pqballot_wasm::tally_add(&p, None, &ct, 1000).unwrap();
        let mut fr = vec![0u8; pqballot_wasm::partial_random_len(2)];
        rng.fill_bytes(&mut fr);
        let d = pqballot_wasm::partial_decrypt(&p, &secret, &sum, &fr).unwrap();
        let (_, c2) = pqballot_wasm::decode_ciphertext(&sum, &p);
        let k = p.k();
        let totals: Vec<u128> = (0..2)
            .map(|s| {
                let mut dv = 0u128;
                for &x in &d[s * k..(s + 1) * k] {
                    dv = (dv << 8) | x as u128;
                }
                let v = (c2[s] + p.q - dv) % p.q;
                // round(v * t / q) with t = 2^20 and q < 2^64: v * t fits in u128
                ((v * p.t * 2 + p.q) / (2 * p.q)) % p.t
            })
            .collect();
        assert_eq!(totals, vec![0, 1000]);
    }
}

pub mod partial;
pub mod complaint;
pub mod anon;
pub mod hidden;
pub use partial::{prove_partial, verify_partial, verify_partial_chain};

// ---------------------------------------------------------------- C ABI (WebAssembly and native libraries)
//
// Same conventions as pqballot-wasm: buffers come from `alloc`, results are `[u32 length LE][bytes]` freed with
// `free_result`. A result whose first byte after the length is 0 is a success; 1 means an error message follows.

fn result(ok: Result<Vec<u8>, String>) -> *mut u8 {
    let body = match ok {
        Ok(b) => [vec![0u8], b].concat(),
        Err(e) => [vec![1u8], e.into_bytes()].concat(),
    };
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    let mut boxed = out.into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    ptr
}

unsafe fn slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 { &[] } else { std::slice::from_raw_parts(ptr, len) }
}

#[no_mangle]
pub extern "C" fn stark_alloc(len: usize) -> *mut u8 {
    let mut v = vec![0u8; len.max(1)].into_boxed_slice();
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

#[no_mangle]
pub unsafe extern "C" fn stark_dealloc(ptr: *mut u8, len: usize) {
    drop(Box::from_raw(std::slice::from_raw_parts_mut(ptr, len.max(1))));
}

#[no_mangle]
pub unsafe extern "C" fn stark_free_result(ptr: *mut u8) {
    let len = u32::from_le_bytes(std::slice::from_raw_parts(ptr, 4).try_into().unwrap()) as usize;
    drop(Box::from_raw(std::slice::from_raw_parts_mut(ptr, 4 + len)));
}

/// choice: candidate index, or u32::MAX for a blank ballot. Result on success: pack-free
/// `[u32 ciphertext length LE][ciphertext][proof]`.
#[no_mangle]
pub unsafe extern "C" fn stark_prove(params: *const u8, pk: *const u8, pk_len: usize, choice: u32, election: u64, voter: *const u8, seed: *const u8) -> *mut u8 {
    let p = Params::from_bytes(slice(params, 48));
    let voter: [u8; 20] = slice(voter, 20).try_into().unwrap();
    let seed: [u8; 32] = slice(seed, 32).try_into().unwrap();
    let choice = if choice == u32::MAX { None } else { Some(choice as usize) };
    result(prove_ballot(&p, slice(pk, pk_len), choice, election, &voter, seed).map(|(ct, proof)| {
        let mut out = (ct.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&ct);
        out.extend_from_slice(&proof);
        out
    }))
}

/// Expands the chain's CRS matrix ahead of time (about 0.4 s and 128 MiB at n = 4096), so the first ballot a node
/// checks costs no more than the others.
#[no_mangle]
pub extern "C" fn stark_warm_chain() {
    let _ = crs_matrix(&CHAIN_PARAMS);
}

#[no_mangle]
pub extern "C" fn stark_abi_version() -> u32 {
    ABI_VERSION
}

/// The chain's check (see `verify_ballot_chain`). allow_dev = 1 also accepts the insecure dev parameters (tests only).
#[no_mangle]
pub unsafe extern "C" fn stark_verify_chain(params: *const u8, pk: *const u8, pk_len: usize, ct: *const u8, ct_len: usize, proof: *const u8, proof_len: usize, election: u64, voter: *const u8, allow_dev: u32) -> *mut u8 {
    let p = Params::from_bytes(slice(params, 48));
    let voter: [u8; 20] = slice(voter, 20).try_into().unwrap();
    result(verify_ballot_chain(&p, slice(pk, pk_len), slice(ct, ct_len), slice(proof, proof_len), election, &voter, allow_dev == 1).map(|_| Vec::new()))
}

#[no_mangle]
pub unsafe extern "C" fn stark_verify(params: *const u8, pk: *const u8, pk_len: usize, ct: *const u8, ct_len: usize, proof: *const u8, proof_len: usize, election: u64, voter: *const u8) -> *mut u8 {
    let p = Params::from_bytes(slice(params, 48));
    let voter: [u8; 20] = slice(voter, 20).try_into().unwrap();
    result(verify_ballot(&p, slice(pk, pk_len), slice(ct, ct_len), slice(proof, proof_len), election, &voter).map(|_| Vec::new()))
}

/// Proves a partial decryption (see `partial::prove_partial`). Result on success: the proof bundle.
#[no_mangle]
pub unsafe extern "C" fn stark_prove_partial(params: *const u8, secret: *const u8, secret_len: usize, key: *const u8, key_len: usize, ct: *const u8, ct_len: usize, d: *const u8, d_len: usize, election: u64, trustee: *const u8, set_mask: u32, seed: *const u8) -> *mut u8 {
    let p = Params::from_bytes(slice(params, 48));
    let trustee: [u8; 20] = slice(trustee, 20).try_into().unwrap();
    let seed: [u8; 32] = slice(seed, 32).try_into().unwrap();
    result(prove_partial(&p, slice(secret, secret_len), slice(key, key_len), slice(ct, ct_len), slice(d, d_len), election, &trustee, set_mask, seed))
}

/// The chain's check of a partial decryption proof (see `partial::verify_partial_chain`).
#[no_mangle]
pub unsafe extern "C" fn stark_verify_partial_chain(params: *const u8, key: *const u8, key_len: usize, ct: *const u8, ct_len: usize, d: *const u8, d_len: usize, proof: *const u8, proof_len: usize, election: u64, trustee: *const u8, set_mask: u32, allow_dev: u32) -> *mut u8 {
    let p = Params::from_bytes(slice(params, 48));
    let trustee: [u8; 20] = slice(trustee, 20).try_into().unwrap();
    result(verify_partial_chain(&p, slice(key, key_len), slice(ct, ct_len), slice(d, d_len), slice(proof, proof_len), election, &trustee, set_mask, allow_dev == 1).map(|_| Vec::new()))
}

/// The chain's judge of a complaint about a dealer (see `complaint::judge_chain`): the result body is one byte, 1 when
/// the dealer is at fault and 2 when the complainer is; an error when the complaint cannot be judged.
#[no_mangle]
pub unsafe extern "C" fn stark_judge_dealing_chain(params: *const u8, input: *const u8, input_len: usize, allow_dev: u32) -> *mut u8 {
    let p = Params::from_bytes(slice(params, 48));
    result(complaint::judge_chain(&p, slice(input, input_len), allow_dev == 1).map(|v| vec![v]))
}

/// Proofs made by a prover that does not follow `prove_ballot`.
#[cfg(test)]
mod adversarial {
    use super::*;
    use pqballot_wasm::{keygen_random_len, keygen_share};

    /// Malicious prover: trace of height COPIES*H; the verifier's periodic columns (length H) repeat,
    /// so the effective witness is the sum of the copies: r in [-COPIES, COPIES], e in [-31*COPIES, 31*COPIES].
    #[test]
    fn stretched_trace_is_rejected() {
        const COPIES: usize = 4;
        let p = Params { n: 64, q: GOLDILOCKS, t: 1 << 20, eta_s: 1, eta_e: 21, flood_bits: 40 };
        let mut rng = StdRng::seed_from_u64(7);
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut rr = vec![0u8; keygen_random_len(&p, 2)];
        rng.fill_bytes(&mut rr);
        let pk_bytes = keygen_share(&p, &seed, 2, &rr).1;
        let pk = decode_public_key(&pk_bytes, &p);
        let (n, l) = (p.n, pk.slots);
        let lay = Layout::new(n, l);
        let hgt = lay.height;
        // each copy: r_c = +1 everywhere, e_c = +31 everywhere, m only in copy 0 = (0,1)
        let mut u = vec![0i32; COPIES * hgt];
        let mut r = vec![0i64; n];
        let mut e1 = vec![0i64; n];
        let mut e2 = vec![0i64; l];
        for c in 0..COPIES {
            let off = c * hgt;
            for i in 0..n { u[off + i] = 1; r[i] += 1; }
            for j in 0..n { u[off + lay.e1() + j] = 31; e1[j] += 31; }
            for s in 0..l { u[off + lay.e2() + s] = 31; e2[s] += 31; }
        }
        u[lay.m() + 1] = 1;
        let q = p.q;
        let fs = |v: i64| if v >= 0 { (v as u128) % q } else { q - ((-v) as u128 % q) };
        let mut c1: Vec<u128> = e1.iter().map(|&x| fs(x)).collect();
        let mut c2: Vec<u128> = (0..l).map(|s| (fs(e2[s]) + p.delta() * if s == 1 { 1 } else { 0 }) % q).collect();
        let mut row = Vec::new();
        for i in 0..n {
            expand_row(&pk.seed, i as u32, &p, &mut row);
            for j in 0..n { c1[j] = (c1[j] + fs(r[i]) * row[j] % q) % q; }
            for s in 0..l { c2[s] = (c2[s] + fs(r[i]) * pk.b[i * l + s] % q) % q; }
        }
        let ciphertext = encode_ciphertext(&c1, &c2, &p);
        let g = commitment_matrix(hgt);
        let h: Vec<Val> = g.iter().map(|gk| (0..COPIES * hgt).fold(Val::ZERO, |acc, i| acc + gk[i % hgt] * to_field(u[i]))).collect();
        let a = alphas(&p, &pk_bytes, &h, &ciphertext, 7, &[0xab; 20]);
        let (air, sums) = build_air(&p, &pk, &lay, a, &c1, &c2);
        let big = COPIES * hgt;
        let mut values = Val::zero_vec(big * WIDTH);
        let mut t = vec![Val::ZERO; 1 + NUM_ALPHAS + COMMIT_ROWS];
        for i in 0..big {
            let pi = i % hgt;
            let rowv = &mut values[i * WIDTH..(i + 1) * WIDTH];
            let ui = u[i];
            rowv[C_U] = to_field(ui);
            rowv[C_SIGN] = if ui < 0 { Val::ONE } else { Val::ZERO };
            let mag = ui.unsigned_abs();
            for k in 0..MAX_MAG_BITS { rowv[C_BITS + k] = Val::new(((mag >> k) & 1) as u64); }
            rowv[C_MSUM] = t[0];
            for a in 0..NUM_ALPHAS { rowv[C_S + a] = t[1 + a]; }
            for k in 0..COMMIT_ROWS { rowv[C_H + k] = t[1 + NUM_ALPHAS + k]; }
            let uf = to_field(ui);
            t[0] += uf * air.periodic[P_IS_M][pi];
            for a in 0..NUM_ALPHAS { t[1 + a] += uf * air.periodic[P_W + a][pi]; }
            for k in 0..COMMIT_ROWS { t[1 + NUM_ALPHAS + k] += uf * air.periodic[P_G + k][pi]; }
        }
        for a in 0..NUM_ALPHAS { assert_eq!(t[1 + a], sums[a]); }
        let trace = RowMajorMatrix::new(values, WIDTH);
        let pv = public_values(&sums, &h, &[0xab; 20], 7);
        let proof = prove(&config([1; 32], [2; 32]), &air, trace, &pv).unwrap();
        let env = Envelope { version: 1, commitment: h.iter().map(|x| x.as_canonical_u64()).collect(), proof };
        let bytes = postcard::to_allocvec(&env).unwrap();
        // r = 4 everywhere and every error = 124 would pass the constraints of a 4x taller trace: the verifier must refuse it
        let err = verify_ballot(&p, &pk_bytes, &ciphertext, &bytes, 7, &[0xab; 20]).unwrap_err();
        assert!(err.contains("trace height"), "{err}");
    }

    #[test]
    fn malformed_inputs_give_errors_not_crashes() {
        let p = Params { n: 64, q: GOLDILOCKS, t: 1 << 20, eta_s: 1, eta_e: 21, flood_bits: 40 };
        let mut rng = StdRng::seed_from_u64(3);
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut rr = vec![0u8; keygen_random_len(&p, 2)];
        rng.fill_bytes(&mut rr);
        let pk = keygen_share(&p, &seed, 2, &rr).1;
        let (ct, proof) = prove_ballot(&p, &pk, Some(0), 1, &[1; 20], [9; 32]).unwrap();
        assert!(verify_ballot(&p, &pk[..pk.len() / 2], &ct, &proof, 1, &[1; 20]).is_err());
        assert!(verify_ballot(&p, &pk, &ct[..10], &proof, 1, &[1; 20]).is_err());
        assert!(verify_ballot(&p, &pk, &ct, &proof[..proof.len() / 2], 1, &[1; 20]).is_err());
        assert!(verify_ballot(&p, &pk, &ct, &[], 1, &[1; 20]).is_err());
        // a header that claims 2^32 - 1 parts (once an attempt to allocate 64 GiB, which aborts the process)
        let mut huge = ct.clone();
        huge[0..4].copy_from_slice(&[0xff; 4]);
        assert!(verify_ballot(&p, &pk, &huge, &proof, 1, &[1; 20]).is_err());
        assert!(verify_ballot_chain(&p, &pk, &huge, &proof, 1, &[1; 20], true).is_err());
        // an element not below q
        let mut big = ct.clone();
        let len = big.len();
        big[len - 8..].copy_from_slice(&[0xff; 8]);
        assert!(verify_ballot(&p, &pk, &big, &proof, 1, &[1; 20]).is_err());
        let mut bad_key = pk.clone();
        bad_key[0..4].copy_from_slice(&[0xff; 4]);
        assert!(verify_ballot(&p, &bad_key, &ct, &proof, 1, &[1; 20]).is_err());
    }
}

/// Soundness as Plonky3's own calculator computes it for this AIR and these FRI parameters.
#[cfg(test)]
mod security {
    use super::*;
    use p3_air::symbolic::AirLayout;
    use p3_field::coset::TwoAdicMultiplicativeCoset;
    use p3_security::fri::FriRegime;
    use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};

    pub fn report(n: usize, slots: usize) -> (usize, usize, usize) {
        report_with(n, slots, LOG_BLOWUP, NUM_QUERIES, QUERY_POW_BITS)
    }

    pub fn report_with(n: usize, slots: usize, log_blowup: usize, num_queries: usize, query_pow: usize) -> (usize, usize, usize) {
        let lay = Layout::new(n, slots);
        let air = BallotAir { periodic: (0..NUM_PERIODIC).map(|_| vec![Val::ONE; lay.height]).collect() };
        let fri = FriRegime { log_blowup, num_queries, log_final_poly_len: 0, max_log_arity: 3, commit_pow_bits: 0, query_pow_bits: query_pow };
        let layout = AirLayout { main_width: WIDTH, num_public_values: NUM_PV, num_periodic_columns: NUM_PERIODIC, ..Default::default() };
        let dom = TwoAdicMultiplicativeCoset::new(Val::ONE, lay.height.trailing_zeros() as usize).unwrap();
        let params = StarkSecurityParams::from_air::<Val, Challenge, _>(fri, &air, layout, dom, 64 * 5, 128, 2, OpeningShape::hiding(NUM_RANDOM_CODEWORDS), p3_security::grinding::GrindingSites { batch_combination: 10, ..p3_security::grinding::GrindingSites::NONE });
        let db = lay.height.trailing_zeros() as usize + 1;
        let c = ConjecturedSecurity::compute_from_params(&params, db);
        let pr = ProvenSecurity::compute_from_proof(db, &params);
        (c.security_bits as usize, pr.unique_decoding_bits as usize, pr.list_decoding_bits as usize)
    }

    #[test]
    fn security_report() {
        for (n, slots) in [(4096usize, 8usize), (4096, 64), (2048, 8)] {
            let (c, udr, ldr) = report(n, slots);
            println!("n={n} slots={slots} height={} conjectured={c} proven-udr={udr} proven-ldr={ldr}", Layout::new(n, slots).height);
        }
        let (c, _, ldr) = report(4096, 8);
        assert!(c >= 128, "conjectured soundness {c}");
        assert!(ldr >= 100, "proven soundness {ldr}");
    }
}

/// The chain's check refuses what the general verifier would spend unbounded work on.
#[cfg(test)]
mod chain_checks {
    use super::*;
    use pqballot_wasm::{keygen_random_len, keygen_share};

    fn ballot(p: &Params, seed: &[u8], slots: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut rng = StdRng::seed_from_u64(5);
        let mut r = vec![0u8; keygen_random_len(p, slots)];
        rng.fill_bytes(&mut r);
        let pk = keygen_share(p, seed, slots, &r).1;
        let (ct, proof) = prove_ballot(p, &pk, Some(0), 3, &[2; 20], [8; 32]).unwrap();
        (pk, ct, proof)
    }

    #[test]
    fn only_fixed_parameters_crs_keys_and_exact_sizes() {
        let p = DEV_PARAMS;
        let (pk, ct, proof) = ballot(&p, &crs_seed(&p), 2);
        verify_ballot_chain(&p, &pk, &ct, &proof, 3, &[2; 20], true).unwrap();
        // dev parameters are refused unless explicitly allowed
        assert!(verify_ballot_chain(&p, &pk, &ct, &proof, 3, &[2; 20], false).unwrap_err().contains("not accepted"));
        // a key with its own seed: the proof is valid, but the chain refuses the key
        let (pk2, ct2, proof2) = ballot(&p, &[1; 32], 2);
        verify_ballot(&p, &pk2, &ct2, &proof2, 3, &[2; 20]).unwrap();
        assert!(verify_ballot_chain(&p, &pk2, &ct2, &proof2, 3, &[2; 20], true).unwrap_err().contains("reference string"));
        // other dimensions, zero candidates and wrong lengths are refused before any heavy work
        let big = Params { n: 32768, ..p };
        assert!(verify_ballot_chain(&big, &pk, &ct, &proof, 3, &[2; 20], true).is_err());
        let zero_slots = pqballot_wasm::encode_public_key(&PublicKey { seed: crs_seed(&p).to_vec(), slots: 0, b: vec![] }, &p);
        assert!(verify_ballot_chain(&p, &zero_slots, &ct, &proof, 3, &[2; 20], true).is_err());
        assert!(verify_ballot_chain(&p, &pk, &ct[..ct.len() - 8], &proof, 3, &[2; 20], true).is_err());
        assert!(verify_ballot_chain(&p, &pk, &ct, &vec![0u8; MAX_PROOF_BYTES + 1], 3, &[2; 20], true).is_err());
    }
}
