//! Anonymous weighted ballots: the voter's weight, and so their group, stays secret (spec, section 19).
//!
//! Before voting, every eligible voter registers a leaf `Poseidon2(s, LEAF)` for a secret `s` known only to them.
//! The election keeps one Merkle tree per weight class (all voters with the same points), so the classes' sizes are
//! public and checkable, but nothing links a ballot to a leaf. A ballot proves, besides everything the public-weight
//! ballot proves (section 13):
//!
//! 1. the voter knows `s` whose leaf is in the tree of one of the election's classes `g` (the class stays secret);
//! 2. `nullifier = Poseidon2(s, election, NULLIFIER)`, so each voter has one ballot per election (a re-vote with the
//!    same nullifier replaces the earlier one) and nobody without `s` can link the nullifier to the leaf;
//! 3. the plaintext is `W` for the chosen candidate (or nothing, for a blank ballot) and `W` in the last slot, the
//!    turnout, where `W` is the points of class `g`.
//!
//! The ballots are summed with weight 1 each: the weights are inside them. The decrypted last slot is the turnout in
//! points, which the statute's quorum rule needs.
//!
//! The trace extends the ballot AIR of lib.rs with one row per class in the witness column (the class selector,
//! committed like the rest of the witness), a constant column W, and a Poseidon2 section: 2 + DEPTH permutations of
//! 32 rows each (one round per row: 1 initial linear layer, 4 full, 22 partial and 4 full rounds, then a link row).
//! Every constraint stays at degree 3: x^7 goes through two auxiliary columns per lane.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{
    GenericPoseidon2LinearLayersGoldilocks, GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL,
    GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL, GOLDILOCKS_POSEIDON2_RC_8_INTERNAL,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_uni_stark::{prove, verify};
use pqballot_wasm::{decode_public_key, Params, PublicKey};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use sha3::{Digest, Keccak256};

use super::{
    check_params, commitment_matrix, config, crs_seed, encrypt_with_witness, field_from, selector, shake, to_field,
    weights, Encryption, Envelope, Layout, Val, CHAIN_PARAMS, COMMIT_ROWS, DEV_PARAMS, GOLDILOCKS, MAX_MAG_BITS,
    MAX_PROOF_BYTES, MAX_SLOTS, NUM_ALPHAS, RHO_LEN,
};

/// Depth of every class tree: up to 65,536 voters per weight class.
pub const DEPTH: usize = 16;
/// Most weight classes an election may have (distinct points values among its voters).
pub const MAX_CLASSES: usize = 8;
/// Envelope version of an anonymous ballot proof (public-weight ballots use 1).
pub const ANON_VERSION: u8 = 3;
/// Domain tags in the fifth lane of the leaf and nullifier permutations.
pub const DOM_LEAF: u64 = 0x4c45_4146; // "LEAF"
pub const DOM_NULLIFIER: u64 = 0x4e55_4c4c; // "NULL"

pub(crate) const ROUND_ROWS: usize = 32;
const PERMS: usize = 2 + DEPTH; // nullifier, leaf, then one per tree level
const ROW_NUL_IN: usize = 0;
const ROW_NUL_OUT: usize = ROUND_ROWS - 1;
const ROW_LEAF_IN: usize = ROUND_ROWS;
const ROW_ROOT_OUT: usize = PERMS * ROUND_ROWS - 1;

// ---------------------------------------------------------------- Poseidon2 (width 8, Plonky3's Goldilocks constants)

pub type Digest4 = [Val; 4];

fn sbox(x: Val) -> Val {
    let x2 = x * x;
    let x3 = x2 * x;
    x3 * x3 * x
}

pub(crate) fn external<R: PrimeCharacteristicRing>(s: &mut [R; 8]) {
    <GenericPoseidon2LinearLayersGoldilocks as GenericPoseidon2LinearLayers<8>>::external_linear_layer(s);
}

pub(crate) fn internal<R: PrimeCharacteristicRing>(s: &mut [R; 8]) {
    <GenericPoseidon2LinearLayersGoldilocks as GenericPoseidon2LinearLayers<8>>::internal_linear_layer(s);
}

/// Round constant of lane `k` for the transition out of row offset `o` (0..32) of a permutation.
pub(crate) fn round_constant(o: usize, k: usize) -> Val {
    match o {
        1..=4 => GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL[o - 1][k],
        5..=26 if k == 0 => GOLDILOCKS_POSEIDON2_RC_8_INTERNAL[o - 5],
        27..=30 => GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL[o - 27][k],
        _ => Val::ZERO,
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Step {
    Init,
    Full,
    Partial,
    None,
}

pub(crate) fn step(o: usize) -> Step {
    match o {
        0 => Step::Init,
        1..=4 | 27..=30 => Step::Full,
        5..=26 => Step::Partial,
        _ => Step::None,
    }
}

/// The 32 states of one permutation, row by row (the last is the output).
pub(crate) fn permutation_rows(input: [Val; 8]) -> Vec<[Val; 8]> {
    let mut rows = Vec::with_capacity(ROUND_ROWS);
    let mut s = input;
    rows.push(s);
    for o in 0..ROUND_ROWS - 1 {
        match step(o) {
            Step::Init => external(&mut s),
            Step::Full => {
                for k in 0..8 {
                    s[k] = sbox(s[k] + round_constant(o, k));
                }
                external(&mut s);
            }
            Step::Partial => {
                s[0] = sbox(s[0] + round_constant(o, 0));
                internal(&mut s);
            }
            Step::None => {}
        }
        rows.push(s);
    }
    rows
}

pub fn permute(input: [Val; 8]) -> [Val; 8] {
    *permutation_rows(input).last().unwrap()
}

/// Merkle compression: the first half of the permutation of (left, right).
pub fn compress(left: &Digest4, right: &Digest4) -> Digest4 {
    let o = permute([left[0], left[1], left[2], left[3], right[0], right[1], right[2], right[3]]);
    [o[0], o[1], o[2], o[3]]
}

pub fn leaf_of(secret: &Digest4) -> Digest4 {
    let o = permute([secret[0], secret[1], secret[2], secret[3], Val::new(DOM_LEAF), Val::ZERO, Val::ZERO, Val::ZERO]);
    [o[0], o[1], o[2], o[3]]
}

pub fn nullifier_of(secret: &Digest4, election: u64) -> Digest4 {
    let e = Val::new(election % (GOLDILOCKS as u64));
    let o = permute([secret[0], secret[1], secret[2], secret[3], e, Val::new(DOM_NULLIFIER), Val::ZERO, Val::ZERO]);
    [o[0], o[1], o[2], o[3]]
}

/// zeros[d] is the root of an empty subtree of height d (zeros[0] is the empty leaf, all zeros).
pub fn zero_hashes() -> Vec<Digest4> {
    let mut z = vec![[Val::ZERO; 4]];
    for d in 0..DEPTH {
        let next = compress(&z[d], &z[d]);
        z.push(next);
    }
    z
}

fn levels(leaves: &[Digest4]) -> Result<Vec<Vec<Digest4>>, String> {
    if leaves.len() > 1 << DEPTH {
        return Err("too many leaves for the tree".into());
    }
    let zeros = zero_hashes();
    let mut lv = vec![leaves.to_vec()];
    for d in 0..DEPTH {
        let cur = &lv[d];
        let next: Vec<Digest4> = (0..cur.len().div_ceil(2))
            .map(|i| compress(&cur[2 * i], cur.get(2 * i + 1).unwrap_or(&zeros[d])))
            .collect();
        lv.push(next);
    }
    Ok(lv)
}

/// Root of the depth-DEPTH tree whose first leaves are `leaves` (the rest empty), as the contract builds it.
pub fn merkle_root(leaves: &[Digest4]) -> Result<Digest4, String> {
    let lv = levels(leaves)?;
    Ok(lv[DEPTH].first().copied().unwrap_or(zero_hashes()[DEPTH]))
}

/// The siblings from the leaf up, for the leaf at `index`.
pub fn merkle_path(leaves: &[Digest4], index: usize) -> Result<Vec<Digest4>, String> {
    if index >= leaves.len() {
        return Err("no such leaf".into());
    }
    let lv = levels(leaves)?;
    let zeros = zero_hashes();
    Ok((0..DEPTH).map(|d| *lv[d].get((index >> d) ^ 1).unwrap_or(&zeros[d])).collect())
}

// ---------------------------------------------------------------- bytes

/// A digest as 32 bytes: four big-endian u64 limbs, each below the Goldilocks prime.
pub fn digest_from_bytes(b: &[u8]) -> Result<Digest4, String> {
    if b.len() != 32 {
        return Err("a digest has 32 bytes".into());
    }
    let mut d = [Val::ZERO; 4];
    for k in 0..4 {
        let v = u64::from_be_bytes(b[8 * k..8 * k + 8].try_into().unwrap());
        if v as u128 >= GOLDILOCKS {
            return Err("digest limb not below the field prime".into());
        }
        d[k] = Val::new(v);
    }
    Ok(d)
}

pub fn digest_to_bytes(d: &Digest4) -> [u8; 32] {
    let mut out = [0u8; 32];
    for k in 0..4 {
        out[8 * k..8 * k + 8].copy_from_slice(&d[k].as_canonical_u64().to_be_bytes());
    }
    out
}

/// The voter's secret from 32 bytes of key material (every limb reduced below the prime).
pub fn secret_from_seed(seed: &[u8; 32]) -> Digest4 {
    let mut x = shake(&[b"universitas-anon-secret-v1", seed]);
    [0, 1, 2, 3].map(|_| field_from(&mut x))
}

/// The election's public classes: one tree root and one points value per class.
#[derive(Clone, Debug, PartialEq)]
pub struct Statement {
    pub roots: Vec<Digest4>,
    pub weights: Vec<u64>,
    /// Candidates in the election; the key must have one slot more (the turnout).
    pub candidates: u8,
    /// How many ballots the chain already holds for this ballot's nullifier. Binding it into the proof makes an
    /// earlier ballot unusable once a later one is in, so nobody can replay a voter's old ballot over a re-vote.
    pub seq: u32,
}

impl Statement {
    /// Format: one byte with the number of classes (1..=8), the roots (32 bytes each, see `digest_from_bytes`), the
    /// points (4 bytes each, big-endian), one byte with the number of candidates, then the ballot's sequence number
    /// for its nullifier (4 bytes, big-endian).
    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        let classes = *b.first().ok_or("empty statement")? as usize;
        if classes == 0 || classes > MAX_CLASSES || b.len() != 1 + 36 * classes + 5 {
            return Err("statement has the wrong size".into());
        }
        let roots = (0..classes).map(|g| digest_from_bytes(&b[1 + 32 * g..1 + 32 * g + 32])).collect::<Result<Vec<_>, _>>()?;
        let off = 1 + 32 * classes;
        let weights: Vec<u64> = (0..classes).map(|g| u32::from_be_bytes(b[off + 4 * g..off + 4 * g + 4].try_into().unwrap()) as u64).collect();
        let tail = 1 + 36 * classes;
        let candidates = b[tail];
        let seq = u32::from_be_bytes(b[tail + 1..tail + 5].try_into().unwrap());
        let s = Statement { roots, weights, candidates, seq };
        s.check(1 << 20)?;
        Ok(s)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![self.roots.len() as u8];
        for r in &self.roots {
            out.extend_from_slice(&digest_to_bytes(r));
        }
        for &w in &self.weights {
            out.extend_from_slice(&(w as u32).to_be_bytes());
        }
        out.push(self.candidates);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out
    }

    fn check(&self, t: u128) -> Result<(), String> {
        if self.roots.is_empty() || self.roots.len() > MAX_CLASSES || self.roots.len() != self.weights.len() {
            return Err("an election has 1 to 8 classes, each with a root and points".into());
        }
        if self.weights.iter().any(|&w| w == 0 || w as u128 >= t) {
            return Err("class points must be between 1 and t - 1".into());
        }
        if self.candidates == 0 || self.candidates as usize > MAX_SLOTS {
            return Err("an election has 1 to MAX_SLOTS candidates".into());
        }
        Ok(())
    }

    fn digest(&self, p: &Params, pk_bytes: &[u8], election: u64) -> [Val; 4] {
        let mut k = Keccak256::new();
        Digest::update(&mut k, b"universitas-anon-statement-v2");
        Digest::update(&mut k, p.to_bytes());
        Digest::update(&mut k, Keccak256::digest(pk_bytes));
        Digest::update(&mut k, election.to_le_bytes());
        Digest::update(&mut k, self.to_bytes());
        let d = k.finalize();
        [0, 1, 2, 3].map(|i| Val::new(u64::from_le_bytes(d[8 * i..8 * i + 8].try_into().unwrap()) % (GOLDILOCKS as u64)))
    }
}

// ---------------------------------------------------------------- the AIR

const P_IS_R: usize = 0;
const P_IS_E: usize = 1;
const P_IS_CAND: usize = 2;
const P_IS_TURN: usize = 3;
const P_IS_GRP: usize = 4;
const P_IS_RHO: usize = 5;
const P_W: usize = 6; // NUM_ALPHAS
const P_G: usize = P_W + NUM_ALPHAS; // COMMIT_ROWS
const P_WG: usize = P_G + COMMIT_ROWS; // class points on the class rows
const P_RG: usize = P_WG + 1; // 4 root limbs on the class rows
const P_QINIT: usize = P_RG + 4;
const P_QFULL: usize = P_QINIT + 1;
const P_QPART: usize = P_QFULL + 1;
const P_RC: usize = P_QPART + 1; // 8
const P_QLINK: usize = P_RC + 8;
const P_QNULIN: usize = P_QLINK + 1;
const P_QNULOUT: usize = P_QNULIN + 1;
const P_QLEAFIN: usize = P_QNULOUT + 1;
const P_QROOTOUT: usize = P_QLEAFIN + 1;
const NUM_PERIODIC: usize = P_QROOTOUT + 1;

const C_U: usize = 0;
const C_SIGN: usize = 1;
const C_BITS: usize = 2;
const C_MSUM: usize = C_BITS + MAX_MAG_BITS;
const C_S: usize = C_MSUM + 1;
const C_H: usize = C_S + NUM_ALPHAS;
const C_W: usize = C_H + COMMIT_ROWS;
const C_GCNT: usize = C_W + 1;
const C_WSEL: usize = C_GCNT + 1;
const C_ROOT: usize = C_WSEL + 1; // 4
const C_CPY: usize = C_ROOT + 4; // 4
const C_P: usize = C_CPY + 4; // 8 Poseidon2 state
const C_A: usize = C_P + 8; // 8: (s + rc)^3
const C_Y: usize = C_A + 8; // 8: (s + rc)^7
const C_SIB: usize = C_Y + 8; // 4
const C_BIT: usize = C_SIB + 4;
pub const WIDTH: usize = C_BIT + 1;

const PV_C: usize = 0;
const PV_H: usize = NUM_ALPHAS;
const PV_NUL: usize = PV_H + COMMIT_ROWS;
const PV_ELECTION: usize = PV_NUL + 4;
const PV_STMT: usize = PV_ELECTION + 1;
const NUM_PV: usize = PV_STMT + 4;

pub struct AnonAir {
    periodic: Vec<Vec<Val>>,
}

impl BaseAir<Val> for AnonAir {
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

impl<AB: AirBuilder<F = Val>> Air<AB> for AnonAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let pv: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let l = |c: usize| -> AB::Expr { local[c].into() };
        let nx = |c: usize| -> AB::Expr { next[c].into() };

        // --- the witness column, as in lib.rs, except that a slot of m holds 0 or W
        let u = l(C_U);
        let sign = l(C_SIGN);
        builder.assert_bool(sign.clone());
        let mut mag = AB::Expr::ZERO;
        for k in 0..MAX_MAG_BITS {
            let b = l(C_BITS + k);
            builder.assert_bool(b.clone());
            mag += b * AB::Expr::from_u64(1 << k);
        }
        let (is_r, is_e, is_cand, is_turn, is_grp, is_rho) = (
            per[P_IS_R].clone(),
            per[P_IS_E].clone(),
            per[P_IS_CAND].clone(),
            per[P_IS_TURN].clone(),
            per[P_IS_GRP].clone(),
            per[P_IS_RHO].clone(),
        );
        let is_m = is_cand.clone() + is_turn.clone();
        builder.assert_zero((AB::Expr::ONE - is_m.clone()) * (u.clone() - (AB::Expr::ONE - sign.clone() * AB::Expr::TWO) * mag));
        for k in 1..MAX_MAG_BITS {
            builder.assert_zero((is_r.clone() + is_m.clone() + is_grp.clone() + is_rho.clone()) * l(C_BITS + k));
        }
        builder.assert_zero(is_e.clone() * l(C_BITS + 5));
        builder.assert_zero((is_m.clone() + is_grp.clone()) * sign);
        let padding = AB::Expr::ONE - is_r - is_e - is_m - is_grp.clone() - is_rho;
        builder.assert_zero(padding * u.clone());

        // the weight: constant, W on the chosen candidate's slot (bit 0 says which) and on the turnout slot
        let w = l(C_W);
        builder.when_transition().assert_eq(nx(C_W), w.clone());
        let b0 = l(C_BITS);
        builder.assert_zero(is_cand.clone() * (u.clone() - b0.clone() * w.clone()));
        builder.assert_zero(is_turn * (u.clone() - w.clone()));

        // --- Poseidon2 rows: a = (s + rc)^3 and y = (s + rc)^7 on every row
        let state: Vec<AB::Expr> = (0..8).map(|k| l(C_P + k)).collect();
        let x: Vec<AB::Expr> = (0..8).map(|k| state[k].clone() + per[P_RC + k].clone()).collect();
        for k in 0..8 {
            let a = l(C_A + k);
            builder.assert_zero(a.clone() - x[k].clone() * x[k].clone() * x[k].clone());
            builder.assert_zero(l(C_Y + k) - a.clone() * a * x[k].clone());
        }
        let mut init: [AB::Expr; 8] = std::array::from_fn(|k| state[k].clone());
        external(&mut init);
        let mut full: [AB::Expr; 8] = std::array::from_fn(|k| l(C_Y + k));
        external(&mut full);
        let mut part: [AB::Expr; 8] = std::array::from_fn(|k| if k == 0 { l(C_Y) } else { x[k].clone() });
        internal(&mut part);
        let (qi, qf, qp) = (per[P_QINIT].clone(), per[P_QFULL].clone(), per[P_QPART].clone());
        for k in 0..8 {
            let s_next = nx(C_P + k);
            builder.when_transition().assert_zero(
                qi.clone() * (s_next.clone() - init[k].clone())
                    + qf.clone() * (s_next.clone() - full[k].clone())
                    + qp.clone() * (s_next - part[k].clone()),
            );
        }
        // Merkle link: the next permutation's input is (cur, sib) or (sib, cur), by the path bit
        let ql = per[P_QLINK].clone();
        let bit = l(C_BIT);
        builder.assert_zero(ql.clone() * bit.clone() * (AB::Expr::ONE - bit.clone()));
        for k in 0..4 {
            let (cur, sib) = (state[k].clone(), l(C_SIB + k));
            builder.when_transition().assert_zero(ql.clone() * (nx(C_P + k) - cur.clone() - bit.clone() * (sib.clone() - cur.clone())));
            builder.when_transition().assert_zero(ql.clone() * (nx(C_P + 4 + k) - sib.clone() - bit.clone() * (cur - sib)));
        }
        // fixed lanes of the nullifier and leaf inputs, and the nullifier output
        let (qni, qno, qli) = (per[P_QNULIN].clone(), per[P_QNULOUT].clone(), per[P_QLEAFIN].clone());
        builder.assert_zero(qni.clone() * (state[4].clone() - pv[PV_ELECTION].clone()));
        builder.assert_zero(qni.clone() * (state[5].clone() - AB::Expr::from_u64(DOM_NULLIFIER)));
        builder.assert_zero(qli.clone() * (state[4].clone() - AB::Expr::from_u64(DOM_LEAF)));
        builder.assert_zero(qli.clone() * state[5].clone());
        for k in 6..8 {
            builder.assert_zero((qni.clone() + qli.clone()) * state[k].clone());
        }
        for k in 0..4 {
            builder.assert_zero(qno.clone() * (state[k].clone() - pv[PV_NUL + k].clone()));
        }

        // --- exclusive running sums: T_next = T + increment
        let qro = per[P_QROOTOUT].clone();
        let mut sums: Vec<(usize, AB::Expr)> = vec![(C_MSUM, is_cand * b0)];
        sums.extend((0..NUM_ALPHAS).map(|a| (C_S + a, u.clone() * per[P_W + a].clone())));
        sums.extend((0..COMMIT_ROWS).map(|k| (C_H + k, u.clone() * per[P_G + k].clone())));
        sums.push((C_GCNT, u.clone() * is_grp));
        sums.push((C_WSEL, u.clone() * per[P_WG].clone()));
        sums.extend((0..4).map(|k| (C_ROOT + k, qro.clone() * state[k].clone() - u.clone() * per[P_RG + k].clone())));
        sums.extend((0..4).map(|k| (C_CPY + k, (qni.clone() - qli.clone()) * state[k].clone())));
        for (col, inc) in &sums {
            builder.when_first_row().assert_zero(l(*col));
            builder.when_transition().assert_eq(nx(*col), l(*col) + inc.clone());
        }
        let mut last = builder.when_last_row();
        let msum = l(C_MSUM);
        last.assert_zero(msum.clone() * (msum - AB::Expr::ONE)); // at most one candidate
        for a in 0..NUM_ALPHAS {
            last.assert_eq(l(C_S + a), pv[PV_C + a].clone());
        }
        for k in 0..COMMIT_ROWS {
            last.assert_eq(l(C_H + k), pv[PV_H + k].clone());
        }
        last.assert_one(l(C_GCNT)); // exactly one class
        last.assert_eq(l(C_WSEL), w); // W is that class's points
        for k in 0..4 {
            last.assert_zero(l(C_ROOT + k)); // the computed root is that class's root
            last.assert_zero(l(C_CPY + k)); // the leaf and the nullifier use the same secret
        }
    }
}

// ---------------------------------------------------------------- layout and public data

fn layout(n: usize, slots: usize) -> Layout {
    let lay = Layout::with_groups(n, slots, MAX_CLASSES);
    debug_assert!(lay.height > PERMS * ROUND_ROWS);
    lay
}

pub(crate) fn row_selector(height: usize, rows: impl Iterator<Item = usize>) -> Vec<Val> {
    let mut v = vec![Val::ZERO; height];
    for r in rows {
        v[r] = Val::ONE;
    }
    v
}

fn build_anon_air(p: &Params, pk: &PublicKey, lay: &Layout, stmt: &Statement, a: [Val; NUM_ALPHAS], c1: &[u128], c2: &[u128]) -> (AnonAir, [Val; NUM_ALPHAS]) {
    let (w, sums) = weights(p, pk, lay, a, c1, c2);
    let h = lay.height;
    let slots = lay.slots;
    let mut periodic = vec![
        selector(h, 0..lay.n),
        selector(h, lay.e1()..lay.m()),
        selector(h, lay.m()..lay.m() + slots - 1),
        selector(h, lay.m() + slots - 1..lay.m() + slots),
        selector(h, lay.grp()..lay.grp() + MAX_CLASSES),
        selector(h, lay.rho()..lay.rho() + RHO_LEN),
    ];
    periodic.extend(w);
    periodic.extend(commitment_matrix(h));
    let mut wg = vec![Val::ZERO; h];
    let mut rg = vec![vec![Val::ZERO; h]; 4];
    for g in 0..stmt.roots.len() {
        wg[lay.grp() + g] = Val::new(stmt.weights[g]);
        for k in 0..4 {
            rg[k][lay.grp() + g] = stmt.roots[g][k];
        }
    }
    periodic.push(wg);
    periodic.extend(rg);
    let in_perms = |pred: fn(usize) -> bool| row_selector(h, (0..PERMS * ROUND_ROWS).filter(move |&i| pred(i % ROUND_ROWS)));
    periodic.push(in_perms(|o| step(o) == Step::Init));
    periodic.push(in_perms(|o| step(o) == Step::Full));
    periodic.push(in_perms(|o| step(o) == Step::Partial));
    for k in 0..8 {
        periodic.push((0..h).map(|i| if i < PERMS * ROUND_ROWS { round_constant(i % ROUND_ROWS, k) } else { Val::ZERO }).collect());
    }
    periodic.push(row_selector(h, (1..=DEPTH).map(|j| j * ROUND_ROWS + ROUND_ROWS - 1)));
    periodic.push(row_selector(h, std::iter::once(ROW_NUL_IN)));
    periodic.push(row_selector(h, std::iter::once(ROW_NUL_OUT)));
    periodic.push(row_selector(h, std::iter::once(ROW_LEAF_IN)));
    periodic.push(row_selector(h, std::iter::once(ROW_ROOT_OUT)));
    debug_assert_eq!(periodic.len(), NUM_PERIODIC);
    (AnonAir { periodic }, sums)
}

fn alphas(p: &Params, pk_bytes: &[u8], h: &[Val], ciphertext: &[u8], election: u64, nullifier: &Digest4, stmt: &[Val; 4]) -> [Val; NUM_ALPHAS] {
    let pk_hash = Keccak256::digest(pk_bytes);
    [1u8, 2, 3].map(|a| {
        let mut k = Keccak256::new();
        Digest::update(&mut k, b"universitas-anon-alpha-v1");
        Digest::update(&mut k, [a]);
        Digest::update(&mut k, p.to_bytes());
        Digest::update(&mut k, pk_hash);
        Digest::update(&mut k, election.to_le_bytes());
        Digest::update(&mut k, digest_to_bytes(nullifier));
        for x in stmt.iter().chain(h) {
            Digest::update(&mut k, x.as_canonical_u64().to_le_bytes());
        }
        Digest::update(&mut k, ciphertext);
        let d = k.finalize();
        let mut x = shake(&[&d]);
        field_from(&mut x)
    })
}

fn public_values(sums: &[Val; NUM_ALPHAS], h: &[Val], nullifier: &Digest4, election: u64, stmt: &[Val; 4]) -> Vec<Val> {
    let mut pv = sums.to_vec();
    pv.extend_from_slice(h);
    pv.extend_from_slice(nullifier);
    pv.push(Val::new(election % (GOLDILOCKS as u64)));
    pv.extend_from_slice(stmt);
    pv
}

// ---------------------------------------------------------------- prove and verify

/// An anonymous ballot: the ciphertext, its proof and the nullifier, each in the byte formats of @universitas/pqballot.
pub struct AnonBallot {
    pub ciphertext: Vec<u8>,
    pub proof: Vec<u8>,
    pub nullifier: [u8; 32],
}

/// Encrypts the choice (None = blank) with the points of the voter's class and proves it. The public key has one
/// slot per candidate plus the turnout slot. `class_leaves` are the registered leaves of the voter's class, in
/// registration order (from the chain's log); the voter's leaf must be among them and their root must be the
/// statement's root for that class.
pub fn prove_anon(p: &Params, pk_bytes: &[u8], choice: Option<usize>, election: u64, secret: &Digest4, class: usize, class_leaves: &[Digest4], stmt: &Statement, seed: [u8; 32]) -> Result<AnonBallot, String> {
    check_params(p)?;
    stmt.check(p.t)?;
    let pk = decode_public_key(pk_bytes, p);
    let slots = pk.slots;
    if slots < 2 {
        return Err("an anonymous ballot needs a candidate slot and the turnout slot".into());
    }
    if slots != stmt.candidates as usize + 1 {
        return Err("the key must have one slot per candidate and one for the turnout".into());
    }
    if matches!(choice, Some(c) if c >= slots - 1) {
        return Err("no such candidate".into());
    }
    if class >= stmt.roots.len() {
        return Err("no such class".into());
    }
    let leaf = leaf_of(secret);
    let index = class_leaves.iter().position(|l| *l == leaf).ok_or("this voter's leaf is not registered in that class")?;
    if merkle_root(class_leaves)? != stmt.roots[class] {
        return Err("the class's leaves do not give the election's root".into());
    }
    let path = merkle_path(class_leaves, index)?;
    let weight = stmt.weights[class];
    let mut m = vec![0u128; slots];
    if let Some(c) = choice {
        m[c] = weight as u128;
    }
    m[slots - 1] = weight as u128;
    prove_anon_witness(p, pk_bytes, &m, weight, election, secret, secret, class, index, &path, stmt, seed)
}

/// Proves with an arbitrary plaintext and weight; only `prove_anon`'s witnesses verify. Tests use it directly.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prove_anon_witness(p: &Params, pk_bytes: &[u8], m: &[u128], weight: u64, election: u64, secret: &Digest4, nullifier_secret: &Digest4, class: usize, index: usize, path: &[Digest4], stmt: &Statement, seed: [u8; 32]) -> Result<AnonBallot, String> {
    let pk = decode_public_key(pk_bytes, p);
    let (n, slots) = (p.n, pk.slots);
    if m.len() != slots || path.len() != DEPTH {
        return Err("wrong number of slots or path length".into());
    }
    let lay = layout(n, slots);
    let mut rng = StdRng::from_seed(seed);
    let Encryption { ciphertext, c1, c2, r, e1, e2, rho } = encrypt_with_witness(p, &pk, m, &mut rng);
    let nullifier = nullifier_of(nullifier_secret, election);
    let sd = stmt.digest(p, pk_bytes, election);

    // the witness column
    let mut u = vec![Val::ZERO; lay.height];
    let mut sgn = vec![false; lay.height];
    let mut mags = vec![0u32; lay.height];
    let mut put = |i: usize, v: i32| {
        u[i] = to_field(v);
        sgn[i] = v < 0;
        mags[i] = v.unsigned_abs();
    };
    for i in 0..n {
        put(i, r[i]);
        put(lay.e1() + i, e1[i]);
    }
    for s in 0..slots {
        put(lay.e2() + s, e2[s]);
    }
    for (j, &x) in rho.iter().enumerate() {
        put(lay.rho() + j, x);
    }
    u[lay.grp() + class] = Val::ONE;
    mags[lay.grp() + class] = 1;
    for s in 0..slots {
        u[lay.m() + s] = Val::new((m[s] % p.t) as u64);
        // bit 0 says whether the candidate slot holds W; magnitudes are not used on m rows
        mags[lay.m() + s] = if s < slots - 1 && m[s] != 0 { 1 } else { 0 };
    }

    let g = commitment_matrix(lay.height);
    let h: Vec<Val> = g.iter().map(|gk| gk.iter().zip(&u).fold(Val::ZERO, |acc, (&x, &ui)| acc + x * ui)).collect();
    let a = alphas(p, pk_bytes, &h, &ciphertext, election, &nullifier, &sd);
    let (air, sums) = build_anon_air(p, &pk, &lay, stmt, a, &c1, &c2);

    // Poseidon2 section: nullifier, leaf, then the path
    let e = Val::new(election % (GOLDILOCKS as u64));
    let mut perm_rows: Vec<[Val; 8]> = Vec::with_capacity(PERMS * ROUND_ROWS);
    let mut sib_rows = vec![[Val::ZERO; 4]; PERMS * ROUND_ROWS];
    let mut bit_rows = vec![Val::ZERO; PERMS * ROUND_ROWS];
    let ns = nullifier_secret;
    perm_rows.extend(permutation_rows([ns[0], ns[1], ns[2], ns[3], e, Val::new(DOM_NULLIFIER), Val::ZERO, Val::ZERO]));
    perm_rows.extend(permutation_rows([secret[0], secret[1], secret[2], secret[3], Val::new(DOM_LEAF), Val::ZERO, Val::ZERO, Val::ZERO]));
    for d in 0..DEPTH {
        let out = perm_rows[perm_rows.len() - 1];
        let cur = [out[0], out[1], out[2], out[3]];
        let sib = path[d];
        let bit = (index >> d) & 1 == 1;
        let link = perm_rows.len() - 1;
        sib_rows[link] = sib;
        bit_rows[link] = if bit { Val::ONE } else { Val::ZERO };
        let input = if bit {
            [sib[0], sib[1], sib[2], sib[3], cur[0], cur[1], cur[2], cur[3]]
        } else {
            [cur[0], cur[1], cur[2], cur[3], sib[0], sib[1], sib[2], sib[3]]
        };
        perm_rows.extend(permutation_rows(input));
    }

    let mut values = Val::zero_vec(lay.height * WIDTH);
    let sum_cols: Vec<usize> = std::iter::once(C_MSUM)
        .chain((0..NUM_ALPHAS).map(|a| C_S + a))
        .chain((0..COMMIT_ROWS).map(|k| C_H + k))
        .chain([C_GCNT, C_WSEL])
        .chain((0..4).map(|k| C_ROOT + k))
        .chain((0..4).map(|k| C_CPY + k))
        .collect();
    let mut t = vec![Val::ZERO; sum_cols.len()];
    let per = &air.periodic;
    let wv = Val::new(weight);
    for i in 0..lay.height {
        let row = &mut values[i * WIDTH..(i + 1) * WIDTH];
        row[C_U] = u[i];
        row[C_SIGN] = if sgn[i] { Val::ONE } else { Val::ZERO };
        for k in 0..MAX_MAG_BITS {
            row[C_BITS + k] = Val::new(((mags[i] >> k) & 1) as u64);
        }
        row[C_W] = wv;
        let st = if i < perm_rows.len() { perm_rows[i] } else { [Val::ZERO; 8] };
        for k in 0..8 {
            row[C_P + k] = st[k];
            let xk = st[k] + per[P_RC + k][i];
            let ak = xk * xk * xk;
            row[C_A + k] = ak;
            row[C_Y + k] = ak * ak * xk;
        }
        if i < sib_rows.len() {
            for k in 0..4 {
                row[C_SIB + k] = sib_rows[i][k];
            }
            row[C_BIT] = bit_rows[i];
        }
        for (c, &col) in sum_cols.iter().enumerate() {
            row[col] = t[c];
        }
        // increments, in the order of sum_cols
        let b0 = row[C_BITS];
        let mut inc = Vec::with_capacity(sum_cols.len());
        inc.push(per[P_IS_CAND][i] * b0);
        for a in 0..NUM_ALPHAS {
            inc.push(u[i] * per[P_W + a][i]);
        }
        for k in 0..COMMIT_ROWS {
            inc.push(u[i] * per[P_G + k][i]);
        }
        inc.push(u[i] * per[P_IS_GRP][i]);
        inc.push(u[i] * per[P_WG][i]);
        for k in 0..4 {
            inc.push(per[P_QROOTOUT][i] * st[k] - u[i] * per[P_RG + k][i]);
        }
        for k in 0..4 {
            inc.push((per[P_QNULIN][i] - per[P_QLEAFIN][i]) * st[k]);
        }
        for c in 0..t.len() {
            t[c] += inc[c];
        }
    }
    debug_assert_eq!(t[1], sums[0]);
    let trace = RowMajorMatrix::new(values, WIDTH);
    let pv = public_values(&sums, &h, &nullifier, election, &sd);
    let mut mmcs_seed = [0u8; 32];
    let mut pcs_seed = [0u8; 32];
    rng.fill_bytes(&mut mmcs_seed);
    rng.fill_bytes(&mut pcs_seed);
    let cfg = config(mmcs_seed, pcs_seed);
    let proof = prove(&cfg, &air, trace, &pv).map_err(|e| format!("proving failed: {e:?}"))?;
    let env = Envelope { version: ANON_VERSION, commitment: h.iter().map(|x| x.as_canonical_u64()).collect(), proof };
    let bytes = postcard::to_allocvec(&env).map_err(|e| e.to_string())?;
    Ok(AnonBallot { ciphertext, proof: bytes, nullifier: digest_to_bytes(&nullifier) })
}

/// Checks an anonymous ballot against the election's key, id, classes and the ballot's nullifier.
pub fn verify_anon(p: &Params, pk_bytes: &[u8], ciphertext: &[u8], proof: &[u8], election: u64, nullifier: &[u8], stmt: &Statement) -> Result<(), String> {
    std::panic::catch_unwind(|| verify_anon_inner(p, pk_bytes, ciphertext, proof, election, nullifier, stmt))
        .unwrap_or_else(|_| Err("malformed key, ciphertext or proof".into()))
}

fn verify_anon_inner(p: &Params, pk_bytes: &[u8], ciphertext: &[u8], proof: &[u8], election: u64, nullifier: &[u8], stmt: &Statement) -> Result<(), String> {
    check_params(p)?;
    stmt.check(p.t)?;
    if pk_bytes.len() > 64 << 20 || ciphertext.len() > 16 << 20 || proof.len() > MAX_PROOF_BYTES {
        return Err("input too large".into());
    }
    let nul = digest_from_bytes(nullifier)?;
    let env: Envelope = postcard::from_bytes(proof).map_err(|e| format!("bad proof encoding: {e}"))?;
    if env.version != ANON_VERSION || env.commitment.len() != COMMIT_ROWS || env.commitment.iter().any(|&x| x as u128 >= GOLDILOCKS) {
        return Err("bad proof header".into());
    }
    let pk = pqballot_wasm::try_decode_public_key(pk_bytes, p).ok_or("malformed public key")?;
    let (c1, c2) = pqballot_wasm::try_decode_ciphertext(ciphertext, p).ok_or("malformed ciphertext")?;
    if pk.slots < 2 || pk.slots > MAX_SLOTS + 1 || c2.len() != pk.slots {
        return Err("ciphertext and key disagree on the number of slots".into());
    }
    if pk.slots != stmt.candidates as usize + 1 {
        return Err("the key must have one slot per candidate and one for the turnout".into());
    }
    let lay = layout(p.n, pk.slots);
    if env.proof.degree_bits != lay.height.trailing_zeros() as usize + 1 {
        return Err("proof has the wrong trace height".into());
    }
    let h: Vec<Val> = env.commitment.iter().map(|&x| Val::new(x)).collect();
    let sd = stmt.digest(p, pk_bytes, election);
    let a = alphas(p, pk_bytes, &h, ciphertext, election, &nul, &sd);
    let (air, sums) = build_anon_air(p, &pk, &lay, stmt, a, &c1, &c2);
    let pv = public_values(&sums, &h, &nul, election, &sd);
    verify(&config([0; 32], [0; 32]), &air, &env.proof, &pv).map_err(|e| format!("invalid proof: {e:?}"))
}

/// The chain's check: only the chain's parameter set (and the dev set when allowed), keys on the CRS, 1 to
/// MAX_SLOTS candidates plus the turnout slot, exact sizes and the proof's shape before any heavy work.
pub fn verify_anon_chain(p: &Params, pk_bytes: &[u8], ciphertext: &[u8], proof: &[u8], election: u64, nullifier: &[u8], stmt_bytes: &[u8], allow_dev: bool) -> Result<(), String> {
    std::panic::catch_unwind(|| {
        let allowed = p.to_bytes() == CHAIN_PARAMS.to_bytes() || (allow_dev && p.to_bytes() == DEV_PARAMS.to_bytes());
        if !allowed {
            return Err("parameters not accepted on chain".to_string());
        }
        if proof.len() > MAX_PROOF_BYTES {
            return Err("proof too large".into());
        }
        let stmt = Statement::from_bytes(stmt_bytes)?;
        let pk = pqballot_wasm::try_decode_public_key(pk_bytes, p).ok_or("malformed public key")?;
        if pk.slots < 2 || pk.slots > MAX_SLOTS + 1 {
            return Err("number of candidates out of range".into());
        }
        if pk.seed.as_slice() != crs_seed(p).as_slice() {
            return Err("public key does not use the common reference string".into());
        }
        if ciphertext.len() != 16 + (p.n + pk.slots) * p.k() {
            return Err("ciphertext has the wrong length".into());
        }
        let env: Envelope = postcard::from_bytes(proof).map_err(|e| format!("bad proof encoding: {e}"))?;
        let ov = &env.proof.opened_values;
        let next_ok = ov.trace_next.as_ref().map_or(false, |t| t.len() == WIDTH);
        if ov.trace_local.len() != WIDTH || !next_ok || ov.quotient_chunks.is_empty() || ov.quotient_chunks.len() > 16 || ov.quotient_chunks.iter().any(|c| c.len() > 64) {
            return Err("proof has the wrong shape".into());
        }
        verify_anon_inner(p, pk_bytes, ciphertext, proof, election, nullifier, &stmt)
    })
    .unwrap_or_else(|_| Err("malformed key, ciphertext or proof".into()))
}

// ---------------------------------------------------------------- C ABI (same conventions as lib.rs)

fn leaves_from_bytes(b: &[u8]) -> Result<Vec<Digest4>, String> {
    if b.len() % 32 != 0 || b.len() / 32 > 1 << DEPTH {
        return Err("leaves must be whole 32-byte digests, at most 2^16".into());
    }
    b.chunks(32).map(digest_from_bytes).collect()
}

/// The voter's leaf for a 32-byte secret seed.
#[no_mangle]
pub unsafe extern "C" fn stark_anon_leaf(seed: *const u8) -> *mut u8 {
    let seed: [u8; 32] = super::slice(seed, 32).try_into().unwrap();
    super::result(Ok(digest_to_bytes(&leaf_of(&secret_from_seed(&seed))).to_vec()))
}

/// The voter's nullifier in one election.
#[no_mangle]
pub unsafe extern "C" fn stark_anon_nullifier(seed: *const u8, election: u64) -> *mut u8 {
    let seed: [u8; 32] = super::slice(seed, 32).try_into().unwrap();
    super::result(Ok(digest_to_bytes(&nullifier_of(&secret_from_seed(&seed), election)).to_vec()))
}

/// Merkle compression of two 32-byte digests (the Poseidon2 precompile): 64 bytes in, 32 out.
#[no_mangle]
pub unsafe extern "C" fn stark_anon_compress(input: *const u8) -> *mut u8 {
    let b = super::slice(input, 64);
    super::result(digest_from_bytes(&b[..32]).and_then(|l| digest_from_bytes(&b[32..]).map(|r| digest_to_bytes(&compress(&l, &r)).to_vec())))
}

/// The root of a class tree from its leaves (32 bytes each, in registration order).
#[no_mangle]
pub unsafe extern "C" fn stark_anon_root(leaves: *const u8, len: usize) -> *mut u8 {
    super::result(leaves_from_bytes(super::slice(leaves, len)).and_then(|l| merkle_root(&l)).map(|r| digest_to_bytes(&r).to_vec()))
}

/// choice: candidate index, or u32::MAX for a blank ballot. Result on success:
/// `[u32 ciphertext length LE][ciphertext][32-byte nullifier][proof]`.
#[no_mangle]
pub unsafe extern "C" fn stark_anon_prove(params: *const u8, pk: *const u8, pk_len: usize, choice: u32, election: u64, voter_seed: *const u8, class: u32, leaves: *const u8, leaves_len: usize, stmt: *const u8, stmt_len: usize, seed: *const u8) -> *mut u8 {
    let p = Params::from_bytes(super::slice(params, 48));
    let voter_seed: [u8; 32] = super::slice(voter_seed, 32).try_into().unwrap();
    let seed: [u8; 32] = super::slice(seed, 32).try_into().unwrap();
    let choice = if choice == u32::MAX { None } else { Some(choice as usize) };
    let (pk, stmt, leaves) = (super::slice(pk, pk_len), super::slice(stmt, stmt_len), super::slice(leaves, leaves_len));
    let out = std::panic::catch_unwind(|| {
        let stmt = Statement::from_bytes(stmt)?;
        let leaves = leaves_from_bytes(leaves)?;
        pqballot_wasm::try_decode_public_key(pk, &p).ok_or("malformed public key")?;
        let b = prove_anon(&p, pk, choice, election, &secret_from_seed(&voter_seed), class as usize, &leaves, &stmt, seed)?;
        let mut out = (b.ciphertext.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&b.ciphertext);
        out.extend_from_slice(&b.nullifier);
        out.extend_from_slice(&b.proof);
        Ok(out)
    })
    .unwrap_or_else(|_| Err("malformed key or inputs".to_string()));
    super::result(out)
}

/// The chain's check of an anonymous ballot (see `verify_anon_chain`).
#[no_mangle]
pub unsafe extern "C" fn stark_anon_verify_chain(params: *const u8, pk: *const u8, pk_len: usize, ct: *const u8, ct_len: usize, proof: *const u8, proof_len: usize, election: u64, nullifier: *const u8, stmt: *const u8, stmt_len: usize, allow_dev: u32) -> *mut u8 {
    let p = Params::from_bytes(super::slice(params, 48));
    let nullifier = super::slice(nullifier, 32);
    super::result(verify_anon_chain(&p, super::slice(pk, pk_len), super::slice(ct, ct_len), super::slice(proof, proof_len), election, nullifier, super::slice(stmt, stmt_len), allow_dev == 1).map(|_| Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqballot_wasm::{keygen_random_len, keygen_share};

    #[test]
    fn poseidon2_matches_plonky3() {
        use p3_symmetric::Permutation;
        let perm = p3_goldilocks::default_goldilocks_poseidon2_8();
        for seed in 0..4u64 {
            let mut x = shake(&[b"p2-test", &seed.to_le_bytes()]);
            let input: [Val; 8] = std::array::from_fn(|_| field_from(&mut x));
            assert_eq!(permute(input), perm.permute(input));
        }
    }

    fn key(p: &Params, slots: usize) -> (Vec<u8>, Vec<u8>) {
        let mut rng = StdRng::seed_from_u64(11);
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut r = vec![0u8; keygen_random_len(p, slots)];
        rng.fill_bytes(&mut r);
        keygen_share(p, &seed, slots, &r)
    }

    /// Three classes like the rector election: 2 voters with 300,000 points, 3 with 33,333, 4 with 37,500.
    fn election() -> (Vec<Digest4>, Vec<Vec<Digest4>>, Statement) {
        let secrets: Vec<Digest4> = (0..9u8).map(|i| secret_from_seed(&[i; 32])).collect();
        let classes = vec![vec![0, 1], vec![2, 3, 4], vec![5, 6, 7, 8]];
        let leaves: Vec<Vec<Digest4>> = classes.iter().map(|c| c.iter().map(|&i| leaf_of(&secrets[i])).collect()).collect();
        let stmt = Statement {
            roots: leaves.iter().map(|l| merkle_root(l).unwrap()).collect(),
            weights: vec![300_000, 33_333, 37_500],
            candidates: 2,
            seq: 0,
        };
        (secrets, leaves, stmt)
    }

    #[test]
    fn merkle_paths_reach_the_root() {
        let leaves: Vec<Digest4> = (0..5u8).map(|i| leaf_of(&secret_from_seed(&[i; 32]))).collect();
        let root = merkle_root(&leaves).unwrap();
        for i in 0..5 {
            let path = merkle_path(&leaves, i).unwrap();
            let mut cur = leaves[i];
            for d in 0..DEPTH {
                cur = if (i >> d) & 1 == 1 { compress(&path[d], &cur) } else { compress(&cur, &path[d]) };
            }
            assert_eq!(cur, root);
        }
        assert_eq!(merkle_root(&[]).unwrap(), zero_hashes()[DEPTH]);
    }

    #[test]
    fn anonymous_ballots_verify_and_decrypt_to_the_weight() {
        let p = DEV_PARAMS;
        let (secret_key, pk) = key(&p, 3); // two candidates and the turnout
        let (secrets, leaves, stmt) = election();
        let a = prove_anon(&p, &pk, Some(1), 5, &secrets[3], 1, &leaves[1], &stmt, [1; 32]).unwrap();
        verify_anon(&p, &pk, &a.ciphertext, &a.proof, 5, &a.nullifier, &stmt).unwrap();
        assert_eq!(a.nullifier, digest_to_bytes(&nullifier_of(&secrets[3], 5)));
        let b = prove_anon(&p, &pk, None, 5, &secrets[0], 0, &leaves[0], &stmt, [2; 32]).unwrap();
        verify_anon(&p, &pk, &b.ciphertext, &b.proof, 5, &b.nullifier, &stmt).unwrap();
        // the sum, with weight 1 each, decrypts to the class points
        let sum = pqballot_wasm::tally_add(&p, None, &a.ciphertext, 1).unwrap();
        let sum = pqballot_wasm::tally_add(&p, Some(&sum), &b.ciphertext, 1).unwrap();
        let mut rng = StdRng::seed_from_u64(1);
        let mut fr = vec![0u8; pqballot_wasm::partial_random_len(3)];
        rng.fill_bytes(&mut fr);
        let d = pqballot_wasm::partial_decrypt(&p, &secret_key, &sum, &fr).unwrap();
        let (_, c2) = pqballot_wasm::decode_ciphertext(&sum, &p);
        let k = p.k();
        let totals: Vec<u128> = (0..3)
            .map(|s| {
                let mut dv = 0u128;
                for &x in &d[s * k..(s + 1) * k] {
                    dv = (dv << 8) | x as u128;
                }
                let v = (c2[s] + p.q - dv) % p.q;
                ((v * p.t * 2 + p.q) / (2 * p.q)) % p.t
            })
            .collect();
        assert_eq!(totals, vec![0, 33_333, 333_333]);
    }

    #[test]
    fn anonymous_proofs_are_bound_to_their_statement() {
        let p = DEV_PARAMS;
        let (_, pk) = key(&p, 3);
        let (secrets, leaves, stmt) = election();
        let a = prove_anon(&p, &pk, Some(0), 5, &secrets[6], 2, &leaves[2], &stmt, [3; 32]).unwrap();
        assert!(verify_anon(&p, &pk, &a.ciphertext, &a.proof, 6, &a.nullifier, &stmt).is_err(), "other election");
        let mut other_nul = a.nullifier;
        other_nul[31] ^= 1;
        assert!(verify_anon(&p, &pk, &a.ciphertext, &a.proof, 5, &other_nul, &stmt).is_err(), "other nullifier");
        let mut heavier = stmt.clone();
        heavier.weights[2] = 300_000;
        assert!(verify_anon(&p, &pk, &a.ciphertext, &a.proof, 5, &a.nullifier, &heavier).is_err(), "other points");
        let mut other_root = stmt.clone();
        other_root.roots[2] = merkle_root(&leaves[2][..3]).unwrap();
        assert!(verify_anon(&p, &pk, &a.ciphertext, &a.proof, 5, &a.nullifier, &other_root).is_err(), "other tree");
        // a ballot proved as the nullifier's first is refused once the chain holds one, so it cannot be replayed
        let mut later = stmt.clone();
        later.seq = 1;
        assert!(verify_anon(&p, &pk, &a.ciphertext, &a.proof, 5, &a.nullifier, &later).is_err(), "replayed over a re-vote");
        let mut more = stmt.clone();
        more.candidates = 3;
        assert!(verify_anon(&p, &pk, &a.ciphertext, &a.proof, 5, &a.nullifier, &more).is_err(), "other candidate count");
        assert!(prove_anon(&p, &pk, Some(0), 5, &secrets[6], 2, &leaves[2], &more, [3; 32]).is_err(), "key without a slot per candidate");
        let revote = prove_anon(&p, &pk, Some(1), 5, &secrets[6], 2, &leaves[2], &later, [5; 32]).unwrap();
        verify_anon(&p, &pk, &revote.ciphertext, &revote.proof, 5, &revote.nullifier, &later).unwrap();
        assert!(verify_anon_chain(&p, &pk, &revote.ciphertext, &revote.proof, 5, &revote.nullifier, &later.to_bytes()[..later.to_bytes().len() - 1], true).is_err(), "short statement");
        // the same voter gets the same nullifier for every ballot in an election, and another one elsewhere
        let again = prove_anon(&p, &pk, Some(1), 5, &secrets[6], 2, &leaves[2], &stmt, [4; 32]).unwrap();
        assert_eq!(again.nullifier, a.nullifier);
        assert_ne!(digest_to_bytes(&nullifier_of(&secrets[6], 6)), a.nullifier);
    }

    #[test]
    fn unregistered_voters_cannot_prove() {
        let p = DEV_PARAMS;
        let (_, pk) = key(&p, 3);
        let (_, leaves, stmt) = election();
        let outsider = secret_from_seed(&[99; 32]);
        assert!(prove_anon(&p, &pk, Some(0), 5, &outsider, 0, &leaves[0], &stmt, [5; 32]).is_err());
    }

    /// A dishonest prover that claims a heavier class, a double vote or a wrong turnout: in a release build the
    /// prover makes a proof (Plonky3 checks constraints only in debug builds), which must not verify.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "a debug build refuses to prove broken constraints; run with --release")]
    fn dishonest_witnesses_do_not_verify() {
        let p = DEV_PARAMS;
        let (_, pk) = key(&p, 3);
        let (secrets, leaves, stmt) = election();
        let path = merkle_path(&leaves[1], 0).unwrap();
        let cases: Vec<(Vec<u128>, u64, usize)> = vec![
            (vec![300_000, 0, 300_000], 300_000, 1), // class 1's voter with class 0's points
            (vec![33_333, 33_333, 33_333], 33_333, 1), // two candidates
            (vec![33_333, 0, 0], 33_333, 1), // no turnout
            (vec![66_666, 0, 66_666], 33_333, 1), // twice the weight on the candidate
            (vec![33_333, 0, 33_333], 33_333, 0), // the right points, but proved against class 0's tree
        ];
        let mut checked = 0;
        for (m, w, class) in cases {
            let proved = std::panic::catch_unwind(|| prove_anon_witness(&p, &pk, &m, w, 5, &secrets[2], &secrets[2], class, 0, &path, &stmt, [6; 32]));
            if let Ok(Ok(b)) = proved {
                assert!(verify_anon(&p, &pk, &b.ciphertext, &b.proof, 5, &b.nullifier, &stmt).is_err(), "{m:?} w={w} class={class} must not verify");
                checked += 1;
            }
        }
        assert_eq!(checked, 5, "every dishonest witness must reach the verifier");
        // a second ballot under a fresh nullifier: the leaf's secret proves membership, another secret the nullifier
        let fresh = secret_from_seed(&[42; 32]);
        let proved = std::panic::catch_unwind(|| prove_anon_witness(&p, &pk, &[33_333, 0, 33_333], 33_333, 5, &secrets[2], &fresh, 1, 0, &path, &stmt, [7; 32]));
        let b = proved.unwrap().unwrap();
        assert_eq!(b.nullifier, digest_to_bytes(&nullifier_of(&fresh, 5)));
        assert!(verify_anon(&p, &pk, &b.ciphertext, &b.proof, 5, &b.nullifier, &stmt).is_err(), "nullifier from another secret");
    }

    #[test]
    fn security_report() {
        use p3_air::symbolic::AirLayout;
        use p3_field::coset::TwoAdicMultiplicativeCoset;
        use p3_security::fri::FriRegime;
        use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};
        for (n, slots) in [(4096usize, 9usize), (4096, 65)] {
            let lay = layout(n, slots);
            let air = AnonAir { periodic: (0..NUM_PERIODIC).map(|_| vec![Val::ONE; lay.height]).collect() };
            let fri = FriRegime { log_blowup: super::super::LOG_BLOWUP, num_queries: super::super::NUM_QUERIES, log_final_poly_len: 0, max_log_arity: 3, commit_pow_bits: 0, query_pow_bits: super::super::QUERY_POW_BITS };
            let al = AirLayout { main_width: WIDTH, num_public_values: NUM_PV, num_periodic_columns: NUM_PERIODIC, ..Default::default() };
            let dom = TwoAdicMultiplicativeCoset::new(Val::ONE, lay.height.trailing_zeros() as usize).unwrap();
            let params = StarkSecurityParams::from_air::<Val, super::super::Challenge, _>(fri, &air, al, dom, 64 * 5, 128, 2, OpeningShape::hiding(super::super::NUM_RANDOM_CODEWORDS), p3_security::grinding::GrindingSites { batch_combination: 10, ..p3_security::grinding::GrindingSites::NONE });
            let db = lay.height.trailing_zeros() as usize + 1;
            let c = ConjecturedSecurity::compute_from_params(&params, db).security_bits as usize;
            let ldr = ProvenSecurity::compute_from_proof(db, &params).list_decoding_bits as usize;
            println!("anon n={n} slots={slots} height={} width={WIDTH} conjectured={c} proven-ldr={ldr}", lay.height);
            assert!(c >= 128 && ldr >= 100, "conjectured {c}, proven {ldr}");
        }
    }

    #[test]
    fn statement_bytes_round_trip() {
        let (_, _, stmt) = election();
        assert_eq!(Statement::from_bytes(&stmt.to_bytes()).unwrap(), stmt);
        let mut bad = stmt.to_bytes();
        bad[0] = 9;
        assert!(Statement::from_bytes(&bad).is_err());
    }
}
