//! The chain's judge of a complaint about a dealer (spec section 17; packages/pqballot/src/complaint.ts gives the
//! same verdicts). With k-of-m trustees the lowest member of each set deals the set's key share to the other
//! members, sealed with ML-KEM-768 + HKDF-SHA256 + AES-256-GCM to each recipient's registered channel key. A
//! recipient who finds a wrong share reveals its 64-byte channel seed. From it the judge rebuilds the recipient's
//! keys, checks them against the registered encapsulation key, opens the sealed bundle and checks every share in it
//! against its set's registered public share: |B - A S| <= eta_e with S in [-eta_s, eta_s]. Either the dealer sent
//! something wrong, or the complainer is wrong. A complaint that cannot be judged (bad seed, wrong set list) is
//! refused.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, DecapsulationKey, KeyExport, MlKem768, Seed};
use pqballot_wasm::{try_decode_public_key, try_unpack, Params};
use sha2::Sha256;

use crate::{crs_matrix, crs_seed, CHAIN_PARAMS, DEV_PARAMS, MAX_SLOTS};

pub const CHANNEL_KEY_BYTES: usize = 1184;
pub const KEM_CIPHERTEXT_BYTES: usize = 1088;
pub const MAX_TRUSTEES: u32 = 16;
pub const MAX_BUNDLE_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The dealer sent a wrong or unreadable bundle.
    Dealer(String),
    /// Every share fits: the complainer is at fault.
    Complainer,
}

/// A complaint as the precompile receives it (after the 48-byte parameter block).
pub struct Complaint<'a> {
    pub chain_id: u64,
    pub contract: [u8; 20],
    pub election: [u8; 32],
    pub m: u32,
    pub k: u32,
    pub dealer: u32,
    pub recipient: u32,
    pub seed: &'a [u8],
    pub encapsulation_key: &'a [u8],
    pub sealed: &'a [u8],
    /// (set mask, registered public share) for each set the dealer deals to the recipient, masks increasing.
    pub shares: Vec<(u32, &'a [u8])>,
}

fn pack(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + parts.iter().map(|p| 4 + p.len()).sum::<usize>());
    out.extend_from_slice(&(parts.len() as u32).to_be_bytes());
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

/// The sealing context (channel.ts, contextBytes): associated data and HKDF info.
pub fn context_bytes(chain_id: u64, contract: &[u8; 20], election: &[u8; 32], dealer: u32, recipient: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&chain_id.to_be_bytes());
    out.extend_from_slice(contract);
    out.extend_from_slice(election);
    out.extend_from_slice(&dealer.to_be_bytes());
    out.extend_from_slice(&recipient.to_be_bytes());
    pack(&[b"universitas-key-bundle-v1", &out])
}

/// The sets of m - k + 1 trustees whose lowest member is `dealer` and which contain `recipient`, increasing.
pub fn complaint_sets(m: u32, k: u32, dealer: u32, recipient: u32) -> Vec<u32> {
    let size = m - k + 1;
    (1u32..(1u32 << m))
        .filter(|&mask| mask.count_ones() == size && mask.trailing_zeros() == dealer && mask & (1 << recipient) != 0)
        .collect()
}

fn read_u32(b: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(b.try_into().ok()?))
}

/// The ML-KEM-768 keys from a channel seed (d || z).
fn channel_keys(seed: &[u8]) -> Option<(DecapsulationKey<MlKem768>, Vec<u8>)> {
    let seed = Seed::try_from(seed).ok()?;
    let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
    let ek = dk.encapsulation_key().to_bytes().to_vec();
    Some((dk, ek))
}

/// Checks a key share against its set's public share with A from the CRS: None if it fits, the reason otherwise.
fn share_fault(p: &Params, a: &[u64], secret: &[u8], public: &[u8]) -> Option<String> {
    let Some(parts) = try_unpack(secret) else { return Some("does not decode".into()) };
    if parts.len() != 3 || parts[1].len() != 4 {
        return Some("does not decode".into());
    }
    let pk = try_decode_public_key(public, p)?; // checked by the caller
    let slots = read_u32(parts[1]).unwrap() as usize;
    if slots != pk.slots || parts[0] != pk.seed.as_slice() || parts[2].len() != p.n * slots {
        return Some("does not belong to its public share".into());
    }
    let s: Vec<i8> = parts[2].iter().map(|&x| x as i8).collect();
    if s.iter().any(|&x| x.unsigned_abs() as u32 > p.eta_s) {
        return Some("has a secret outside the allowed range".into());
    }
    let q = p.q;
    // B - A S row by row. With S in {-1, 0, 1}: A S = A (S + 1) - (row sums of A), so the inner loop has no
    // branches; sums of at most 2 n q fit u128.
    let w: Vec<u64> = s.iter().map(|&x| (x as i64 + p.eta_s as i64) as u64).collect();
    let shift = p.eta_s as u128;
    let mut acc = vec![0u128; slots];
    for i in 0..p.n {
        let row = &a[i * p.n..(i + 1) * p.n];
        acc.iter_mut().for_each(|x| *x = 0);
        let mut sum = 0u128;
        for (j, &aij) in row.iter().enumerate() {
            sum += aij as u128;
            let wj = &w[j * slots..(j + 1) * slots];
            for l in 0..slots {
                acc[l] += aij as u128 * wj[l] as u128;
            }
        }
        let sum = (sum * shift) % q;
        for l in 0..slots {
            let as_l = (acc[l] % q + q - sum) % q; // (A S)_il mod q
            let b = pk.b[i * slots + l] % q;
            let e = (b + q - as_l) % q;
            let e = if e > q / 2 { q - e } else { e };
            if e > p.eta_e as u128 {
                return Some(format!("does not fit its public share (an error of {e}, more than {})", p.eta_e));
            }
        }
    }
    None
}

/// Judges a complaint. Err: the complaint cannot be judged and is refused.
pub fn judge(p: &Params, c: &Complaint) -> Result<Verdict, String> {
    let (m, k, dealer, recipient) = (c.m, c.k, c.dealer, c.recipient);
    if m < 2 || m > MAX_TRUSTEES || k < 1 || k >= m {
        return Err("complaints are for k-of-m trustees with k < m".into());
    }
    if dealer >= m || recipient >= m || dealer == recipient {
        return Err("bad dealer or recipient index".into());
    }
    let sets = complaint_sets(m, k, dealer, recipient);
    if sets.is_empty() || c.shares.len() != sets.len() || c.shares.iter().zip(&sets).any(|((mask, _), want)| mask != want) {
        return Err("the complaint must carry the public share of exactly the sets this dealer deals to the recipient".into());
    }
    if c.sealed.len() > MAX_BUNDLE_BYTES {
        return Err("sealed bundle too large".into());
    }
    let crs = crs_seed(p);
    let mut slots_seen = None;
    for (_, public) in &c.shares {
        let pk = try_decode_public_key(public, p).ok_or("a registered public share does not decode")?;
        if pk.slots == 0 || pk.slots > MAX_SLOTS || pk.seed.as_slice() != crs.as_slice() {
            return Err("a registered public share is not on the common reference string".into());
        }
        if *slots_seen.get_or_insert(pk.slots) != pk.slots {
            return Err("the registered public shares disagree on the number of candidates".into());
        }
    }
    if c.encapsulation_key.len() != CHANNEL_KEY_BYTES || c.seed.len() != 64 {
        return Err("bad channel key or seed length".into());
    }
    let (dk, ek) = channel_keys(c.seed).ok_or("bad seed")?;
    if ek.as_slice() != c.encapsulation_key {
        return Err("the seed does not give the registered channel key".into());
    }

    let fault = |r: &str| Ok(Verdict::Dealer(r.to_string()));
    let parts = match try_unpack(c.sealed) {
        Some(p) if p.len() == 4 && p[0] == b"UVSB1" && p[1].len() == KEM_CIPHERTEXT_BYTES && p[2].len() == 12 => p,
        _ => return fault("the sealed bundle is not in the channel's format"),
    };
    let (kem_ct, nonce, sealed) = (parts[1], parts[2], parts[3]);
    let aad = context_bytes(c.chain_id, &c.contract, &c.election, dealer, recipient);
    let ct = ml_kem::ml_kem_768::Ciphertext::try_from(kem_ct).map_err(|_| "ciphertext length")?;
    let ss = dk.decapsulate(&ct);
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(kem_ct), ss.as_slice()).expand(&aad, &mut key).map_err(|_| "hkdf")?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "aes key")?;
    let Ok(bundle) = cipher.decrypt(&Nonce::try_from(nonce).map_err(|_| "nonce")?, Payload { msg: sealed, aad: &aad }) else {
        return fault("the sealed bundle does not open with the recipient's channel key");
    };
    let b = match try_unpack(&bundle) {
        Some(b) if b.len() >= 4 && b[0] == b"UVTD2" => b,
        _ => return fault("the bundle is not a threshold bundle"),
    };
    if read_u32(b[1]) != Some(m) || read_u32(b[2]) != Some(k) || read_u32(b[3]) != Some(dealer) {
        return fault("the bundle names another m, k or dealer");
    }
    let a = crs_matrix(p);
    let mut seen: Vec<u32> = Vec::new();
    for entry in &b[4..] {
        let e = match try_unpack(entry) {
            Some(e) if e.len() == 2 => e,
            _ => return fault("a bundle entry is not a (set, share) pair"),
        };
        let mask = read_u32(e[0]);
        let Some(i) = mask.and_then(|mask| c.shares.iter().position(|(s, _)| *s == mask)) else {
            return Ok(Verdict::Dealer(format!("the bundle holds a share for set {}, which it should not", mask.unwrap_or(u32::MAX))));
        };
        let mask = c.shares[i].0;
        if seen.contains(&mask) {
            return Ok(Verdict::Dealer(format!("the bundle holds a share for set {mask}, which it should not")));
        }
        seen.push(mask);
        if let Some(why) = share_fault(p, &a, e[1], c.shares[i].1) {
            return Ok(Verdict::Dealer(format!("the share for set {mask} {why}")));
        }
    }
    let missing: Vec<String> = sets.iter().filter(|s| !seen.contains(s)).map(|s| s.to_string()).collect();
    if !missing.is_empty() {
        return Ok(Verdict::Dealer(format!("the bundle has no share for set {}", missing.join(", "))));
    }
    Ok(Verdict::Complainer)
}

/// Parses the precompile's input after the parameter block: chain id (u64 BE) ++ contract (20) ++ election id (32)
/// ++ m, k, dealer, recipient (1 byte each) ++ seed (64) ++ encapsulation key (1184) ++ sealed bundle (u32 BE length
/// and bytes) ++ number of sets (1 byte) ++ per set: mask (u32 BE), public share (u32 BE length and bytes).
pub fn parse(input: &[u8]) -> Option<Complaint<'_>> {
    let mut off = 0usize;
    let mut take = |n: usize| -> Option<&[u8]> {
        let s = input.get(off..off.checked_add(n)?)?;
        off += n;
        Some(s)
    };
    let chain_id = u64::from_be_bytes(take(8)?.try_into().ok()?);
    let contract: [u8; 20] = take(20)?.try_into().ok()?;
    let election: [u8; 32] = take(32)?.try_into().ok()?;
    let h = take(4)?;
    let (m, k, dealer, recipient) = (h[0] as u32, h[1] as u32, h[2] as u32, h[3] as u32);
    let seed = take(64)?;
    let encapsulation_key = take(CHANNEL_KEY_BYTES)?;
    let len = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
    let sealed = take(len)?;
    let count = take(1)?[0] as usize;
    let mut shares = Vec::with_capacity(count);
    for _ in 0..count {
        let mask = u32::from_be_bytes(take(4)?.try_into().ok()?);
        let len = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
        shares.push((mask, take(len)?));
    }
    if off != input.len() {
        return None;
    }
    Some(Complaint { chain_id, contract, election, m, k, dealer, recipient, seed, encapsulation_key, sealed, shares })
}

/// The chain's judge: only the fixed parameter sets. Ok(1) dealer at fault, Ok(2) complainer at fault.
pub fn judge_chain(p: &Params, input: &[u8], allow_dev: bool) -> Result<u8, String> {
    std::panic::catch_unwind(|| {
        let allowed = p.to_bytes() == CHAIN_PARAMS.to_bytes() || (allow_dev && p.to_bytes() == DEV_PARAMS.to_bytes());
        if !allowed {
            return Err("parameters not accepted on chain".to_string());
        }
        let c = parse(input).ok_or("malformed complaint")?;
        Ok(match judge(p, &c)? {
            Verdict::Dealer(_) => 1,
            Verdict::Complainer => 2,
        })
    })
    .unwrap_or_else(|_| Err("judge panicked".into()))
}

/// Encodes a complaint for the precompile (tests and vectors).
pub fn encode(c: &Complaint) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&c.chain_id.to_be_bytes());
    out.extend_from_slice(&c.contract);
    out.extend_from_slice(&c.election);
    out.extend_from_slice(&[c.m as u8, c.k as u8, c.dealer as u8, c.recipient as u8]);
    out.extend_from_slice(c.seed);
    out.extend_from_slice(c.encapsulation_key);
    out.extend_from_slice(&(c.sealed.len() as u32).to_be_bytes());
    out.extend_from_slice(c.sealed);
    out.push(c.shares.len() as u8);
    for (mask, s) in &c.shares {
        out.extend_from_slice(&mask.to_be_bytes());
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s);
    }
    out
}

/// Seals a bundle as channel.ts does, with a chosen ML-KEM message and nonce (tests and vectors).
pub fn seal_deterministic(ek: &[u8], bundle: &[u8], aad: &[u8], m: [u8; 32], nonce: [u8; 12]) -> Vec<u8> {
    use ml_kem::{EncapsulationKey, Key};
    let ek = EncapsulationKey::<MlKem768>::new(&Key::<EncapsulationKey<MlKem768>>::try_from(ek).unwrap()).unwrap();
    let (ct, ss) = ek.encapsulate_deterministic(&m.into());
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(ct.as_slice()), ss.as_slice()).expand(aad, &mut key).unwrap();
    let sealed = Aes256Gcm::new_from_slice(&key).unwrap().encrypt(&Nonce::from(nonce), Payload { msg: bundle, aad }).unwrap();
    pack(&[b"UVSB1", ct.as_slice(), &nonce, &sealed])
}

/// The channel's encapsulation key from a seed (tests and vectors).
pub fn encapsulation_key_from_seed(seed: &[u8; 64]) -> Vec<u8> {
    channel_keys(seed).unwrap().1
}

/// A 2-of-4 dealing for tests and the precompile's vectors (dev parameters, no security).
#[doc(hidden)]
pub mod testing {
    use super::*;
    use pqballot_wasm::{keygen_random_len, keygen_share};
    use rand::rngs::StdRng;
    use rand::Rng;

    pub struct Fixture {
        pub seed: [u8; 64],
        pub ek: Vec<u8>,
        pub shares: Vec<(u32, Vec<u8>)>,
        pub secrets: Vec<(u32, Vec<u8>)>,
        pub aad: Vec<u8>,
    }

    pub const CONTRACT: [u8; 20] = [0x11; 20];
    pub fn election() -> [u8; 32] {
        let mut e = [0u8; 32];
        e[31] = 9;
        e
    }

    /// 2-of-4 trustees: trustee 0 deals sets 0b0111 and 0b1011 to trustee 1.
    pub fn fixture(rng: &mut StdRng) -> Fixture {
        fixture_with(&DEV_PARAMS, 2, rng)
    }

    pub fn fixture_with(p: &Params, slots: usize, rng: &mut StdRng) -> Fixture {
        let p = *p;
        let mut seed = [0u8; 64];
        rng.fill_bytes(&mut seed);
        let ek = encapsulation_key_from_seed(&seed);
        let mut shares = Vec::new();
        let mut secrets = Vec::new();
        for mask in complaint_sets(4, 2, 0, 1) {
            let mut r = vec![0u8; keygen_random_len(&p, slots)];
            rng.fill_bytes(&mut r);
            let (secret, public) = keygen_share(&p, &crs_seed(&p), slots, &r);
            shares.push((mask, public));
            secrets.push((mask, secret));
        }
        Fixture { seed, ek, shares, secrets, aad: context_bytes(31337, &CONTRACT, &election(), 0, 1) }
    }

    pub fn bundle(m: u32, k: u32, dealer: u32, entries: &[(u32, &[u8])]) -> Vec<u8> {
        let packed: Vec<Vec<u8>> = entries.iter().map(|(mask, s)| pack(&[&mask.to_be_bytes(), s])).collect();
        let mut parts: Vec<&[u8]> = vec![b"UVTD2"];
        let (mb, kb, db) = (m.to_be_bytes(), k.to_be_bytes(), dealer.to_be_bytes());
        parts.extend([&mb[..], &kb[..], &db[..]]);
        parts.extend(packed.iter().map(|v| v.as_slice()));
        pack(&parts)
    }

    pub fn complaint<'a>(f: &'a Fixture, sealed: &'a [u8]) -> Complaint<'a> {
        Complaint {
            chain_id: 31337,
            contract: CONTRACT,
            election: election(),
            m: 4,
            k: 2,
            dealer: 0,
            recipient: 1,
            seed: &f.seed,
            encapsulation_key: &f.ek,
            sealed,
            shares: f.shares.iter().map(|(m, s)| (*m, s.as_slice())).collect(),
        }
    }

    /// The two vectors: an honest dealing (the complainer is at fault) and one with a share of another set's key.
    pub fn vectors() -> [(&'static str, Vec<u8>, u8); 2] {
        use rand::SeedableRng;
        let mut rng = StdRng::seed_from_u64(2027);
        let f = fixture(&mut rng);
        let seal = |b: &[u8]| seal_deterministic(&f.ek, b, &f.aad, [5u8; 32], [6u8; 12]);
        let honest = seal(&bundle(4, 2, 0, &[(0b0111, &f.secrets[0].1), (0b1011, &f.secrets[1].1)]));
        let bad = seal(&bundle(4, 2, 0, &[(0b0111, &f.secrets[1].1), (0b1011, &f.secrets[1].1)]));
        [("honest", encode(&complaint(&f, &honest)), 2), ("bad-share", encode(&complaint(&f, &bad)), 1)]
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn verdicts() {
        let mut rng = StdRng::seed_from_u64(17);
        let f = fixture(&mut rng);
        let p = DEV_PARAMS;
        let seal = |b: &[u8]| seal_deterministic(&f.ek, b, &f.aad, [5u8; 32], [6u8; 12]);
        let good = bundle(4, 2, 0, &[(0b0111, &f.secrets[0].1), (0b1011, &f.secrets[1].1)]);
        let sealed = seal(&good);
        assert_eq!(judge(&p, &complaint(&f, &sealed)), Ok(Verdict::Complainer));
        // through the precompile's encoding
        assert_eq!(judge_chain(&p, &encode(&complaint(&f, &sealed)), true), Ok(2));
        assert!(judge_chain(&p, &encode(&complaint(&f, &sealed)), false).is_err(), "dev parameters only in tests");

        // a share of another set's key
        let swapped = seal(&bundle(4, 2, 0, &[(0b0111, &f.secrets[1].1), (0b1011, &f.secrets[1].1)]));
        assert!(matches!(judge(&p, &complaint(&f, &swapped)), Ok(Verdict::Dealer(r)) if r.contains("set 7")));
        // a secret outside [-1, 1]
        let mut big = f.secrets[0].1.clone();
        let last = big.len() - 1;
        big[last] = 2;
        let bigs = seal(&bundle(4, 2, 0, &[(0b0111, &big), (0b1011, &f.secrets[1].1)]));
        assert!(matches!(judge(&p, &complaint(&f, &bigs)), Ok(Verdict::Dealer(r)) if r.contains("range")));
        // a missing set, an extra set, another dealer
        let missing = seal(&bundle(4, 2, 0, &[(0b0111, &f.secrets[0].1)]));
        assert!(matches!(judge(&p, &complaint(&f, &missing)), Ok(Verdict::Dealer(r)) if r.contains("no share for set 11")));
        let extra = seal(&bundle(4, 2, 0, &[(0b0111, &f.secrets[0].1), (0b1011, &f.secrets[1].1), (0b1101, &f.secrets[1].1)]));
        assert!(matches!(judge(&p, &complaint(&f, &extra)), Ok(Verdict::Dealer(_))));
        let other = seal(&bundle(4, 2, 2, &[(0b0111, &f.secrets[0].1), (0b1011, &f.secrets[1].1)]));
        assert!(matches!(judge(&p, &complaint(&f, &other)), Ok(Verdict::Dealer(r)) if r.contains("another m, k or dealer")));
        // sealed for another recipient; not sealed at all
        let elsewhere = seal_deterministic(&f.ek, &good, &context_bytes(31337, &CONTRACT, &election(), 0, 2), [5u8; 32], [6u8; 12]);
        assert!(matches!(judge(&p, &complaint(&f, &elsewhere)), Ok(Verdict::Dealer(r)) if r.contains("does not open")));
        assert!(matches!(judge(&p, &complaint(&f, &[0, 0, 0, 1])), Ok(Verdict::Dealer(r)) if r.contains("format")));
        // a changed KEM ciphertext: implicit rejection gives another key, so GCM refuses
        let mut flipped = sealed.clone();
        flipped[20] ^= 1;
        assert!(matches!(judge(&p, &complaint(&f, &flipped)), Ok(Verdict::Dealer(_))));

        // refused: another seed, a missing public share, k = m, trailing bytes
        let mut wrong = complaint(&f, &sealed);
        let other_seed = [9u8; 64];
        wrong.seed = &other_seed;
        assert!(judge(&p, &wrong).is_err());
        let mut fewer = complaint(&f, &sealed);
        fewer.shares.pop();
        assert!(judge(&p, &fewer).is_err());
        let mut all = complaint(&f, &sealed);
        all.k = 4;
        assert!(judge(&p, &all).is_err());
        let mut enc = encode(&complaint(&f, &sealed));
        enc.push(0);
        assert!(judge_chain(&p, &enc, true).is_err());
    }

    /// Cost at the chain's parameters (n = 4096): cargo test --release -- --ignored judge_cost --nocapture
    #[test]
    #[ignore]
    fn judge_cost() {
        let mut rng = StdRng::seed_from_u64(1);
        for slots in [2usize, 8] {
            let f = fixture_with(&CHAIN_PARAMS, slots, &mut rng);
            let sealed = seal_deterministic(&f.ek, &bundle(4, 2, 0, &[(0b0111, &f.secrets[0].1), (0b1011, &f.secrets[1].1)]), &f.aad, [5u8; 32], [6u8; 12]);
            let input = encode(&complaint(&f, &sealed));
            let _ = crate::crs_matrix(&CHAIN_PARAMS);
            let t = std::time::Instant::now();
            assert_eq!(judge_chain(&CHAIN_PARAMS, &input, false), Ok(2));
            println!("n = 4096, {slots} candidates, 2 sets: {:.0} ms, input {} KiB", t.elapsed().as_secs_f64() * 1e3, input.len() / 1024);
        }
    }

    /// The committed vectors (read by packages/pqballot's complaint-vector test and the Besu precompile test) are
    /// the ones the fixture makes, and the judge gives them their verdicts.
    #[test]
    fn committed_vectors_are_current() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/complaint");
        for (name, input, want) in vectors() {
            assert_eq!(judge_chain(&DEV_PARAMS, &input, true), Ok(want), "{name}");
            let file = std::fs::read(format!("{dir}/{name}.bin")).expect("run: cargo run --release --bin complaint-vector -- testdata/complaint");
            assert_eq!(file, input, "{name}.bin is stale: rerun the complaint-vector bin");
        }
    }
}
