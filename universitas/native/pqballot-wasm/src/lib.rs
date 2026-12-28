//! Fast LWE ballot encryption for Universitas.
//!
//! The same scheme and byte formats as `packages/pqballot/src/lwe.ts`, so a ballot made here decrypts with the
//! TypeScript library and the other way round. All values are below q < 2^127, and every product is a value times a
//! small number (a secret or error coefficient, or a voting weight below 2^20), so u128 arithmetic never overflows.
//!
//! WebAssembly has no random source: the caller passes random bytes (crypto.getRandomValues in the browser).
//! The exported functions use a tiny C ABI: buffers are allocated with `alloc`, and each result is returned as a
//! pointer to `[u32 length (little endian)][bytes]`, freed with `free_result`.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake128;

#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub n: usize,
    pub q: u128,
    pub t: u128,
    pub eta_s: u32,
    pub eta_e: u32,
    pub flood_bits: u32,
}

impl Params {
    pub fn bits(&self) -> u32 {
        128 - self.q.leading_zeros()
    }
    pub fn k(&self) -> usize {
        ((self.bits() + 7) / 8) as usize
    }
    pub fn delta(&self) -> u128 {
        self.q / self.t
    }

    /// Layout: n, etaS, etaE, floodBits as u32 LE, then q and t as u128 LE (48 bytes).
    pub fn from_bytes(b: &[u8]) -> Params {
        let u32le = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let u128le = |i: usize| u128::from_le_bytes(b[i..i + 16].try_into().unwrap());
        Params { n: u32le(0) as usize, eta_s: u32le(4), eta_e: u32le(8), flood_bits: u32le(12), q: u128le(16), t: u128le(32) }
    }

    /// The same 48-byte layout as `from_bytes`.
    pub fn to_bytes(&self) -> [u8; 48] {
        let mut b = [0u8; 48];
        b[0..4].copy_from_slice(&(self.n as u32).to_le_bytes());
        b[4..8].copy_from_slice(&self.eta_s.to_le_bytes());
        b[8..12].copy_from_slice(&self.eta_e.to_le_bytes());
        b[12..16].copy_from_slice(&self.flood_bits.to_le_bytes());
        b[16..32].copy_from_slice(&self.q.to_le_bytes());
        b[32..48].copy_from_slice(&self.t.to_le_bytes());
        b
    }
}

// ---------------------------------------------------------------- arithmetic and sampling

#[inline]
fn add_signed(acc: u128, a: u128, s: i32, q: u128) -> u128 {
    // acc, a < q; |s| small
    if s == 0 {
        return acc;
    }
    let prod = (a * (s.unsigned_abs() as u128)) % q;
    if s > 0 {
        let x = acc + prod;
        if x >= q { x - q } else { x }
    } else if acc >= prod {
        acc - prod
    } else {
        acc + q - prod
    }
}

#[inline]
fn from_signed(v: i64, q: u128) -> u128 {
    if v >= 0 { (v as u128) % q } else { q - ((v.unsigned_abs() as u128) % q) }
}

pub struct Bits<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Bits<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Bits { bytes, pos: 0 }
    }
    #[inline]
    fn bit(&mut self) -> i32 {
        let byte = self.bytes[self.pos >> 3];
        let v = (byte >> (self.pos & 7)) & 1;
        self.pos += 1;
        v as i32
    }
    /// Centered binomial with parameter eta, the same bit order as the TypeScript sampler.
    pub fn cbd(&mut self, count: usize, eta: u32) -> Vec<i32> {
        (0..count)
            .map(|_| {
                let (mut a, mut b) = (0, 0);
                for _ in 0..eta {
                    a += self.bit();
                    b += self.bit();
                }
                a - b
            })
            .collect()
    }
    fn take(&mut self, n: usize) -> &'a [u8] {
        let start = (self.pos + 7) / 8;
        self.pos = (start + n) * 8;
        &self.bytes[start..start + n]
    }
}

pub fn cbd_bytes(count: usize, eta: u32) -> usize {
    (count * 2 * eta as usize + 7) / 8
}

/// Row `row` of A, expanded from the seed exactly as `expandRow` in math.ts.
pub fn expand_row(seed: &[u8], row: u32, p: &Params, out: &mut Vec<u128>) {
    let mut h = Shake128::default();
    h.update(seed);
    h.update(&row.to_le_bytes());
    let mut xof = h.finalize_xof();
    let k = p.k();
    let mask: u128 = if p.bits() == 128 { u128::MAX } else { (1u128 << p.bits()) - 1 };
    out.clear();
    let mut buf = [0u8; 16];
    while out.len() < p.n {
        xof.read(&mut buf[..k]);
        let mut v: u128 = 0;
        for &x in &buf[..k] {
            v = (v << 8) | x as u128;
        }
        v &= mask;
        if v < p.q {
            out.push(v);
        }
    }
}

// ---------------------------------------------------------------- byte formats (match container.ts and lwe.ts)

fn pack(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + parts.iter().map(|p| 4 + p.len()).sum::<usize>());
    out.extend_from_slice(&(parts.len() as u32).to_be_bytes());
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn unpack(b: &[u8]) -> Vec<&[u8]> {
    try_unpack(b).expect("malformed container")
}

/// Splits a container without trusting its header: the part count is bounded by what the input can hold, every
/// offset is checked, and trailing bytes are refused. Never allocates more than the input's size suggests.
pub fn try_unpack(b: &[u8]) -> Option<Vec<&[u8]>> {
    let count = u32::from_be_bytes(b.get(0..4)?.try_into().ok()?) as usize;
    if count > (b.len() - 4) / 4 {
        return None;
    }
    let mut off = 4usize;
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u32::from_be_bytes(b.get(off..off.checked_add(4)?)?.try_into().ok()?) as usize;
        let start = off + 4;
        let end = start.checked_add(len)?;
        parts.push(b.get(start..end)?);
        off = end;
    }
    if off != b.len() {
        return None;
    }
    Some(parts)
}

/// Elements of a byte string, or None if the length is wrong or an element is not below q.
pub fn try_from_bytes(b: &[u8], count: usize, p: &Params) -> Option<Vec<u128>> {
    let k = p.k();
    if b.len() != count.checked_mul(k)? {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut v: u128 = 0;
        for &x in &b[i * k..(i + 1) * k] {
            v = (v << 8) | x as u128;
        }
        if v >= p.q {
            return None;
        }
        out.push(v);
    }
    Some(out)
}

fn to_bytes(values: &[u128], p: &Params) -> Vec<u8> {
    let k = p.k();
    let mut out = Vec::with_capacity(values.len() * k);
    for &v in values {
        let be = v.to_be_bytes();
        out.extend_from_slice(&be[16 - k..]);
    }
    out
}

fn from_bytes(b: &[u8], count: usize, p: &Params) -> Vec<u128> {
    let k = p.k();
    assert_eq!(b.len(), count * k, "wrong element count");
    (0..count)
        .map(|i| {
            let mut v: u128 = 0;
            for &x in &b[i * k..(i + 1) * k] {
                v = (v << 8) | x as u128;
            }
            assert!(v < p.q, "element out of range");
            v
        })
        .collect()
}

pub struct PublicKey {
    pub seed: Vec<u8>,
    pub slots: usize,
    pub b: Vec<u128>,
}

pub fn decode_public_key(bytes: &[u8], p: &Params) -> PublicKey {
    let parts = unpack(bytes);
    let slots = u32::from_be_bytes(parts[1].try_into().unwrap()) as usize;
    PublicKey { seed: parts[0].to_vec(), slots, b: from_bytes(parts[2], p.n * slots, p) }
}

/// Like `decode_public_key`, but returns None for any malformed or wrongly sized key instead of panicking.
pub fn try_decode_public_key(bytes: &[u8], p: &Params) -> Option<PublicKey> {
    if bytes.len() < 4 {
        return None;
    }
    let count = u32::from_be_bytes(bytes[0..4].try_into().ok()?) as usize;
    if count != 3 {
        return None;
    }
    let mut parts = Vec::with_capacity(3);
    let mut off = 4;
    for _ in 0..3 {
        let len = u32::from_be_bytes(bytes.get(off..off + 4)?.try_into().ok()?) as usize;
        parts.push(bytes.get(off + 4..off + 4 + len)?);
        off += 4 + len;
    }
    if off != bytes.len() || parts[1].len() != 4 {
        return None;
    }
    let slots = u32::from_be_bytes(parts[1].try_into().ok()?) as usize;
    if slots > 1 << 16 {
        return None;
    }
    let b = try_from_bytes(parts[2], p.n.checked_mul(slots)?, p)?;
    Some(PublicKey { seed: parts[0].to_vec(), slots, b })
}

pub fn encode_public_key(pk: &PublicKey, p: &Params) -> Vec<u8> {
    pack(&[&pk.seed, &(pk.slots as u32).to_be_bytes(), &to_bytes(&pk.b, p)])
}

pub fn encode_ciphertext(c1: &[u128], c2: &[u128], p: &Params) -> Vec<u8> {
    let mut all = c1.to_vec();
    all.extend_from_slice(c2);
    pack(&[&(c2.len() as u32).to_be_bytes(), &to_bytes(&all, p)])
}

/// Like `decode_ciphertext`, but returns None for a malformed header, a wrong length or an element not below q.
pub fn try_decode_ciphertext(bytes: &[u8], p: &Params) -> Option<(Vec<u128>, Vec<u128>)> {
    let parts = try_unpack(bytes)?;
    if parts.len() != 2 || parts[0].len() != 4 {
        return None;
    }
    let slots = u32::from_be_bytes(parts[0].try_into().ok()?) as usize;
    if slots > 1 << 16 {
        return None;
    }
    let mut all = try_from_bytes(parts[1], p.n.checked_add(slots)?, p)?;
    let c2 = all.split_off(p.n);
    Some((all, c2))
}

pub fn decode_ciphertext(bytes: &[u8], p: &Params) -> (Vec<u128>, Vec<u128>) {
    let parts = unpack(bytes);
    let slots = u32::from_be_bytes(parts[0].try_into().unwrap()) as usize;
    let mut all = from_bytes(parts[1], p.n + slots, p);
    let c2 = all.split_off(p.n);
    (all, c2)
}

// ---------------------------------------------------------------- the scheme

pub fn keygen_random_len(p: &Params, slots: usize) -> usize {
    cbd_bytes(p.n * slots, p.eta_s) + 1 + cbd_bytes(p.n * slots, p.eta_e) + 1
}

/// Returns (secret share, public share), encoded as encodeSecretShare / encodePublicKey.
pub fn keygen_share(p: &Params, seed: &[u8], slots: usize, random: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut bits = Bits::new(random);
    let s = bits.cbd(p.n * slots, p.eta_s);
    bits.take(0);
    let e = bits.cbd(p.n * slots, p.eta_e);
    let mut b = vec![0u128; p.n * slots];
    let mut row = Vec::with_capacity(p.n);
    for i in 0..p.n {
        expand_row(seed, i as u32, p, &mut row);
        for l in 0..slots {
            let mut acc = from_signed(e[i * slots + l] as i64, p.q);
            for j in 0..p.n {
                acc = add_signed(acc, row[j], s[j * slots + l], p.q);
            }
            b[i * slots + l] = acc;
        }
    }
    let s_bytes: Vec<u8> = s.iter().map(|&x| x as i8 as u8).collect();
    let secret = pack(&[seed, &(slots as u32).to_be_bytes(), &s_bytes]);
    let public = encode_public_key(&PublicKey { seed: seed.to_vec(), slots, b }, p);
    (secret, public)
}

pub fn encrypt_random_len(p: &Params, slots: usize) -> usize {
    cbd_bytes(p.n, p.eta_s) + 1 + cbd_bytes(p.n, p.eta_e) + 1 + cbd_bytes(slots, p.eta_e) + 1
}

pub fn encrypt(p: &Params, pk: &PublicKey, m: &[u128], random: &[u8]) -> Vec<u8> {
    let (n, q, l_slots) = (p.n, p.q, pk.slots);
    assert_eq!(m.len(), l_slots, "wrong slot count");
    let mut bits = Bits::new(random);
    let r = bits.cbd(n, p.eta_s);
    bits.take(0);
    let e1 = bits.cbd(n, p.eta_e);
    bits.take(0);
    let e2 = bits.cbd(l_slots, p.eta_e);
    let mut c1: Vec<u128> = e1.iter().map(|&x| from_signed(x as i64, q)).collect();
    let mut c2: Vec<u128> = (0..l_slots)
        .map(|l| {
            assert!(m[l] < p.t, "plaintext out of range");
            (from_signed(e2[l] as i64, q) + (p.delta() * m[l]) % q) % q
        })
        .collect();
    let mut row = Vec::with_capacity(n);
    for i in 0..n {
        let ri = r[i];
        if ri == 0 {
            continue;
        }
        expand_row(&pk.seed, i as u32, p, &mut row);
        for j in 0..n {
            c1[j] = add_signed(c1[j], row[j], ri, q);
        }
        for l in 0..l_slots {
            c2[l] = add_signed(c2[l], pk.b[i * l_slots + l], ri, q);
        }
    }
    encode_ciphertext(&c1, &c2, p)
}

/// acc + w * ct, with acc empty for the first ballot. w < 2^20 keeps every product below 2^127.
/// None when either input does not decode, their sizes differ or the weight is too large: a tally must be able to
/// skip a malformed ballot instead of stopping.
pub fn tally_add(p: &Params, acc: Option<&[u8]>, ct: &[u8], w: u128) -> Option<Vec<u8>> {
    let (c1, c2) = try_decode_ciphertext(ct, p)?;
    if c2.is_empty() {
        return None;
    }
    let (mut a1, mut a2): (Vec<u128>, Vec<u128>) = match acc {
        None => (vec![0; c1.len()], vec![0; c2.len()]),
        Some(bytes) => try_decode_ciphertext(bytes, p)?,
    };
    if a1.len() != c1.len() || a2.len() != c2.len() {
        return None;
    }
    for (x, v) in a1.iter_mut().zip(c1.iter()) {
        *x = (*x + v.checked_mul(w)? % p.q) % p.q;
    }
    for (x, v) in a2.iter_mut().zip(c2.iter()) {
        *x = (*x + v.checked_mul(w)? % p.q) % p.q;
    }
    Some(encode_ciphertext(&a1, &a2, p))
}

pub fn partial_random_len(_slots: usize) -> usize {
    32
}

/// Rounded Gaussian with sigma = 2^(bound_bits - 3), cut at |f| < 2^bound_bits (8 sigma; strict, so a proof of correct decryption can bound it in bound_bits bits), as `sampleFlood` in math.ts.
/// Returns the value mod q. Randomness is SHAKE128 of a 32-byte seed from the caller.
pub fn flood_samples(seed: &[u8], count: usize, bound_bits: u32, q: u128) -> Vec<u128> {
    let mut h = Shake128::default();
    h.update(b"universitas-flood-v1");
    h.update(seed);
    let mut xof = h.finalize_xof();
    let mut unit = || {
        let mut b = [0u8; 8];
        xof.read(&mut b);
        ((u64::from_le_bytes(b) >> 11) as f64 + 1.0) / (1u64 << 53) as f64
    };
    let s = bound_bits as i32 - 3;
    let bound: i128 = 1i128 << bound_bits;
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let z = (-2.0 * unit().ln()).sqrt() * (2.0 * std::f64::consts::PI * unit()).cos();
        let f: i128 = if s <= 30 {
            (z * (1u64 << s.max(0)) as f64).round() as i128
        } else {
            let shift = (s - 30) as u32;
            let low = ((unit() * (1u64 << 52) as f64) as u128 % (1u128 << shift)) as i128;
            (((z * (1u64 << 30) as f64).round() as i128) << shift) + low - (1i128 << (shift - 1))
        };
        if f.abs() < bound {
            out.push(if f >= 0 { (f as u128) % q } else { q - ((-f) as u128 % q) });
        }
    }
    out
}

/// None when the secret or the ciphertext does not decode or their slot counts differ.
pub fn partial_decrypt(p: &Params, secret: &[u8], ct: &[u8], random: &[u8]) -> Option<Vec<u8>> {
    let parts = try_unpack(secret)?;
    if parts.len() != 3 || parts[1].len() != 4 {
        return None;
    }
    let slots = u32::from_be_bytes(parts[1].try_into().ok()?) as usize;
    if slots == 0 || parts[2].len() != p.n.checked_mul(slots)? {
        return None;
    }
    let s: Vec<i32> = parts[2].iter().map(|&x| x as i8 as i32).collect();
    let (c1, c2) = try_decode_ciphertext(ct, p)?;
    if c2.len() != slots {
        return None;
    }
    let flood = flood_samples(random, slots, p.flood_bits, p.q);
    let mut out = Vec::with_capacity(slots);
    for l in 0..slots {
        let mut acc = flood[l] % p.q;
        for j in 0..p.n {
            acc = add_signed(acc, c1[j], s[j * slots + l], p.q);
        }
        out.push(acc);
    }
    Some(to_bytes(&out, p))
}

/// The largest |E| in `B - A S` for a secret share and the public share that should belong to it, or None when they
/// do not decode or disagree on the seed or the number of slots. A trustee who receives a key share checks it this
/// way: an honest share gives at most eta_e; anything else means the dealer sent a share that does not fit the
/// public one.
pub fn key_share_error(p: &Params, secret: &[u8], public: &[u8]) -> Option<u64> {
    let parts = try_unpack(secret)?;
    if parts.len() != 3 || parts[1].len() != 4 {
        return None;
    }
    let slots = u32::from_be_bytes(parts[1].try_into().ok()?) as usize;
    let pk = try_decode_public_key(public, p)?;
    if slots == 0 || pk.slots != slots || parts[0] != pk.seed.as_slice() || parts[2].len() != p.n.checked_mul(slots)? {
        return None;
    }
    let s: Vec<i32> = parts[2].iter().map(|&x| x as i8 as i32).collect();
    // a secret outside [-eta_s, eta_s] cannot be proven in a partial decryption and breaks the noise budget
    if s.iter().any(|&x| x.unsigned_abs() > p.eta_s) {
        return None;
    }
    let q = p.q;
    let mut worst = 0u64;
    let mut row = Vec::with_capacity(p.n);
    for i in 0..p.n {
        expand_row(&pk.seed, i as u32, p, &mut row);
        for l in 0..slots {
            let mut acc = pk.b[i * slots + l];
            for j in 0..p.n {
                acc = add_signed(acc, row[j], -s[j * slots + l], q);
            }
            let e = if acc > q / 2 { q - acc } else { acc };
            worst = worst.max(e.min(u64::MAX as u128) as u64);
        }
    }
    Some(worst)
}

// ---------------------------------------------------------------- C ABI for WebAssembly

fn result(bytes: Vec<u8>) -> *mut u8 {
    let mut out = Vec::with_capacity(4 + bytes.len());
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&bytes);
    let mut boxed = out.into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    ptr
}

unsafe fn slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 { &[] } else { std::slice::from_raw_parts(ptr, len) }
}

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut v = vec![0u8; len.max(1)].into_boxed_slice();
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    drop(Box::from_raw(std::slice::from_raw_parts_mut(ptr, len.max(1))));
}

#[no_mangle]
pub unsafe extern "C" fn free_result(ptr: *mut u8) {
    let len = u32::from_le_bytes(std::slice::from_raw_parts(ptr, 4).try_into().unwrap()) as usize;
    drop(Box::from_raw(std::slice::from_raw_parts_mut(ptr, 4 + len)));
}

#[no_mangle]
pub unsafe extern "C" fn random_len(op: u32, params: *const u8, slots: u32) -> u32 {
    let p = Params::from_bytes(slice(params, 48));
    (match op {
        0 => keygen_random_len(&p, slots as usize),
        1 => encrypt_random_len(&p, slots as usize),
        _ => partial_random_len(slots as usize),
    }) as u32
}

/// Result: pack([secret, public]).
#[no_mangle]
pub unsafe extern "C" fn wasm_keygen(params: *const u8, seed: *const u8, slots: u32, rnd: *const u8, rnd_len: usize) -> *mut u8 {
    let p = Params::from_bytes(slice(params, 48));
    let (s, pk) = keygen_share(&p, slice(seed, 32), slots as usize, slice(rnd, rnd_len));
    result(pack(&[&s, &pk]))
}

/// m: slots values as u32 LE.
#[no_mangle]
pub unsafe extern "C" fn wasm_encrypt(params: *const u8, pk: *const u8, pk_len: usize, m: *const u8, slots: u32, rnd: *const u8, rnd_len: usize) -> *mut u8 {
    let p = Params::from_bytes(slice(params, 48));
    let Some(pk) = try_decode_public_key(slice(pk, pk_len), &p) else { return result(Vec::new()) };
    if pk.slots != slots as usize || rnd_len != encrypt_random_len(&p, slots as usize) {
        return result(Vec::new());
    }
    let mb = slice(m, slots as usize * 4);
    let m: Vec<u128> = (0..slots as usize).map(|i| u32::from_le_bytes(mb[i * 4..i * 4 + 4].try_into().unwrap()) as u128).collect();
    result(encrypt(&p, &pk, &m, slice(rnd, rnd_len)))
}

#[no_mangle]
pub unsafe extern "C" fn wasm_tally_add(params: *const u8, acc: *const u8, acc_len: usize, ct: *const u8, ct_len: usize, weight: u32) -> *mut u8 {
    let p = Params::from_bytes(slice(params, 48));
    let acc = if acc_len == 0 { None } else { Some(slice(acc, acc_len)) };
    // an empty result means the ballot was refused (malformed or the wrong size)
    result(tally_add(&p, acc, slice(ct, ct_len), weight as u128).unwrap_or_default())
}

/// Result: 8 bytes, the largest |E| (little-endian), or empty when the shares do not decode or do not match.
#[no_mangle]
pub unsafe extern "C" fn wasm_key_check(params: *const u8, secret: *const u8, secret_len: usize, pk: *const u8, pk_len: usize) -> *mut u8 {
    let p = Params::from_bytes(std::slice::from_raw_parts(params, 48));
    let secret = if secret_len == 0 { &[][..] } else { std::slice::from_raw_parts(secret, secret_len) };
    let pk = if pk_len == 0 { &[][..] } else { std::slice::from_raw_parts(pk, pk_len) };
    result(key_share_error(&p, secret, pk).map(|e| e.to_le_bytes().to_vec()).unwrap_or_default())
}

#[no_mangle]
pub unsafe extern "C" fn wasm_partial_decrypt(params: *const u8, secret: *const u8, secret_len: usize, ct: *const u8, ct_len: usize, rnd: *const u8, rnd_len: usize) -> *mut u8 {
    let p = Params::from_bytes(slice(params, 48));
    result(partial_decrypt(&p, slice(secret, secret_len), slice(ct, ct_len), slice(rnd, rnd_len)).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> Params {
        Params { n: 64, q: 2305843009211596801, t: 1 << 20, eta_s: 1, eta_e: 2, flood_bits: 30 }
    }

    fn rnd(len: usize, salt: u8) -> Vec<u8> {
        let mut h = Shake128::default();
        h.update(&[salt]);
        let mut out = vec![0u8; len];
        h.finalize_xof().read(&mut out);
        out
    }

    #[test]
    fn encrypt_tally_and_decrypt_round_trip() {
        let p = params();
        let seed = rnd(32, 1);
        let slots = 3;
        let shares: Vec<(Vec<u8>, Vec<u8>)> =
            (0..2u8).map(|i| keygen_share(&p, &seed, slots, &rnd(keygen_random_len(&p, slots), 10 + i))).collect();
        // joint key = sum of public shares
        let pks: Vec<PublicKey> = shares.iter().map(|s| decode_public_key(&s.1, &p)).collect();
        let b: Vec<u128> = (0..p.n * slots).map(|i| pks.iter().map(|k| k.b[i]).fold(0, |a, x| (a + x) % p.q)).collect();
        let pk = PublicKey { seed: seed.clone(), slots, b };
        let votes = [(0usize, 300u128), (2, 500), (0, 7)];
        let mut acc: Option<Vec<u8>> = None;
        for (i, (c, w)) in votes.iter().enumerate() {
            let mut m = vec![0u128; slots];
            m[*c] = 1;
            let ct = encrypt(&p, &pk, &m, &rnd(encrypt_random_len(&p, slots), 50 + i as u8));
            acc = Some(tally_add(&p, acc.as_deref(), &ct, *w).unwrap());
        }
        let sum = acc.unwrap();
        let partials: Vec<Vec<u128>> = shares
            .iter()
            .enumerate()
            .map(|(i, s)| from_bytes(&partial_decrypt(&p, &s.0, &sum, &rnd(partial_random_len(slots), 90 + i as u8)).unwrap(), slots, &p))
            .collect();
        let (_, c2) = decode_ciphertext(&sum, &p);
        let totals: Vec<u128> = (0..slots)
            .map(|l| {
                let mut v = c2[l];
                for d in &partials {
                    v = (v + p.q - d[l]) % p.q;
                }
                // round(v * t / q) without overflow: t is a power of two below 2^21 and q < 2^62 here
                ((v * p.t * 2 + p.q) / (2 * p.q)) % p.t
            })
            .collect();
        assert_eq!(totals, vec![307, 0, 500]);
    }

    #[test]
    fn formats_round_trip() {
        let p = params();
        let c1: Vec<u128> = (0..p.n as u128).collect();
        let c2 = vec![5u128, 6];
        let (a, b) = decode_ciphertext(&encode_ciphertext(&c1, &c2, &p), &p);
        assert_eq!(a, c1);
        assert_eq!(b, c2);
    }
}

#[cfg(test)]
mod flood_tests {
    use super::*;

    #[test]
    fn flooding_is_a_cut_gaussian_with_the_right_width() {
        let q = 0xFFFF_FFFF_0000_0001u128;
        let samples = flood_samples(&[7u8; 32], 20_000, 40, q);
        let signed: Vec<f64> = samples.iter().map(|&v| if v > q / 2 { -((q - v) as f64) } else { v as f64 }).collect();
        let mean = signed.iter().sum::<f64>() / signed.len() as f64;
        let sd = (signed.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / signed.len() as f64).sqrt();
        let sigma = (1u64 << 37) as f64;
        assert!(mean.abs() < sigma * 0.05, "mean {mean}");
        assert!((sd / sigma - 1.0).abs() < 0.05, "sd {sd} vs sigma {sigma}");
        assert!(signed.iter().all(|x| x.abs() <= (1u64 << 40) as f64));
    }
}

#[cfg(test)]
mod malformed_tests {
    use super::*;

    #[test]
    fn tally_and_decryption_refuse_malformed_inputs() {
        let p = Params { n: 64, q: 2305843009211596801, t: 1 << 20, eta_s: 1, eta_e: 2, flood_bits: 30 };
        let (secret, pk_bytes) = keygen_share(&p, &[7u8; 32], 2, &vec![5u8; keygen_random_len(&p, 2)]);
        let pk = decode_public_key(&pk_bytes, &p);
        let ct = encrypt(&p, &pk, &[1, 0], &vec![9u8; encrypt_random_len(&p, 2)]);
        let sum = tally_add(&p, None, &ct, 3).unwrap();
        assert!(partial_decrypt(&p, &secret, &sum, &[1u8; 32]).is_some());

        let mut huge = ct.clone();
        huge[0..4].copy_from_slice(&[0xff; 4]);
        assert!(tally_add(&p, None, &huge, 1).is_none());
        assert!(tally_add(&p, Some(&sum), &huge, 1).is_none());
        assert!(tally_add(&p, None, b"garbage", 1).is_none());
        assert!(tally_add(&p, None, &[], 1).is_none());
        // a ballot with another slot count does not mix into the sum
        let pk3 = decode_public_key(&keygen_share(&p, &[7u8; 32], 3, &vec![5u8; keygen_random_len(&p, 3)]).1, &p);
        let ct3 = encrypt(&p, &pk3, &[1, 0, 0], &vec![9u8; encrypt_random_len(&p, 3)]);
        assert!(tally_add(&p, Some(&sum), &ct3, 1).is_none());
        // an element not below q
        let mut big = ct.clone();
        let len = big.len();
        big[len - 8..].copy_from_slice(&[0xff; 8]);
        assert!(tally_add(&p, None, &big, 1).is_none());
        assert!(tally_add(&p, None, &ct, u128::MAX).is_none());
        assert!(partial_decrypt(&p, &secret, &huge, &[1u8; 32]).is_none());
        assert!(partial_decrypt(&p, &secret, &ct3, &[1u8; 32]).is_none());
        assert!(partial_decrypt(&p, b"not a secret", &sum, &[1u8; 32]).is_none());
    }
}
