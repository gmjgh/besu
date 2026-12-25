//! Writes ballot-proof and partial-decryption-proof test vectors (dev parameters, no security) for the Besu
//! precompile tests.
//! Usage: cargo run --release --bin ballot-proof-vector -- <out-dir>
use pqballot_stark::{crs_seed, prove_ballot, prove_partial, verify_ballot_chain, verify_partial_chain, GOLDILOCKS};
use pqballot_wasm::{keygen_random_len, keygen_share, partial_decrypt, tally_add, Params};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

fn main() {
    let out = std::env::args().nth(1).expect("output directory");
    std::fs::create_dir_all(&out).unwrap();
    let p = Params { n: 64, q: GOLDILOCKS, t: 1 << 20, eta_s: 1, eta_e: 21, flood_bits: 40 };
    let mut rng = StdRng::seed_from_u64(2027);
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let mut r = vec![0u8; keygen_random_len(&p, 2)];
    rng.fill_bytes(&mut r);
    let _ = seed;
    let (secret, pk) = keygen_share(&p, &crs_seed(&p), 2, &r);
    let voter = [0x5au8; 20];
    let election = 7u64;
    let (ct, proof) = prove_ballot(&p, &pk, Some(1), election, &voter, [3u8; 32]).unwrap();
    verify_ballot_chain(&p, &pk, &ct, &proof, election, &voter, true).expect("the vector passes the chain's check");
    let w = |name: &str, b: &[u8]| std::fs::write(format!("{out}/{name}"), b).unwrap();
    w("params.bin", &p.to_bytes());
    w("public-key.bin", &pk);
    w("ciphertext.bin", &ct);
    w("proof.bin", &proof);
    w("voter.bin", &voter);
    w("election.txt", election.to_string().as_bytes());
    println!("wrote vector to {out}: key {} B, ciphertext {} B, proof {} B", pk.len(), ct.len(), proof.len());

    // a partial decryption of that one ballot (weight 1000) by the key's owner, proven for set 0b101
    let sum = tally_add(&p, None, &ct, 1000).unwrap();
    let mut fr = [0u8; 32];
    rng.fill_bytes(&mut fr);
    let d = partial_decrypt(&p, &secret, &sum, &fr).unwrap();
    let trustee = [0x7au8; 20];
    let mask = 0b101u32;
    let pproof = prove_partial(&p, &secret, &pk, &sum, &d, election, &trustee, mask, [4u8; 32]).unwrap();
    verify_partial_chain(&p, &pk, &sum, &d, &pproof, election, &trustee, mask, true).expect("the partial vector passes the chain's check");
    w("partial-sum.bin", &sum);
    w("partial-share.bin", &d);
    w("partial-proof.bin", &pproof);
    w("partial-trustee.bin", &trustee);
    w("partial-mask.txt", mask.to_string().as_bytes());
    println!("wrote partial vector: sum {} B, partial {} B, proof {} B (key: public-key.bin)", sum.len(), d.len(), pproof.len());
}
