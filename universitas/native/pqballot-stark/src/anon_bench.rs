//! Measures the anonymous ballot proof at the chain's parameters: prover time, verifier time and sizes.
//! Usage: cargo run --release --bin anon-proof-bench
use std::time::Instant;

use pqballot_stark::anon::{leaf_of, merkle_root, prove_anon, secret_from_seed, verify_anon, verify_anon_chain, Statement};
use pqballot_stark::{crs_seed, CHAIN_PARAMS};
use pqballot_wasm::{keygen_random_len, keygen_share};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

fn main() {
    let p = CHAIN_PARAMS;
    // three classes; the voter's class has 5,000 registered voters
    let secrets: Vec<_> = (0..5000u32).map(|i| { let mut s = [0u8; 32]; s[..4].copy_from_slice(&i.to_le_bytes()); secret_from_seed(&s) }).collect();
    let t = Instant::now();
    let leaves: Vec<_> = secrets.iter().map(leaf_of).collect();
    let root = merkle_root(&leaves).unwrap();
    println!("5,000 leaves and their root: {:.2} s", t.elapsed().as_secs_f64());
    let other = [leaf_of(&secret_from_seed(&[1; 32]))];
    let stmt = Statement { roots: vec![merkle_root(&other).unwrap(), root, merkle_root(&other).unwrap()], weights: vec![300_000, 33, 37_500], candidates: 2, seq: 0 };
    println!("| candidates | Prove (s) | Verify (s) | Verify, chain warm (s) | Proof (KiB) | Ballot (KiB) |");
    println!("|---|---|---|---|---|---|");
    for slots in [3usize, 9] {
        let mut rng = StdRng::seed_from_u64(1);
        let mut r = vec![0u8; keygen_random_len(&p, slots)];
        rng.fill_bytes(&mut r);
        let (_, pk) = keygen_share(&p, &crs_seed(&p), slots, &r);
        let stmt = Statement { candidates: (slots - 1) as u8, ..stmt.clone() };
        let t = Instant::now();
        let b = prove_anon(&p, &pk, Some(1), 1, &secrets[4321], 1, &leaves, &stmt, [9; 32]).unwrap();
        let prove_s = t.elapsed().as_secs_f64();
        let t = Instant::now();
        verify_anon(&p, &pk, &b.ciphertext, &b.proof, 1, &b.nullifier, &stmt).unwrap();
        let first_s = t.elapsed().as_secs_f64();
        let t = Instant::now();
        verify_anon_chain(&p, &pk, &b.ciphertext, &b.proof, 1, &b.nullifier, &stmt.to_bytes(), false).unwrap();
        let warm = t.elapsed().as_secs_f64();
        println!("| {} | {prove_s:.2} | {first_s:.2} | {warm:.3} | {:.0} | {:.1} |", slots - 1, b.proof.len() as f64 / 1024.0, b.ciphertext.len() as f64 / 1024.0);
    }
}
