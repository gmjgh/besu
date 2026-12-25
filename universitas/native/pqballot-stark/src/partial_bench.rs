//! Measures the partial decryption proof at n = 4096 (the chain's parameters): prover time, verifier time and size.
//! Usage: cargo run --release --bin partial-proof-bench [slots ...]
use std::time::Instant;

use pqballot_stark::{crs_seed, prove_ballot, prove_partial, verify_partial, verify_partial_chain, CHAIN_PARAMS};
use pqballot_wasm::{keygen_random_len, keygen_share, partial_decrypt, tally_add};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

fn main() {
    let list: Vec<usize> = std::env::args().skip(1).filter_map(|a| a.parse().ok()).collect();
    let list = if list.is_empty() { vec![2, 8] } else { list };
    let p = CHAIN_PARAMS;
    println!("| slots | Prove (s) | Verify, first (s) | Verify, chain warm (s) | Proof (KiB) |");
    println!("|---|---|---|---|---|");
    for slots in list {
        let mut rng = StdRng::seed_from_u64(1);
        let mut r = vec![0u8; keygen_random_len(&p, slots)];
        rng.fill_bytes(&mut r);
        let (secret, pk) = keygen_share(&p, &crs_seed(&p), slots, &r);
        let (ct, _) = prove_ballot(&p, &pk, Some(1), 1, &[7; 20], [9; 32]).unwrap();
        let sum = tally_add(&p, None, &ct, 1000).unwrap();
        let mut fr = [0u8; 32];
        rng.fill_bytes(&mut fr);
        let d = partial_decrypt(&p, &secret, &sum, &fr).unwrap();
        let trustee = [3u8; 20];
        let t = Instant::now();
        let proof = prove_partial(&p, &secret, &pk, &sum, &d, 1, &trustee, 0, [5; 32]).unwrap();
        let prove_s = t.elapsed().as_secs_f64();
        let t = Instant::now();
        verify_partial(&p, &pk, &sum, &d, &proof, 1, &trustee, 0).unwrap();
        let first_s = t.elapsed().as_secs_f64();
        let t = Instant::now();
        verify_partial_chain(&p, &pk, &sum, &d, &proof, 1, &trustee, 0, false).unwrap();
        let warm_s = t.elapsed().as_secs_f64();
        println!("| {slots} | {prove_s:.2} | {first_s:.2} | {warm_s:.2} | {:.0} |", proof.len() as f64 / 1024.0);
    }
}
