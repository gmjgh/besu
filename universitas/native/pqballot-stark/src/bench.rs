//! Measures the ballot proof: prover time, verifier time and proof size for several LWE dimensions.
//! Usage: cargo run --release --bin ballot-proof-bench [n ...]
use std::time::Instant;

use pqballot_stark::{prove_ballot, verify_ballot, GOLDILOCKS};
use pqballot_wasm::{keygen_random_len, keygen_share, Params};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

fn main() {
    let dims: Vec<usize> = std::env::args().skip(1).filter_map(|a| a.parse().ok()).collect();
    let dims = if dims.is_empty() { vec![1024, 2048, 4096] } else { dims };
    let slots = 4;
    println!("| n | Prove (s) | Verify (s) | Proof (KiB) | Ballot (KiB) |");
    println!("|---|---|---|---|---|");
    for n in dims {
        let p = Params { n, q: GOLDILOCKS, t: 1 << 20, eta_s: 1, eta_e: 21, flood_bits: 40 };
        let mut rng = StdRng::seed_from_u64(1);
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let mut r = vec![0u8; keygen_random_len(&p, slots)];
        rng.fill_bytes(&mut r);
        let (_, pk) = keygen_share(&p, &seed, slots, &r);
        let voter = [0x11u8; 20];
        let t0 = Instant::now();
        let (ct, proof) = prove_ballot(&p, &pk, Some(2), 1, &voter, [9; 32]).unwrap();
        let prove_s = t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        verify_ballot(&p, &pk, &ct, &proof, 1, &voter).unwrap();
        let verify_s = t1.elapsed().as_secs_f64();
        println!("| {n} | {prove_s:.2} | {verify_s:.2} | {:.0} | {:.1} |", proof.len() as f64 / 1024.0, ct.len() as f64 / 1024.0);
    }
}
