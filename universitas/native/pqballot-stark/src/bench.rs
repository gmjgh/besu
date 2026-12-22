//! Measures the ballot proof: prover time, verifier time and proof size for several LWE dimensions.
//! Keys use the CRS seed, as on chain; "chain (warm)" is the chain's check with the CRS matrix already in memory.
//! Usage: cargo run --release --bin ballot-proof-bench [n ...]
use std::time::Instant;

use pqballot_stark::{crs_seed, prove_ballot, verify_ballot, verify_ballot_chain, GOLDILOCKS};
use pqballot_wasm::{keygen_random_len, keygen_share, Params};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

fn main() {
    let dims: Vec<usize> = std::env::args().skip(1).filter_map(|a| a.parse().ok()).collect();
    let dims = if dims.is_empty() { vec![1024, 2048, 4096] } else { dims };
    println!("| n | slots | Prove (s) | Verify, first (s) | Verify, chain warm (s) | Proof (KiB) | Ballot (KiB) |");
    println!("|---|---|---|---|---|---|---|");
    for n in dims {
        for slots in [2usize, 8] {
            let p = Params { n, q: GOLDILOCKS, t: 1 << 20, eta_s: 1, eta_e: 21, flood_bits: 40 };
            let mut rng = StdRng::seed_from_u64(1);
            let mut r = vec![0u8; keygen_random_len(&p, slots)];
            rng.fill_bytes(&mut r);
            let (_, pk) = keygen_share(&p, &crs_seed(&p), slots, &r);
            let voter = [7u8; 20];
            let t = Instant::now();
            let (ct, proof) = prove_ballot(&p, &pk, Some(1), 1, &voter, [9; 32]).unwrap();
            let prove_s = t.elapsed().as_secs_f64();
            let t = Instant::now();
            verify_ballot(&p, &pk, &ct, &proof, 1, &voter).unwrap();
            let first_s = t.elapsed().as_secs_f64();
            let warm = if n == 4096 {
                let t = Instant::now();
                verify_ballot_chain(&p, &pk, &ct, &proof, 1, &voter, false).unwrap();
                format!("{:.3}", t.elapsed().as_secs_f64())
            } else {
                "-".into()
            };
            println!("| {n} | {slots} | {prove_s:.2} | {first_s:.2} | {warm} | {:.0} | {:.1} |", proof.len() as f64 / 1024.0, ct.len() as f64 / 1024.0);
        }
    }
}
