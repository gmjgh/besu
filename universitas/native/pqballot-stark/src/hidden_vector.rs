//! Hidden results (spec section 20): writes a test vector for the Besu precompiles (dev parameters, no security)
//! with `vector <out-dir>`, or measures both proofs at n = 4096 with `bench`.
//! Usage: cargo run --release --bin hidden-vector -- vector <out-dir> | bench
use std::time::Instant;

use pqballot_stark::hidden::{prove_hidden_partial, prove_outcome, verify_hidden_partial_chain, verify_outcome_chain, Opening};
use pqballot_stark::{crs_seed, CHAIN_PARAMS, DEV_PARAMS};
use pqballot_wasm::Params;
use pqballot_wasm::{keygen_random_len, keygen_share, partial_decrypt, partial_random_len, tally_add};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const TRUSTEES: [[u8; 20]; 2] = [[0x71; 20], [0x72; 20]];

/// Two trustees' shares of a key with `slots` slots, a sum encrypting `totals`, and each trustee's partial.
fn setup(p: &Params, totals: &[u128], seed: u64) -> (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>, Vec<Vec<u8>>) {
    let slots = totals.len();
    let mut rng = StdRng::seed_from_u64(seed);
    let shares: Vec<(Vec<u8>, Vec<u8>)> = (0..2)
        .map(|_| {
            let mut r = vec![0u8; keygen_random_len(p, slots)];
            rng.fill_bytes(&mut r);
            keygen_share(p, &crs_seed(p), slots, &r)
        })
        .collect();
    let mut pk = pqballot_wasm::decode_public_key(&shares[0].1, p);
    let other = pqballot_wasm::decode_public_key(&shares[1].1, p);
    for (x, y) in pk.b.iter_mut().zip(&other.b) {
        *x = (*x + *y) % p.q;
    }
    let mut r = vec![0u8; pqballot_wasm::encrypt_random_len(p, slots)];
    rng.fill_bytes(&mut r);
    let ct = pqballot_wasm::encrypt(p, &pk, totals, &r);
    let sum = tally_add(p, None, &ct, 1).unwrap();
    let partials = shares
        .iter()
        .map(|(secret, _)| {
            let mut fr = vec![0u8; partial_random_len(slots)];
            rng.fill_bytes(&mut fr);
            partial_decrypt(p, secret, &sum, &fr).unwrap()
        })
        .collect();
    (shares, sum, partials)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("vector") => vector(args.get(1).expect("output directory")),
        Some("bench") => bench(),
        _ => eprintln!("usage: hidden-vector vector <out-dir> | bench"),
    }
}

fn vector(out: &str) {
    std::fs::create_dir_all(out).unwrap();
    let p = DEV_PARAMS;
    let election = 9u64;
    let (shares, sum, partials) = setup(&p, &[400, 250, 700], 2027);
    let mut openings = Vec::new();
    let mut first = None;
    for (i, ((secret, key), d)) in shares.iter().zip(&partials).enumerate() {
        let h = prove_hidden_partial(&p, secret, key, &sum, d, election, &TRUSTEES[i], i as u32, [i as u8 + 1; 32]).unwrap();
        let coms = h.commitments.concat();
        verify_hidden_partial_chain(&p, key, &sum, &coms, &h.proof, election, &TRUSTEES[i], i as u32, true).expect("the vector passes the chain's check");
        openings.push(Opening { key_id: i as u32, partial: d.clone(), salts: h.salts.clone() });
        if i == 0 {
            first = Some((key.clone(), coms, h.proof));
        }
    }
    let (key, coms, proof) = first.unwrap();
    let (st, outcome_proof) = prove_outcome(&p, &sum, &openings, election, 1000, 1000, 5000, [3; 32]).unwrap();
    verify_outcome_chain(&p, &sum, &st.to_bytes(), &outcome_proof, election, true).expect("the outcome vector passes the chain's check");
    let w = |name: &str, x: &[u8]| std::fs::write(format!("{out}/{name}"), x).unwrap();
    w("hidden-key.bin", &key);
    w("hidden-sum.bin", &sum);
    w("hidden-commitments.bin", &coms);
    w("hidden-partial-proof.bin", &proof);
    w("hidden-trustee.bin", &TRUSTEES[0]);
    w("hidden-statement.bin", &st.to_bytes());
    w("hidden-outcome-proof.bin", &outcome_proof);
    w("hidden-election.txt", election.to_string().as_bytes());
    println!("wrote hidden-result vector to {out}: partial proof {} B, outcome proof {} B", proof.len(), outcome_proof.len());
}

fn bench() {
    let p = CHAIN_PARAMS;
    println!("| candidates | Partial: prove (s) | verify (s) | proof (KiB) | Outcome: prove (s) | verify (s) | proof (KiB) |");
    println!("|---|---|---|---|---|---|---|");
    for candidates in [2usize, 4] {
        let mut totals = vec![0u128; candidates + 1];
        totals[0] = 400_000;
        totals[1] = 250_000;
        totals[candidates] = 700_000;
        let (shares, sum, partials) = setup(&p, &totals, 7);
        let mut openings = Vec::new();
        let (mut prove_s, mut verify_s, mut size) = (0.0, 0.0, 0);
        for (i, ((secret, key), d)) in shares.iter().zip(&partials).enumerate() {
            let t = Instant::now();
            let h = prove_hidden_partial(&p, secret, key, &sum, d, 1, &TRUSTEES[i], i as u32, [i as u8 + 1; 32]).unwrap();
            prove_s = t.elapsed().as_secs_f64();
            let coms = h.commitments.concat();
            let t = Instant::now();
            verify_hidden_partial_chain(&p, key, &sum, &coms, &h.proof, 1, &TRUSTEES[i], i as u32, false).unwrap();
            verify_s = t.elapsed().as_secs_f64();
            size = h.proof.len();
            openings.push(Opening { key_id: i as u32, partial: d.clone(), salts: h.salts.clone() });
        }
        let t = Instant::now();
        let (st, proof) = prove_outcome(&p, &sum, &openings, 1, 1_000_000, 1_000_000, 5000, [3; 32]).unwrap();
        let oprove = t.elapsed().as_secs_f64();
        let t = Instant::now();
        verify_outcome_chain(&p, &sum, &st.to_bytes(), &proof, 1, false).unwrap();
        let overify = t.elapsed().as_secs_f64();
        println!(
            "| {candidates} | {prove_s:.2} | {verify_s:.2} | {:.0} | {oprove:.2} | {overify:.2} | {:.0} |",
            size as f64 / 1024.0,
            proof.len() as f64 / 1024.0
        );
    }
}
