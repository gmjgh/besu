//! Writes an anonymous-ballot test vector (dev parameters, no security) and a Poseidon2 compression vector for the
//! Besu precompile tests. Usage: cargo run --release --bin anon-vector -- <out-dir>
use pqballot_stark::anon::{compress, digest_to_bytes, leaf_of, merkle_root, prove_anon, secret_from_seed, verify_anon_chain, Statement};
use pqballot_stark::{crs_seed, DEV_PARAMS};
use pqballot_wasm::{keygen_random_len, keygen_share};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

fn main() {
    let out = std::env::args().nth(1).expect("output directory");
    std::fs::create_dir_all(&out).unwrap();
    let p = DEV_PARAMS;
    let mut rng = StdRng::seed_from_u64(2028);
    let mut r = vec![0u8; keygen_random_len(&p, 3)];
    rng.fill_bytes(&mut r);
    let (_, pk) = keygen_share(&p, &crs_seed(&p), 3, &r); // two candidates and the turnout
    let secrets: Vec<_> = (0..5u8).map(|i| secret_from_seed(&[i + 40; 32])).collect();
    let classes = [vec![leaf_of(&secrets[0]), leaf_of(&secrets[1])], vec![leaf_of(&secrets[2]), leaf_of(&secrets[3]), leaf_of(&secrets[4])]];
    let stmt = Statement { roots: classes.iter().map(|c| merkle_root(c).unwrap()).collect(), weights: vec![250_000, 75_000], candidates: 2, seq: 0 };
    let election = 9u64;
    let b = prove_anon(&p, &pk, Some(1), election, &secrets[3], 1, &classes[1], &stmt, [5u8; 32]).unwrap();
    verify_anon_chain(&p, &pk, &b.ciphertext, &b.proof, election, &b.nullifier, &stmt.to_bytes(), true).expect("the vector passes the chain's check");
    let w = |name: &str, x: &[u8]| std::fs::write(format!("{out}/{name}"), x).unwrap();
    w("anon-public-key.bin", &pk);
    w("anon-ciphertext.bin", &b.ciphertext);
    w("anon-proof.bin", &b.proof);
    w("anon-nullifier.bin", &b.nullifier);
    w("anon-statement.bin", &stmt.to_bytes());
    w("anon-election.txt", election.to_string().as_bytes());
    let (l, rr) = (classes[0][0], classes[0][1]);
    w("poseidon2-input.bin", &[digest_to_bytes(&l), digest_to_bytes(&rr)].concat());
    w("poseidon2-output.bin", &digest_to_bytes(&compress(&l, &rr)));
    println!("wrote anonymous vector to {out}: key {} B, ciphertext {} B, proof {} B", pk.len(), b.ciphertext.len(), b.proof.len());
}
