//! Prints Poseidon2 constants and test vectors as JSON, for the Solidity implementation and its tests.
//! Usage: cargo run --release --bin poseidon2-vectors
use p3_field::PrimeField64;
use p3_goldilocks::{GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL, GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL, GOLDILOCKS_POSEIDON2_RC_8_INTERNAL, MATRIX_DIAG_8_GOLDILOCKS};
use pqballot_stark::anon::{compress, digest_to_bytes, leaf_of, merkle_root, nullifier_of, permute, secret_from_seed, zero_hashes};
use pqballot_stark::Val;

fn h(b: &[u8]) -> String {
    format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

fn main() {
    let v = |x: &Val| format!("\"0x{:016x}\"", x.as_canonical_u64());
    let list = |xs: &[Val]| format!("[{}]", xs.iter().map(v).collect::<Vec<_>>().join(","));
    let init: Vec<String> = GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL.iter().map(|r| list(r)).collect();
    let fin: Vec<String> = GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL.iter().map(|r| list(r)).collect();
    let input: [Val; 8] = std::array::from_fn(|i| Val::new(i as u64 + 1));
    let out = permute(input);
    let a = leaf_of(&secret_from_seed(&[1; 32]));
    let b = leaf_of(&secret_from_seed(&[2; 32]));
    let leaves: Vec<_> = (0..5u8).map(|i| leaf_of(&secret_from_seed(&[i + 10; 32]))).collect();
    let roots: Vec<String> = (0..=5).map(|k| format!("\"{}\"", h(&digest_to_bytes(&merkle_root(&leaves[..k]).unwrap())))).collect();
    println!("{{");
    println!("\"rcInitial\": [{}],", init.join(","));
    println!("\"rcFinal\": [{}],", fin.join(","));
    println!("\"rcInternal\": {},", list(&GOLDILOCKS_POSEIDON2_RC_8_INTERNAL));
    println!("\"diag\": {},", list(&MATRIX_DIAG_8_GOLDILOCKS));
    println!("\"permIn\": {},", list(&input));
    println!("\"permOut\": {},", list(&out));
    println!("\"left\": \"{}\", \"right\": \"{}\", \"compressed\": \"{}\",", h(&digest_to_bytes(&a)), h(&digest_to_bytes(&b)), h(&digest_to_bytes(&compress(&a, &b))));
    println!("\"zeros\": [{}],", zero_hashes().iter().map(|z| format!("\"{}\"", h(&digest_to_bytes(z)))).collect::<Vec<_>>().join(","));
    println!("\"leaves\": [{}],", leaves.iter().map(|l| format!("\"{}\"", h(&digest_to_bytes(l)))).collect::<Vec<_>>().join(","));
    println!("\"roots\": [{}],", roots.join(","));
    println!("\"nullifier\": \"{}\"", h(&digest_to_bytes(&nullifier_of(&secret_from_seed(&[1; 32]), 7))));
    println!("}}");
}
