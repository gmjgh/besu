//! Writes the dealer-complaint vectors (dev parameters, no security): the precompile's input after the parameter
//! block, and the expected verdict (1 dealer, 2 complainer).
//! Usage: cargo run --release --bin complaint-vector -- <out-dir>
use pqballot_stark::complaint::{judge_chain, testing::vectors};
use pqballot_stark::DEV_PARAMS;

fn main() {
    let out = std::env::args().nth(1).expect("output directory");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(format!("{out}/params.bin"), DEV_PARAMS.to_bytes()).unwrap();
    for (name, input, want) in vectors() {
        assert_eq!(judge_chain(&DEV_PARAMS, &input, true), Ok(want), "{name}");
        std::fs::write(format!("{out}/{name}.bin"), &input).unwrap();
        std::fs::write(format!("{out}/{name}.txt"), want.to_string()).unwrap();
        println!("{name}: {} B, verdict {want}", input.len());
    }
}
