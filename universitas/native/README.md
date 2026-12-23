# Native ballot-proof verifier

Copies of `crates/pqballot-wasm` and `crates/pqballot-stark` from governrule_contracts (branch
`feat/universitas-platform`). The ballot-proof precompile loads `libpqballot_stark` through JNA and calls
`stark_verify_chain`, the same check that the API's relayer and the tally use (compiled to WebAssembly there), so
every validator gives the same verdict.

Every validator must run the same build: a different verifier is a different consensus rule. Update both
copies together with `universitas/sync-native.sh <path-to-governrule_contracts>` and record the source commit
below.

Build: `cargo build --release --manifest-path universitas/native/pqballot-stark/Cargo.toml --lib`, then
start Besu with `-Djna.library.path=<dir with libpqballot_stark.so>` (the Docker image puts it in
`/opt/besu/native`).

Source commit: see SOURCE_COMMIT.
