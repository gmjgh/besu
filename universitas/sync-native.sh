#!/usr/bin/env bash
# Copies the Rust ballot verifier from a governrule_contracts checkout into universitas/native.
set -euo pipefail
SRC="${1:?path to governrule_contracts}"
DEST="$(cd "$(dirname "$0")" && pwd)/native"
for crate in pqballot-wasm pqballot-stark; do
  rm -rf "${DEST:?}/${crate}"
  cp -r "${SRC}/crates/${crate}" "${DEST}/${crate}"
  rm -rf "${DEST:?}/${crate}/target"
done
git -C "$SRC" rev-parse HEAD > "${DEST}/SOURCE_COMMIT"
echo "synced from $(cat "${DEST}/SOURCE_COMMIT")"
