#!/usr/bin/env bash
# Four Universitas validators on this machine, as plain processes (no Docker), for the network benchmark.
#   BESU=build/install/besu/bin/besu NATIVE_DIR=<dir with libpqballot_stark.so> universitas/network/start.sh <work-dir>
# Node i listens for peers on 30302+i and for JSON-RPC on 8544+i (node 1: 8545). DEVNET ONLY: the genesis funds
# anvil's public development key.
set -euo pipefail
WORK="${1:?work directory}"
BESU="${BESU:-build/install/besu/bin/besu}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$WORK"
export BESU_OPTS="-Djna.library.path=${NATIVE_DIR:?set NATIVE_DIR}"
export LD_LIBRARY_PATH="$NATIVE_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

"$BESU" operator generate-blockchain-config --config-file="$HERE/qbftConfigFile.json" --to="$WORK/net" \
  --private-key-file-name=key >/dev/null
i=0
for dir in "$WORK"/net/keys/*; do
  i=$((i + 1))
  mkdir -p "$WORK/node$i"
  cp "$dir/key" "$dir/key.pub" "$WORK/node$i/"
done
BOOT="enode://$(sed 's/^0x//' "$WORK/node1/key.pub")@127.0.0.1:30303"

start_node() {
  local n=$1
  local extra=()
  [[ $n -gt 1 ]] && extra+=(--bootnodes="$BOOT")
  "$BESU" --data-path="$WORK/node$n" --node-private-key-file="$WORK/node$n/key" --genesis-file="$WORK/net/genesis.json" \
    --p2p-host=127.0.0.1 --p2p-port=$((30302 + n)) \
    --rpc-http-enabled --rpc-http-host=127.0.0.1 --rpc-http-port=$((8544 + n)) --rpc-http-api=ETH,NET,WEB3,TXPOOL,QBFT \
    --host-allowlist=localhost,127.0.0.1 --min-gas-price=0 --tx-pool-enable-balance-check=false \
    --tx-pool-max-future-by-sender=2000 --tx-pool-max-tx-bytes=4194304 --rpc-http-max-active-connections=400 "${extra[@]}" \
    >"$WORK/node$n.log" 2>&1 &
  echo $! >"$WORK/node$n.pid"
}
for n in 1 2 3 4; do start_node "$n"; done
for _ in $(seq 1 120); do
  curl -sf -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' \
    http://127.0.0.1:8545 >/dev/null 2>&1 && break
  sleep 2
done
declare -f start_node >"$WORK/start_node.sh"
{ echo "BOOT='$BOOT'"; echo "WORK='$WORK'"; echo "BESU='$BESU'"; } >>"$WORK/start_node.sh"
echo "started 4 validators in $WORK"
