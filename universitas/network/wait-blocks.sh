#!/usr/bin/env bash
# wait-blocks.sh <count> [timeout-seconds]: waits until every node has at least <count> blocks and 3 peers.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
want=$1
for _ in $(seq 1 "${2:-300}"); do
  ok=1
  for p in 8545 8546 8547 8548; do
    b=$("$HERE/rpc.sh" $p eth_blockNumber 2>/dev/null || echo 0x0)
    peers=$("$HERE/rpc.sh" $p net_peerCount 2>/dev/null || echo 0x0)
    [[ $((b)) -ge $want && $((peers)) -ge 3 ]] || ok=0
  done
  [[ $ok == 1 ]] && { echo "all 4 validators past block $want with 3 peers"; exit 0; }
  sleep 1
done
echo "the network did not come up"; exit 1
