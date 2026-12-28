#!/usr/bin/env bash
# faults.sh <work-dir> <out.json>: QBFT with 4 validators tolerates one fault (f = 1 of n = 3f + 1).
#  1. stop validator 4: blocks go on;  2. stop validator 3 as well: blocks stop (2 of 4 is no quorum);
#  3. start both again: blocks resume. Records the blocks made and how long recovery took.
set -euo pipefail
WORK=$1
OUT=$2
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$WORK/start_node.sh"
export BESU_OPTS="-Djna.library.path=${NATIVE_DIR:?set NATIVE_DIR}" LD_LIBRARY_PATH="$NATIVE_DIR"
height() { echo $(( $("$HERE/rpc.sh" 8545 eth_blockNumber) )); }
stop() { kill "$(cat "$WORK/node$1.pid")"; sleep 3; }
watch_for() { local a b; a=$(height); sleep "$1"; b=$(height); echo $((b - a)); }

stop 4
one_down=$(watch_for 30)
stop 3
two_down=$(watch_for 30)
t0=$(date +%s)
before=$(height)
start_node 3
start_node 4
recovered=""
for _ in $(seq 1 300); do
  if [[ $(height) -gt $((before + 2)) ]]; then recovered=$(( $(date +%s) - t0 )); break; fi
  sleep 1
done
jq -n --argjson one "$one_down" --argjson two "$two_down" --arg rec "${recovered:-null}" \
  '{blocksIn30sWithOneValidatorDown: $one, blocksIn30sWithTwoDown: $two, secondsToResumeAfterRestart: ($rec | tonumber? // null)}' >"$OUT"
cat "$OUT"
# the figures are the result; a network that does not recover in 5 minutes is a finding, not a failed job
