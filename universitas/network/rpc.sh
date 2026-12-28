#!/usr/bin/env bash
# rpc.sh <port> <method> [params-json]: one JSON-RPC call, prints the result.
curl -sf -X POST -H 'content-type: application/json' \
  --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":${3:-[]}}" "http://127.0.0.1:$1" | jq -r .result
