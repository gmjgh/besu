#!/usr/bin/env python3
"""blocks.py <rpc> <out.json>: block intervals and gas use over the chain so far (for the thesis's figures)."""
import json, sys, urllib.request

rpc, out = sys.argv[1], sys.argv[2]
def call(method, params):
    req = urllib.request.Request(rpc, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(), {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(req))["result"]
head = int(call("eth_blockNumber", []), 16)
blocks = [call("eth_getBlockByNumber", [hex(n), False]) for n in range(1, head + 1)]
ts = [int(b["timestamp"], 16) for b in blocks]
gaps = [b - a for a, b in zip(ts, ts[1:])]
busy = [b for b in blocks if b["transactions"]]
res = {
    "blocks": head,
    "meanIntervalSeconds": sum(gaps) / max(1, len(gaps)),
    "maxIntervalSeconds": max(gaps or [0]),
    "intervalsOver2s": sum(1 for g in gaps if g > 2),
    "blocksWithTransactions": len(busy),
    "maxGasUsedInABlock": max((int(b["gasUsed"], 16) for b in blocks), default=0),
    "maxTransactionsInABlock": max((len(b["transactions"]) for b in blocks), default=0),
}
json.dump(res, open(out, "w"), indent=2)
print(json.dumps(res, indent=2))
