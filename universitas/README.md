# Universitas

Universitas is a permissioned, EVM-compatible chain built on this Besu fork for non-repudiable logging of
organisational events (decisions, elections, records). Its native coin is **uCredit**; the coin has no code of its
own and is defined by the genesis file (starting balances) and wallet/explorer metadata (name uCredit, chain ID
72028).

## What this fork changes

**Gas-exemption consensus rule.** With `zeroBaseFee`, every transaction could be free. Universitas instead sets a
network minimum gas price (`gasexemptionmingasprice`, 1 gwei of uCredit in the example) and lets only accounts listed
in the `GasExemptionRegistry` contract (`gasexemptionregistry`) transact below it. The registry is governed by on-chain
votes (see the governrule_contracts repository).

- `config/.../GenesisConfigOptions` and `JsonGenesisConfigOptions`: the two genesis settings.
- `ethereum/core/.../mainnet/GasExemptionPolicy`: reads the registry's storage directly from world state (no EVM call)
  and decides; also checks expiry and the sender's per-block and per-epoch quotas. Quotas count gas limits (known
  before execution, so the verdict does not depend on execution order). The client keeps two counters per exempt
  sender in the registry's own storage, at hashed slots the contract's layout never uses (`keccak256(tag ++ sender)`),
  each holding `(block or epoch number << 128) | used`, so a new block or epoch starts at zero without new slots.
- `MainnetTransactionProcessor`: applies the rule to real transactions (block import and block building), so a validator that includes an underpriced transaction from a non-exempt sender produces an invalid block.
  RPC simulations (`eth_call`, `eth_estimateGas`) are not affected.
- `TransactionPool`: refuses an underpriced transaction from a sender that is not exempt (or is over its quota at
  the chain head) when it arrives, so such transactions cannot fill the pool and crowd out exempt ones.
- `ProtocolScheduleBuilder`/`ProtocolSpecBuilder`: wire the rule into every fork's protocol spec.

The storage layout the client reads is pinned by a test in governrule_contracts (`GasExemptionLayoutTest`) and by
`GasExemptionPolicyTest` here, which share the same expected slot value.

Because the counters are state, they change the state root: every validator must run this client version from the
block where it is enabled. Under parallel transaction processing, free transactions from different senders write
different slots of the one registry account; transactions of one sender already run in nonce order.

**Ballot-proof precompile.** At the address in the genesis key `ballotproofprecompile` (`0xBA11` in the example), a
precompile checks the zero-knowledge STARK proof that an encrypted ballot is valid: one candidate or a blank, small
noise, bound to the election and the voter. The `StarkBallotVerifier` contract in governrule_contracts calls it from
`EncryptedElection.castBallot`, so an invalid ballot is refused by consensus, not only by the relayer.

- `evm/.../precompile/UniversitasBallotProofPrecompiledContract`: parses the input, reads the election's public key
  from the BlobStore contracts named in it (world state, not calldata), and calls `stark_verify_chain` in the native
  library `libpqballot_stark` through JNA. Malformed input is an invalid proof, never an error; results are cached by
  input and key hash, since a validator checks the same ballot when it builds and when it imports a block.
- The native check accepts only the chain's parameter set (n = 4096 over Goldilocks), keys built on its common
  reference string, 1 to 64 candidates and inputs of exactly the right size, and checks the proof's shape before the
  heavy work. So one call is bounded: about 0.15 s with 2 to 8 candidates and about 0.2 s with 64 (one core, the CRS
  matrix A in memory; it is expanded when the node starts). The native decoders never panic or allocate from an
  untrusted length: an earlier version could be made to request 64 GiB and abort the node (found by review). An earlier version took the parameters from the caller, which let anyone make every validator work for
  minutes on one call (found by review).
- Gas: 9,000,000 plus 8 per input byte plus 60,000 per key chunk (which also covers the per-candidate work), about
  60 million gas per second of verification. A proven ballot transaction with 2 candidates uses about 19 million
  gas (the relayer asks for a limit of about 25 million): about 12 million for the precompile, 5 million of
  calldata (EIP-7623's floor is lower and does not apply) and the rest for execution and logs. The example genesis uses a 100 million gas limit: about three ballots
  per 2-second block, roughly 5,000 an hour, with about 0.45 s of verification per block. In the worst case an
  attacker who pays for whole blocks of junk proofs of the right shape makes validators spend about 1.5 s per block;
  a lower gas limit, or a parallel verifier, would give more headroom.
- The relayer must be exempt with a per-block quota above one ballot (the example genesis default is 60 million gas
  per block and 2,000 million per 7,200-block epoch of about 4 hours, so only about 80 proven ballots per epoch;
  give the relayer its own, larger quota for an election).
- The library's ABI version is checked when the node starts; a different version stops the node.
- The precompile is active from genesis: add the key only when creating a chain, never to a running one.
- `universitas/native/`: the Rust verifier, copied from governrule_contracts (`sync-native.sh`, `SOURCE_COMMIT`).
  Every validator must run the same build, because the verifier is part of the consensus rules. A node whose genesis
  enables the precompile refuses to start without the library.
- `universitas/Dockerfile`: the fork's image plus the library, with `BESU_OPTS=-Djna.library.path=/opt/besu/native`.
- Test: `UniversitasBallotProofPrecompiledContractTest`, against a vector made by `ballot-proof-vector`.

**Partial-decryption-proof precompile.** At the address after the ballot-proof precompile (`0xBA12` in the example),
`UniversitasPartialProofPrecompiledContract` checks the STARK proof that a trustee's partial decryption is correct:
`d = c1 S + f` with the key share whose public half was registered for the election, and flooding noise below 2^40.
`EncryptedElection.publishProvenPartialDecryption` calls it through `StarkBallotVerifier.verifyPartial`, so a trustee
cannot publish a partial decryption that changes the result.

- Input: params (48) ++ election id (uint64 BE) ++ trustee (20) ++ set mask (uint32 BE) ++ the key share, the encrypted
  sum and the partial, each with a uint32 BE length ++ proof. It calls `stark_verify_partial_chain` (same library,
  same chain-only checks as ballots).
- Gas: 4,000,000 plus 32 per input byte. One proof part covers two candidates (about 310 KiB, about 0.2 s), so two
  candidates cost about 17 million gas, plus calldata. One per trustee (or per trustee set) per election.
- Test: `UniversitasPartialProofPrecompiledContractTest`, against the partial vector made by `ballot-proof-vector`.

**Dealing-judge precompile.** Two addresses after the ballot-proof precompile (`0xBA13` in the example),
`UniversitasDealingJudgePrecompiledContract` judges a complaint about a dealer of trustees' key shares
(spec section 17 in governrule_contracts). The complainer reveals its 64-byte ML-KEM channel seed; the judge rebuilds
the complainer's keys, checks them against the registered encapsulation key, opens the sealed bundle the dealer posted
and checks every key share in it against its set's registered public share. `TrusteeComplaints` then ends the
election's setup naming the dealer or, when the dealing was right, the complainer.

- Input: params (48) ++ chain id (uint64) ++ contract (20) ++ election id (32) ++ m, k, dealer, recipient (1 byte each)
  ++ seed (64) ++ encapsulation key (1184) ++ sealed bundle (uint32 length and bytes) ++ number of sets (1 byte) ++ per
  set: mask (uint32), public share (uint32 length and bytes), big-endian. It calls `stark_judge_dealing_chain`.
- Output: 32 bytes, 1 when the dealer is at fault, 2 when the complainer is, 0 when the complaint cannot be judged.
- Gas: 8,000,000 + 32 per input byte. About 0.2 s for two sets of two candidates at n = 4096, 0.3 s for two sets of
  eight; a complaint about six sets of eight candidates comes to about 90 million gas with its calldata.
- Test: `UniversitasDealingJudgePrecompiledContractTest`, against the vectors made by `complaint-vector`, on which the
  TypeScript judge gives the same verdicts.

## Build

Needs JDK 25.

```bash
./gradlew :ethereum:core:test --tests '*GasExemptionPolicyTest'
./gradlew installDist
```

## Start a 4-validator devnet with Docker

```bash
./gradlew distDocker
BESU_IMAGE=hyperledger/besu:develop universitas/devnet.sh
```

Then deploy the contracts from governrule_contracts with `--rpc-url http://localhost:8545`.

## Start a 4-validator devnet by hand

```bash
build/install/besu/bin/besu operator generate-blockchain-config \
  --config-file=universitas/qbftConfigFile.json --to=universitas/networkFiles --private-key-file-name=key
```

Copy `universitas/networkFiles/genesis.json` and one key per node, then start each node with QBFT, for example:

```bash
besu --data-path=node1 --genesis-file=genesis.json --rpc-http-enabled --rpc-http-api=ETH,NET,WEB3,TXPOOL \
  --rpc-http-host=127.0.0.1 --host-allowlist=localhost,127.0.0.1 --min-gas-price=0 --tx-pool-enable-balance-check=false \
  --tx-pool-max-tx-bytes=4194304
```

Keep the QBFT API off public interfaces: whoever can call `qbft_proposeValidatorVote` on enough validators changes
the validator set. Enable it only on a node-local interface when an operator needs it.

`--min-gas-price=0` on every node lets exempt zero-price transactions into the pool; the consensus rule above still
rejects everyone else's.

`--tx-pool-max-tx-bytes=4194304` is needed too: Besu's default of 128 KiB refuses every proven ballot (about 330 KiB
with two candidates) and every proven partial decryption, so without it the proof precompiles are never reached.

**Measured on four validators** (`universitas/network`, the `universitas-network` workflow, one GitHub runner, so the
network delay is that of one machine; details in governrule_contracts, docs/network-benchmark.md): 1,000 free relayed
votes in 8 blocks, at most 187 a block (the relayer's 60,000,000 gas block quota at 320,000 gas each); a proven ballot
at n = 4096 about 19.8 million gas and 5 s from relaying to inclusion; blocks every 2.0 s on average. With one validator
stopped the network made 9 blocks in 30 s instead of 15; with two it stopped, and it resumed 72 s after both restarted.

The genesis file predeploys `GasExemptionRegistry` at `0x0000000000000000000000000000000000e7e000` with defaults of
60,000,000 gas per block, 2,000,000,000 per epoch and a 7,200-block epoch. This is the only registry the client
reads: governrule_contracts' deploy script uses it on chain 72028 (run it with the registry's owner key, then hand
ownership to governance). Its owner and the funded account use anvil's
well-known development key and are for a devnet only; replace both before any real deployment.

## Open questions

- Initial uCredit supply and who holds it.
- Validator rewards (`blockreward` / `miningbeneficiary` in the QBFT options), if any.
- Moving to contract-based validator selection (`ValidatorRegistry`) through a QBFT transition.
