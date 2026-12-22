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
  and decides; also checks expiry and that the transaction's gas limit fits the sender's per-block quota.
- `MainnetTransactionProcessor`: applies the rule to real transactions (block import, block building, transaction
  pool), so a validator that includes an underpriced transaction from a non-exempt sender produces an invalid block.
  RPC simulations (`eth_call`, `eth_estimateGas`) are not affected.
- `ProtocolScheduleBuilder`/`ProtocolSpecBuilder`: wire the rule into every fork's protocol spec.

The storage layout the client reads is pinned by a test in governrule_contracts (`GasExemptionLayoutTest`) and by
`GasExemptionPolicyTest` here, which share the same expected slot value.

Not done yet: accumulated per-block and per-epoch quotas, and rejecting non-exempt zero-price transactions on entry to
the transaction pool (today they are dropped when a block is built).

**Ballot-proof precompile.** At the address in the genesis key `ballotproofprecompile` (`0xBA11` in the example), a
precompile checks the zero-knowledge STARK proof that an encrypted ballot is valid: one candidate or a blank, small
noise, bound to the election and the voter. The `StarkBallotVerifier` contract in governrule_contracts calls it from
`EncryptedElection.castBallot`, so an invalid ballot is refused by consensus, not only by the relayer.

- `evm/.../precompile/UniversitasBallotProofPrecompiledContract`: parses the input and calls `stark_verify` in the
  native library `libpqballot_stark` through JNA; malformed input is an invalid proof, never an error; results are
  cached by input hash, since a validator checks the same ballot when it builds and when it imports a block.
- Gas: 3,000,000 plus 4 per input byte. A proof takes about 0.5 s to check at n = 4096, so with a 30M gas limit and
  2-second blocks at most about five ballots fit in a block (about 9,000 ballots an hour).
- `universitas/native/`: the Rust verifier, copied from governrule_contracts (`sync-native.sh`, `SOURCE_COMMIT`).
  Every validator must run the same build, because the verifier is part of the consensus rules. A node whose genesis
  enables the precompile refuses to start without the library.
- `universitas/Dockerfile`: the fork's image plus the library, with `BESU_OPTS=-Djna.library.path=/opt/besu/native`.
- Test: `UniversitasBallotProofPrecompiledContractTest`, against a vector made by `ballot-proof-vector`.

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
besu --data-path=node1 --genesis-file=genesis.json --rpc-http-enabled --rpc-http-api=ETH,NET,QBFT,WEB3,TXPOOL \
  --host-allowlist="*" --rpc-http-cors-origins="all" --min-gas-price=0 --tx-pool-enable-balance-check=false
```

`--min-gas-price=0` on every node lets exempt zero-price transactions into the pool; the consensus rule above still
rejects everyone else's.

The genesis file predeploys `GasExemptionRegistry` at `0x0000000000000000000000000000000000e7e000` with defaults of
5,000,000 gas per block, 50,000,000 per epoch and a 7,200-block epoch. Its owner and the funded account use anvil's
well-known development key and are for a devnet only; replace both before any real deployment.

## Open questions

- Initial uCredit supply and who holds it.
- Validator rewards (`blockreward` / `miningbeneficiary` in the QBFT options), if any.
- Moving to contract-based validator selection (`ValidatorRegistry`) through a QBFT transition.
