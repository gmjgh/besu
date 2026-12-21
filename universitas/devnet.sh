#!/usr/bin/env bash
# Four-validator Universitas devnet in Docker.
#   1. Build this fork's image:   ./gradlew distDocker   (tags hyperledger/besu:<version> and :develop)
#   2. Run:                       BESU_IMAGE=hyperledger/besu:develop universitas/devnet.sh
# Without the fork image you can try the upstream image, but the gas-exemption rule is then not enforced.
set -euo pipefail
cd "$(dirname "$0")"
IMAGE="${BESU_IMAGE:-hyperledger/besu:develop}"
OUT=networkFiles

if [[ ! -d "$OUT" ]]; then
  docker run --rm -v "$PWD:/work" -w /work "$IMAGE" operator generate-blockchain-config \
    --config-file=qbftConfigFile.json --to="$OUT" --private-key-file-name=key
fi

mkdir -p nodes
i=0
for dir in "$OUT"/keys/*; do
  i=$((i + 1))
  mkdir -p "nodes/node$i/data"
  cp "$dir/key" "nodes/node$i/data/key"
  cp "$dir/key.pub" "nodes/node$i/data/key.pub"
done
cp "$OUT/genesis.json" nodes/genesis.json

BOOT_PUB=$(sed 's/^0x//' nodes/node1/data/key.pub)
export IMAGE BOOTNODE="enode://${BOOT_PUB}@172.28.0.11:30303"
docker compose -f docker-compose.yml up -d
echo "Universitas devnet: JSON-RPC on http://localhost:8545 (node 1) to :8548 (node 4)"
