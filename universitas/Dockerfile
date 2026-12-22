# The fork's Besu image plus the native ballot-proof verifier (libpqballot_stark), which the
# ballot-proof precompile loads through JNA. Built by universitas/devnet.sh.
ARG BESU_IMAGE=hyperledger/besu:develop
FROM rust:1-bookworm AS native
COPY native /src
RUN cargo build --release --locked --lib --manifest-path /src/pqballot-stark/Cargo.toml

FROM ${BESU_IMAGE}
COPY --from=native /src/pqballot-stark/target/release/libpqballot_stark.so /opt/besu/native/
ENV BESU_OPTS="-Djna.library.path=/opt/besu/native"
