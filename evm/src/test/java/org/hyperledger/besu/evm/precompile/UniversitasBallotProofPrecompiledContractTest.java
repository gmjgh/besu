/*
 * Copyright contributors to Besu.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.evm.precompile;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.evm.gascalculator.PragueGasCalculator;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Checks the precompile against a vector made by crates/pqballot-stark ({@code
 * ballot-proof-vector}, dev parameters and a CRS key). Runs only where libpqballot_stark is on
 * jna.library.path, as in the universitas CI job.
 */
class UniversitasBallotProofPrecompiledContractTest {
  private static byte[] params;
  private static byte[] publicKey;
  private static byte[] ciphertext;
  private static byte[] proof;
  private static byte[] voter;
  private static long election;

  /** The key split into two BlobStore chunks at made-up addresses. */
  private static final Address CHUNK_A =
      Address.fromHexString("0x00000000000000000000000000000000000c0001");

  private static final Address CHUNK_B =
      Address.fromHexString("0x00000000000000000000000000000000000c0002");
  private static final Map<Address, Bytes> STATE = new HashMap<>();

  private static Bytes code(final Address address) {
    return STATE.getOrDefault(address, Bytes.EMPTY);
  }

  private static byte[] read(final String name) throws IOException {
    try (InputStream in =
        UniversitasBallotProofPrecompiledContractTest.class.getResourceAsStream(
            "/universitas/" + name)) {
      return in.readAllBytes();
    }
  }

  @BeforeAll
  static void load() throws IOException {
    params = read("params.bin");
    publicKey = read("public-key.bin");
    ciphertext = read("ciphertext.bin");
    proof = read("proof.bin");
    voter = read("voter.bin");
    election = Long.parseLong(new String(read("election.txt"), StandardCharsets.US_ASCII).trim());
    final int half = publicKey.length / 2;
    STATE.put(CHUNK_A, Bytes.concatenate(Bytes.of(0), Bytes.wrap(publicKey).slice(0, half)));
    STATE.put(CHUNK_B, Bytes.concatenate(Bytes.of(0), Bytes.wrap(publicKey).slice(half)));
  }

  private static Bytes input(
      final long electionId,
      final byte[] voterBytes,
      final Address[] chunks,
      final byte[] ct,
      final byte[] proofBytes) {
    final ByteBuffer b =
        ByteBuffer.allocate(
            48 + 8 + 20 + 1 + 20 * chunks.length + 4 + ct.length + proofBytes.length);
    b.put(params).putLong(electionId).put(voterBytes).put((byte) chunks.length);
    for (final Address a : chunks) {
      b.put(a.getBytes().toArrayUnsafe());
    }
    b.putInt(ct.length).put(ct).put(proofBytes);
    return Bytes.wrap(b.array());
  }

  private static Bytes good() {
    return input(election, voter, new Address[] {CHUNK_A, CHUNK_B}, ciphertext, proof);
  }

  @Test
  void acceptsTheValidProofAndRejectsChangedInputs() {
    assumeTrue(UniversitasBallotProofPrecompiledContract.loadNative(), "native verifier not built");
    assertThat(params).hasSize(48);
    assertThat(publicKey).hasSize(1076);
    assertThat(ciphertext).hasSize(544);
    assertThat(proof).hasSize(281913);
    assertThat(election).isEqualTo(7L);
    assertThat(
            UniversitasBallotProofPrecompiledContract.check(
                good(), UniversitasBallotProofPrecompiledContractTest::code, true))
        .isNull();

    final byte[] otherVoter = voter.clone();
    otherVoter[0] ^= 1;
    final Address[] key = {CHUNK_A, CHUNK_B};
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                input(election, otherVoter, key, ciphertext, proof),
                UniversitasBallotProofPrecompiledContractTest::code,
                true))
        .isFalse();
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                input(election + 1, voter, key, ciphertext, proof),
                UniversitasBallotProofPrecompiledContractTest::code,
                true))
        .isFalse();
    final byte[] otherCiphertext = ciphertext.clone();
    otherCiphertext[100] ^= 1;
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                input(election, voter, key, otherCiphertext, proof),
                UniversitasBallotProofPrecompiledContractTest::code,
                true))
        .isFalse();
    final byte[] brokenProof = proof.clone();
    brokenProof[brokenProof.length / 2] ^= 1;
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                input(election, voter, key, ciphertext, brokenProof),
                UniversitasBallotProofPrecompiledContractTest::code,
                true))
        .isFalse();
    // chunks in the wrong order give another key
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                input(election, voter, new Address[] {CHUNK_B, CHUNK_A}, ciphertext, proof),
                UniversitasBallotProofPrecompiledContractTest::code,
                true))
        .isFalse();
  }

  @Test
  void refusesTheInsecureTestParametersUnlessAllowed() {
    assumeTrue(UniversitasBallotProofPrecompiledContract.loadNative(), "native verifier not built");
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                good(), UniversitasBallotProofPrecompiledContractTest::code, false))
        .isFalse();
  }

  @Test
  void malformedInputIsAnInvalidProofNotACrash() {
    assumeTrue(UniversitasBallotProofPrecompiledContract.loadNative(), "native verifier not built");
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                Bytes.EMPTY, UniversitasBallotProofPrecompiledContractTest::code, true))
        .isFalse();
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                Bytes.repeat((byte) 0xff, 200),
                UniversitasBallotProofPrecompiledContractTest::code,
                true))
        .isFalse();
    final Bytes g = good();
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                g.slice(0, g.size() / 2),
                UniversitasBallotProofPrecompiledContractTest::code,
                true))
        .isFalse();
    // a chunk address with no code
    final Address empty = Address.fromHexString("0x00000000000000000000000000000000000c0003");
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                input(election, voter, new Address[] {CHUNK_A, empty}, ciphertext, proof),
                UniversitasBallotProofPrecompiledContractTest::code,
                true))
        .isFalse();
  }

  @Test
  void gasCoversTheFixedCostTheInputAndTheChunks() {
    assumeTrue(UniversitasBallotProofPrecompiledContract.loadNative(), "native verifier not built");
    final UniversitasBallotProofPrecompiledContract c =
        new UniversitasBallotProofPrecompiledContract(new PragueGasCalculator(), true);
    final Bytes in = good();
    assertThat(c.gasRequirement(in))
        .isEqualTo(
            UniversitasBallotProofPrecompiledContract.BASE_GAS
                + UniversitasBallotProofPrecompiledContract.GAS_PER_BYTE * in.size()
                + UniversitasBallotProofPrecompiledContract.GAS_PER_CHUNK * 2);
  }
}
