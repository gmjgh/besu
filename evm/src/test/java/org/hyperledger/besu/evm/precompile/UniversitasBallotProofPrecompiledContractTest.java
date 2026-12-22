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

import org.hyperledger.besu.evm.gascalculator.PragueGasCalculator;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Checks the precompile against a vector made by crates/pqballot-stark ({@code ballot-proof-vector}, dev
 * parameters). Runs only where libpqballot_stark is on jna.library.path, as in the universitas CI job.
 */
class UniversitasBallotProofPrecompiledContractTest {
  private static byte[] params;
  private static byte[] publicKey;
  private static byte[] ciphertext;
  private static byte[] proof;
  private static byte[] voter;
  private static long election;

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
  }

  private static Bytes input(
      final long electionId, final byte[] voterBytes, final byte[] ct, final byte[] proofBytes) {
    final ByteBuffer b =
        ByteBuffer.allocate(
            48 + 8 + 20 + 4 + publicKey.length + 4 + ct.length + proofBytes.length);
    b.put(params).putLong(electionId).put(voterBytes);
    b.putInt(publicKey.length).put(publicKey).putInt(ct.length).put(ct).put(proofBytes);
    return Bytes.wrap(b.array());
  }

  @Test
  void acceptsTheValidProofAndRejectsChangedInputs() {
    assumeTrue(UniversitasBallotProofPrecompiledContract.loadNative(), "native verifier not built");
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                input(election, voter, ciphertext, proof)))
        .isTrue();

    final byte[] otherVoter = voter.clone();
    otherVoter[0] ^= 1;
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                input(election, otherVoter, ciphertext, proof)))
        .isFalse();
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                input(election + 1, voter, ciphertext, proof)))
        .isFalse();
    final byte[] otherCiphertext = ciphertext.clone();
    otherCiphertext[10] ^= 1;
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                input(election, voter, otherCiphertext, proof)))
        .isFalse();
    final byte[] brokenProof = proof.clone();
    brokenProof[brokenProof.length / 2] ^= 1;
    assertThat(
            UniversitasBallotProofPrecompiledContract.verify(
                input(election, voter, ciphertext, brokenProof)))
        .isFalse();
  }

  @Test
  void malformedInputIsAnInvalidProofNotACrash() {
    assumeTrue(UniversitasBallotProofPrecompiledContract.loadNative(), "native verifier not built");
    assertThat(UniversitasBallotProofPrecompiledContract.verify(Bytes.EMPTY)).isFalse();
    assertThat(UniversitasBallotProofPrecompiledContract.verify(Bytes.repeat((byte) 0xff, 200)))
        .isFalse();
    final Bytes good = input(election, voter, ciphertext, proof);
    assertThat(UniversitasBallotProofPrecompiledContract.verify(good.slice(0, good.size() / 2)))
        .isFalse();
    final byte[] shortKey = new byte[] {1, 2, 3};
    final ByteBuffer b = ByteBuffer.allocate(48 + 8 + 20 + 4 + 3 + 4 + 2 + 5);
    b.put(params).putLong(election).put(voter).putInt(3).put(shortKey).putInt(2).put(new byte[2]);
    b.put(new byte[5]);
    assertThat(UniversitasBallotProofPrecompiledContract.verify(Bytes.wrap(b.array()))).isFalse();
  }

  @Test
  void gasGrowsWithTheInput() {
    assumeTrue(UniversitasBallotProofPrecompiledContract.loadNative(), "native verifier not built");
    final UniversitasBallotProofPrecompiledContract c =
        new UniversitasBallotProofPrecompiledContract(new PragueGasCalculator());
    final Bytes in = input(election, voter, ciphertext, proof);
    assertThat(c.gasRequirement(in))
        .isEqualTo(
            UniversitasBallotProofPrecompiledContract.BASE_GAS
                + UniversitasBallotProofPrecompiledContract.GAS_PER_BYTE * in.size());
  }
}
