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
 * Checks the committed-partial precompile (hidden results) against the vector made by
 * crates/pqballot-stark ({@code hidden-vector vector}, dev parameters, trustee 0 of 2). Runs only
 * where libpqballot_stark is on jna.library.path, as in the universitas CI job.
 */
class UniversitasHiddenPartialPrecompiledContractTest {
  private static byte[] params;
  private static byte[] key;
  private static byte[] sum;
  private static byte[] coms;
  private static byte[] proof;
  private static byte[] trustee;
  private static long election;

  private static byte[] read(final String name) throws IOException {
    try (InputStream in =
        UniversitasHiddenPartialPrecompiledContractTest.class.getResourceAsStream(
            "/universitas/" + name)) {
      return in.readAllBytes();
    }
  }

  @BeforeAll
  static void load() throws IOException {
    params = read("params.bin");
    key = read("hidden-key.bin");
    sum = read("hidden-sum.bin");
    coms = read("hidden-commitments.bin");
    proof = read("hidden-partial-proof.bin");
    trustee = read("hidden-trustee.bin");
    election =
        Long.parseLong(new String(read("hidden-election.txt"), StandardCharsets.US_ASCII).trim());
  }

  private static Bytes input(
      final long electionId,
      final byte[] who,
      final int keyId,
      final byte[] keyShare,
      final byte[] encryptedSum,
      final byte[] commitments,
      final byte[] proofBytes) {
    final ByteBuffer b =
        ByteBuffer.allocate(
            48
                + 8
                + 20
                + 4
                + 12
                + keyShare.length
                + encryptedSum.length
                + commitments.length
                + proofBytes.length);
    b.put(params).putLong(electionId).put(who).putInt(keyId);
    b.putInt(keyShare.length).put(keyShare);
    b.putInt(encryptedSum.length).put(encryptedSum);
    b.putInt(commitments.length).put(commitments);
    b.put(proofBytes);
    return Bytes.wrap(b.array());
  }

  private static Bytes good() {
    return input(election, trustee, 0, key, sum, coms, proof);
  }

  @Test
  void acceptsTheValidProofAndRejectsChangedInputs() {
    assumeTrue(
        UniversitasHiddenPartialPrecompiledContract.loadNative(), "native verifier not built");
    assertThat(UniversitasHiddenPartialPrecompiledContract.check(good(), true)).isNull();
    assertThat(UniversitasHiddenPartialPrecompiledContract.check(good(), false)).isNotNull();
    final byte[] otherTrustee = trustee.clone();
    otherTrustee[0] ^= 1;
    assertThat(
            UniversitasHiddenPartialPrecompiledContract.check(
                input(election, otherTrustee, 0, key, sum, coms, proof), true))
        .isNotNull();
    assertThat(
            UniversitasHiddenPartialPrecompiledContract.check(
                input(election + 1, trustee, 0, key, sum, coms, proof), true))
        .isNotNull();
    assertThat(
            UniversitasHiddenPartialPrecompiledContract.check(
                input(election, trustee, 1, key, sum, coms, proof), true))
        .isNotNull();
    final byte[] otherComs = coms.clone();
    otherComs[3] ^= 1;
    assertThat(
            UniversitasHiddenPartialPrecompiledContract.check(
                input(election, trustee, 0, key, sum, otherComs, proof), true))
        .isNotNull();
    final byte[] brokenProof = proof.clone();
    brokenProof[brokenProof.length / 2] ^= 1;
    assertThat(
            UniversitasHiddenPartialPrecompiledContract.check(
                input(election, trustee, 0, key, sum, coms, brokenProof), true))
        .isNotNull();
  }

  @Test
  void malformedInputIsAnInvalidProofNotACrash() {
    assumeTrue(
        UniversitasHiddenPartialPrecompiledContract.loadNative(), "native verifier not built");
    assertThat(UniversitasHiddenPartialPrecompiledContract.check(Bytes.EMPTY, true)).isNotNull();
    assertThat(
            UniversitasHiddenPartialPrecompiledContract.check(Bytes.repeat((byte) 0xff, 300), true))
        .isNotNull();
    final Bytes g = good();
    assertThat(UniversitasHiddenPartialPrecompiledContract.check(g.slice(0, g.size() / 2), true))
        .isNotNull();
  }

  @Test
  void gasCoversTheFixedCostAndTheInput() {
    assumeTrue(
        UniversitasHiddenPartialPrecompiledContract.loadNative(), "native verifier not built");
    final UniversitasHiddenPartialPrecompiledContract c =
        new UniversitasHiddenPartialPrecompiledContract(new PragueGasCalculator(), true);
    final Bytes in = good();
    assertThat(c.gasRequirement(in))
        .isEqualTo(
            UniversitasHiddenPartialPrecompiledContract.BASE_GAS
                + UniversitasHiddenPartialPrecompiledContract.GAS_PER_BYTE * in.size());
  }
}
