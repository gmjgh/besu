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
 * Checks the partial-decryption-proof precompile against the vector made by crates/pqballot-stark
 * ({@code ballot-proof-vector}, dev parameters, the key share of the ballot vector, set 0b101).
 * Runs only where libpqballot_stark is on jna.library.path, as in the universitas CI job.
 */
class UniversitasPartialProofPrecompiledContractTest {
  private static byte[] params;
  private static byte[] key;
  private static byte[] sum;
  private static byte[] share;
  private static byte[] proof;
  private static byte[] trustee;
  private static long election;
  private static int mask;

  private static byte[] read(final String name) throws IOException {
    try (InputStream in =
        UniversitasPartialProofPrecompiledContractTest.class.getResourceAsStream(
            "/universitas/" + name)) {
      return in.readAllBytes();
    }
  }

  private static String text(final String name) throws IOException {
    return new String(read(name), StandardCharsets.US_ASCII).trim();
  }

  @BeforeAll
  static void load() throws IOException {
    params = read("params.bin");
    key = read("public-key.bin");
    sum = read("partial-sum.bin");
    share = read("partial-share.bin");
    proof = read("partial-proof.bin");
    trustee = read("partial-trustee.bin");
    election = Long.parseLong(text("election.txt"));
    mask = Integer.parseInt(text("partial-mask.txt"));
  }

  private static Bytes input(
      final long electionId,
      final byte[] who,
      final int setMask,
      final byte[] keyShare,
      final byte[] encryptedSum,
      final byte[] partial,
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
                + partial.length
                + proofBytes.length);
    b.put(params).putLong(electionId).put(who).putInt(setMask);
    b.putInt(keyShare.length).put(keyShare);
    b.putInt(encryptedSum.length).put(encryptedSum);
    b.putInt(partial.length).put(partial);
    b.put(proofBytes);
    return Bytes.wrap(b.array());
  }

  private static Bytes good() {
    return input(election, trustee, mask, key, sum, share, proof);
  }

  @Test
  void acceptsTheValidProofAndRejectsChangedInputs() {
    assumeTrue(
        UniversitasPartialProofPrecompiledContract.loadNative(), "native verifier not built");
    assertThat(UniversitasPartialProofPrecompiledContract.check(good(), true)).isNull();
    final byte[] otherTrustee = trustee.clone();
    otherTrustee[0] ^= 1;
    assertThat(
            UniversitasPartialProofPrecompiledContract.check(
                input(election, otherTrustee, mask, key, sum, share, proof), true))
        .isNotNull();
    assertThat(
            UniversitasPartialProofPrecompiledContract.check(
                input(election + 1, trustee, mask, key, sum, share, proof), true))
        .isNotNull();
    assertThat(
            UniversitasPartialProofPrecompiledContract.check(
                input(election, trustee, mask ^ 0b111, key, sum, share, proof), true))
        .isNotNull();
    final byte[] movedShare = share.clone();
    movedShare[movedShare.length - 1] ^= 1;
    assertThat(
            UniversitasPartialProofPrecompiledContract.check(
                input(election, trustee, mask, key, sum, movedShare, proof), true))
        .isNotNull();
    final byte[] otherSum = sum.clone();
    otherSum[100] ^= 1;
    assertThat(
            UniversitasPartialProofPrecompiledContract.check(
                input(election, trustee, mask, key, otherSum, share, proof), true))
        .isNotNull();
    final byte[] brokenProof = proof.clone();
    brokenProof[brokenProof.length / 2] ^= 1;
    assertThat(
            UniversitasPartialProofPrecompiledContract.check(
                input(election, trustee, mask, key, sum, share, brokenProof), true))
        .isNotNull();
  }

  @Test
  void refusesTheInsecureTestParametersUnlessAllowed() {
    assumeTrue(
        UniversitasPartialProofPrecompiledContract.loadNative(), "native verifier not built");
    assertThat(UniversitasPartialProofPrecompiledContract.check(good(), false)).isNotNull();
  }

  @Test
  void malformedInputIsAnInvalidProofNotACrash() {
    assumeTrue(
        UniversitasPartialProofPrecompiledContract.loadNative(), "native verifier not built");
    assertThat(UniversitasPartialProofPrecompiledContract.check(Bytes.EMPTY, true)).isNotNull();
    assertThat(
            UniversitasPartialProofPrecompiledContract.check(Bytes.repeat((byte) 0xff, 300), true))
        .isNotNull();
    final Bytes g = good();
    assertThat(UniversitasPartialProofPrecompiledContract.check(g.slice(0, g.size() / 2), true))
        .isNotNull();
    assertThat(
            UniversitasPartialProofPrecompiledContract.check(
                input(election, trustee, mask, key, sum, share, new byte[0]), true))
        .isNotNull();
  }

  @Test
  void gasCoversTheFixedCostAndTheInput() {
    assumeTrue(
        UniversitasPartialProofPrecompiledContract.loadNative(), "native verifier not built");
    final UniversitasPartialProofPrecompiledContract c =
        new UniversitasPartialProofPrecompiledContract(new PragueGasCalculator(), true);
    final Bytes in = good();
    assertThat(c.gasRequirement(in))
        .isEqualTo(
            UniversitasPartialProofPrecompiledContract.BASE_GAS
                + UniversitasPartialProofPrecompiledContract.GAS_PER_BYTE * in.size());
  }
}
