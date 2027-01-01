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

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Checks the outcome precompile (hidden results) against the vector made by crates/pqballot-stark
 * ({@code hidden-vector vector}, dev parameters: candidate 0 wins with 400 of 700 points). Runs
 * only where libpqballot_stark is on jna.library.path, as in the universitas CI job.
 */
class UniversitasOutcomePrecompiledContractTest {
  private static byte[] params;
  private static byte[] sum;
  private static byte[] statement;
  private static byte[] proof;
  private static long election;

  private static byte[] read(final String name) throws IOException {
    try (InputStream in =
        UniversitasOutcomePrecompiledContractTest.class.getResourceAsStream(
            "/universitas/" + name)) {
      return in.readAllBytes();
    }
  }

  @BeforeAll
  static void load() throws IOException {
    params = read("params.bin");
    sum = read("hidden-sum.bin");
    statement = read("hidden-statement.bin");
    proof = read("hidden-outcome-proof.bin");
    election =
        Long.parseLong(new String(read("hidden-election.txt"), StandardCharsets.US_ASCII).trim());
  }

  private static Bytes input(
      final long electionId,
      final byte[] encryptedSum,
      final byte[] stmt,
      final byte[] proofBytes) {
    final ByteBuffer b =
        ByteBuffer.allocate(48 + 8 + 8 + encryptedSum.length + stmt.length + proofBytes.length);
    b.put(params).putLong(electionId);
    b.putInt(encryptedSum.length).put(encryptedSum);
    b.putInt(stmt.length).put(stmt);
    b.put(proofBytes);
    return Bytes.wrap(b.array());
  }

  @Test
  void acceptsTheProvenOutcomeAndNoOther() {
    assumeTrue(UniversitasOutcomePrecompiledContract.loadNative(), "native verifier not built");
    assertThat(
            UniversitasOutcomePrecompiledContract.check(
                input(election, sum, statement, proof), true))
        .isNull();
    assertThat(
            UniversitasOutcomePrecompiledContract.check(
                input(election, sum, statement, proof), false))
        .isNotNull();
    // candidate 1 as the winner
    final byte[] lie = statement.clone();
    lie[1] = 1;
    assertThat(UniversitasOutcomePrecompiledContract.check(input(election, sum, lie, proof), true))
        .isNotNull();
    // low turnout
    final byte[] low = statement.clone();
    low[0] = 1;
    low[1] = 0;
    assertThat(UniversitasOutcomePrecompiledContract.check(input(election, sum, low, proof), true))
        .isNotNull();
    assertThat(
            UniversitasOutcomePrecompiledContract.check(
                input(election + 1, sum, statement, proof), true))
        .isNotNull();
    final byte[] brokenProof = proof.clone();
    brokenProof[brokenProof.length / 2] ^= 1;
    assertThat(
            UniversitasOutcomePrecompiledContract.check(
                input(election, sum, statement, brokenProof), true))
        .isNotNull();
  }

  @Test
  void malformedInputIsAnInvalidProofNotACrash() {
    assumeTrue(UniversitasOutcomePrecompiledContract.loadNative(), "native verifier not built");
    assertThat(UniversitasOutcomePrecompiledContract.check(Bytes.EMPTY, true)).isNotNull();
    assertThat(UniversitasOutcomePrecompiledContract.check(Bytes.repeat((byte) 0xff, 300), true))
        .isNotNull();
    assertThat(
            UniversitasOutcomePrecompiledContract.check(
                input(election, sum, statement, new byte[0]), true))
        .isNotNull();
  }
}
