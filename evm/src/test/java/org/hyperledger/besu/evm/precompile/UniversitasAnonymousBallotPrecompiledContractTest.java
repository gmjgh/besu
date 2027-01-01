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
 * Checks the anonymous-ballot and Poseidon2 precompiles against vectors made by
 * crates/pqballot-stark ({@code anon-vector}, dev parameters). Runs only where libpqballot_stark is
 * on jna.library.path, as in the universitas CI job.
 */
class UniversitasAnonymousBallotPrecompiledContractTest {
  private static byte[] params;
  private static byte[] publicKey;
  private static byte[] ciphertext;
  private static byte[] proof;
  private static byte[] nullifier;
  private static byte[] statement;
  private static long election;

  private static final Address CHUNK_A =
      Address.fromHexString("0x00000000000000000000000000000000000c0011");
  private static final Address CHUNK_B =
      Address.fromHexString("0x00000000000000000000000000000000000c0012");
  private static final Map<Address, Bytes> STATE = new HashMap<>();

  private static Bytes code(final Address address) {
    return STATE.getOrDefault(address, Bytes.EMPTY);
  }

  private static byte[] read(final String name) throws IOException {
    try (InputStream in =
        UniversitasAnonymousBallotPrecompiledContractTest.class.getResourceAsStream(
            "/universitas/" + name)) {
      return in.readAllBytes();
    }
  }

  @BeforeAll
  static void load() throws IOException {
    params = read("params.bin");
    publicKey = read("anon-public-key.bin");
    ciphertext = read("anon-ciphertext.bin");
    proof = read("anon-proof.bin");
    nullifier = read("anon-nullifier.bin");
    statement = read("anon-statement.bin");
    election =
        Long.parseLong(new String(read("anon-election.txt"), StandardCharsets.US_ASCII).trim());
    final int half = publicKey.length / 2;
    STATE.put(CHUNK_A, Bytes.concatenate(Bytes.of(0), Bytes.wrap(publicKey).slice(0, half)));
    STATE.put(CHUNK_B, Bytes.concatenate(Bytes.of(0), Bytes.wrap(publicKey).slice(half)));
  }

  private static Bytes input(
      final long electionId, final byte[] nul, final byte[] stmt, final byte[] ct, final byte[] p) {
    final Address[] chunks = {CHUNK_A, CHUNK_B};
    final ByteBuffer b =
        ByteBuffer.allocate(
            48 + 8 + 32 + 1 + 20 * chunks.length + 2 + stmt.length + 4 + ct.length + p.length);
    b.put(params).putLong(electionId).put(nul).put((byte) chunks.length);
    for (final Address a : chunks) {
      b.put(a.getBytes().toArrayUnsafe());
    }
    b.putShort((short) stmt.length).put(stmt).putInt(ct.length).put(ct).put(p);
    return Bytes.wrap(b.array());
  }

  private static String check(final Bytes input) {
    return UniversitasAnonymousBallotPrecompiledContract.check(
        input, UniversitasAnonymousBallotPrecompiledContractTest::code, true);
  }

  @Test
  void acceptsTheValidProofAndRejectsChangedInputs() {
    assumeTrue(
        UniversitasAnonymousBallotPrecompiledContract.loadNative(), "native verifier not built");
    // two classes, then the candidate count and the ballot's position for its nullifier
    assertThat(statement).hasSize(1 + 36 * 2 + 5);
    assertThat(check(input(election, nullifier, statement, ciphertext, proof))).isNull();

    final byte[] otherNullifier = nullifier.clone();
    otherNullifier[31] ^= 1;
    assertThat(check(input(election, otherNullifier, statement, ciphertext, proof))).isNotNull();
    assertThat(check(input(election + 1, nullifier, statement, ciphertext, proof))).isNotNull();
    final byte[] heavier = statement.clone();
    heavier[heavier.length - 6] ^= 1; // the second class's points
    assertThat(check(input(election, nullifier, heavier, ciphertext, proof))).isNotNull();
    final byte[] otherRoot = statement.clone();
    otherRoot[40] ^= 1;
    assertThat(check(input(election, nullifier, otherRoot, ciphertext, proof))).isNotNull();
    final byte[] replayed = statement.clone();
    replayed[replayed.length - 1] = 1; // the chain already holds a ballot for this nullifier
    assertThat(check(input(election, nullifier, replayed, ciphertext, proof))).isNotNull();
    final byte[] moreCandidates = statement.clone();
    moreCandidates[moreCandidates.length - 5] =
        (byte) (moreCandidates[moreCandidates.length - 5] + 1);
    assertThat(check(input(election, nullifier, moreCandidates, ciphertext, proof))).isNotNull();
    final byte[] otherCiphertext = ciphertext.clone();
    otherCiphertext[100] ^= 1;
    assertThat(check(input(election, nullifier, statement, otherCiphertext, proof))).isNotNull();
    final byte[] brokenProof = proof.clone();
    brokenProof[brokenProof.length / 2] ^= 1;
    assertThat(check(input(election, nullifier, statement, ciphertext, brokenProof))).isNotNull();
  }

  @Test
  void malformedInputIsAnInvalidProofNotAnError() {
    assumeTrue(
        UniversitasAnonymousBallotPrecompiledContract.loadNative(), "native verifier not built");
    assertThat(check(Bytes.EMPTY)).isNotNull();
    assertThat(check(Bytes.wrap(new byte[200]))).isNotNull();
    final Bytes good = input(election, nullifier, statement, ciphertext, proof);
    assertThat(check(good.slice(0, good.size() / 2))).isNotNull();
    assertThat(check(input(election, nullifier, new byte[] {9}, ciphertext, proof))).isNotNull();
  }

  @Test
  void poseidon2MatchesTheProofsHash() throws IOException {
    assumeTrue(UniversitasPoseidon2PrecompiledContract.loadNative(), "native code not built");
    final Bytes in = Bytes.wrap(read("poseidon2-input.bin"));
    assertThat(UniversitasPoseidon2PrecompiledContract.compress(in))
        .isEqualTo(Bytes.wrap(read("poseidon2-output.bin")));
    assertThat(UniversitasPoseidon2PrecompiledContract.compress(in.slice(0, 63))).isNull();
    final byte[] notCanonical = in.toArray();
    for (int i = 0; i < 8; i++) {
      notCanonical[i] = (byte) 0xff;
    }
    assertThat(UniversitasPoseidon2PrecompiledContract.compress(Bytes.wrap(notCanonical))).isNull();
  }
}
