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

import org.hyperledger.besu.crypto.Hash;
import org.hyperledger.besu.evm.frame.MessageFrame;
import org.hyperledger.besu.evm.gascalculator.GasCalculator;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import jakarta.validation.constraints.NotNull;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Universitas: verifies the zero-knowledge proof that an encrypted ballot is valid
 * (crates/pqballot-stark in governrule_contracts), so the check is part of consensus and no ballot
 * without a valid proof can be counted.
 *
 * <p>Input: params (48 bytes) ++ election id (uint64, big-endian) ++ voter (20 bytes) ++ uint32 BE
 * public-key length ++ public key ++ uint32 BE ciphertext length ++ ciphertext ++ proof. Output: 32
 * bytes, 1 for a valid proof and 0 otherwise. Malformed input is an invalid proof, never an error,
 * so the result is the same on every node.
 *
 * <p>The verifier is native code loaded through JNA ({@code libpqballot_stark}). A node configured
 * with this precompile refuses to start without it, because a node that skipped the check would
 * accept blocks the others reject.
 */
public class UniversitasBallotProofPrecompiledContract extends AbstractPrecompiledContract {
  private static final Logger LOG =
      LoggerFactory.getLogger(UniversitasBallotProofPrecompiledContract.class);
  private static final String PRECOMPILE_NAME = "UNIVERSITAS_BALLOT_PROOF";
  private static final Bytes32 VALID = Bytes32.leftPad(Bytes.of(1));
  private static final Bytes32 INVALID = Bytes32.ZERO;
  private static final int HEADER = 48 + 8 + 20;

  /** Gas: a fixed cost for the FRI verification plus a cost per input byte (hashing the proof). */
  public static final long BASE_GAS = 3_000_000L;

  /** Gas per byte of input. */
  public static final long GAS_PER_BYTE = 4L;

  /** Largest input accepted: a public key of up to 64 candidates at n = 4096 plus a proof. */
  public static final int MAX_INPUT = 24 * 1024 * 1024;

  interface StarkLib extends Library {
    Pointer stark_verify(
        byte[] params,
        byte[] pk,
        long pkLen,
        byte[] ct,
        long ctLen,
        byte[] proof,
        long proofLen,
        long election,
        byte[] voter);

    void stark_free_result(Pointer result);
  }

  private static volatile StarkLib lib;

  private static final Cache<Bytes32, Boolean> RESULTS =
      Caffeine.newBuilder().maximumSize(4096).build();

  /**
   * Loads the native verifier.
   *
   * @return true if it is available
   */
  public static synchronized boolean loadNative() {
    if (lib != null) {
      return true;
    }
    try {
      lib = Native.load("pqballot_stark", StarkLib.class);
      return true;
    } catch (UnsatisfiedLinkError | NoClassDefFoundError e) {
      LOG.warn(
          "Universitas ballot-proof verifier (libpqballot_stark) not found: {}", e.getMessage());
      return false;
    }
  }

  /**
   * Creates the precompile; fails if the native verifier cannot be loaded.
   *
   * @param gasCalculator the gas calculator
   */
  public UniversitasBallotProofPrecompiledContract(final GasCalculator gasCalculator) {
    super(PRECOMPILE_NAME, gasCalculator);
    if (!loadNative()) {
      throw new IllegalStateException(
          "the genesis enables the Universitas ballot-proof precompile, but libpqballot_stark is not on"
              + " jna.library.path; this node would not validate blocks like the others");
    }
  }

  @Override
  public long gasRequirement(final Bytes input) {
    return BASE_GAS + GAS_PER_BYTE * input.size();
  }

  @Override
  public PrecompileContractResult computePrecompile(
      final Bytes input, @NotNull final MessageFrame messageFrame) {
    return PrecompileContractResult.success(verify(input) ? VALID : INVALID);
  }

  /**
   * Checks one ballot proof.
   *
   * @param input the precompile input
   * @return whether the proof is valid
   */
  public static boolean verify(final Bytes input) {
    if (input.size() < HEADER + 8 || input.size() > MAX_INPUT) {
      return false;
    }
    final Bytes32 key = Hash.keccak256(input);
    final Boolean cached = RESULTS.getIfPresent(key);
    if (cached != null) {
      return cached;
    }
    final boolean ok = verifyUncached(input.toArrayUnsafe());
    RESULTS.put(key, ok);
    return ok;
  }

  private static boolean verifyUncached(final byte[] in) {
    final ByteBuffer b = ByteBuffer.wrap(in).order(ByteOrder.BIG_ENDIAN);
    final byte[] params = new byte[48];
    b.get(params);
    final long election = b.getLong();
    final byte[] voter = new byte[20];
    b.get(voter);
    final long pkLen = Integer.toUnsignedLong(b.getInt());
    if (pkLen > b.remaining()) {
      return false;
    }
    final byte[] pk = new byte[(int) pkLen];
    b.get(pk);
    if (b.remaining() < 4) {
      return false;
    }
    final long ctLen = Integer.toUnsignedLong(b.getInt());
    if (ctLen > b.remaining()) {
      return false;
    }
    final byte[] ct = new byte[(int) ctLen];
    b.get(ct);
    final byte[] proof = new byte[b.remaining()];
    b.get(proof);
    if (pk.length == 0 || ct.length == 0 || proof.length == 0) {
      return false;
    }
    final Pointer result =
        lib.stark_verify(
            params, pk, pk.length, ct, ct.length, proof, proof.length, election, voter);
    try {
      // [u32 length LE][status byte: 0 = valid][message]
      return result.getInt(0) >= 1 && result.getByte(4) == 0;
    } finally {
      lib.stark_free_result(result);
    }
  }
}
