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

import java.nio.charset.StandardCharsets;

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
 * Universitas: verifies the proof of a hidden result's outcome (crates/pqballot-stark, hidden.rs,
 * in governrule_contracts; spec section 20). From the openings of every committed partial
 * decryption, which only the trustees hold, the proof shows that the encrypted sum decrypts to
 * totals whose outcome is the one claimed (a winner, low turnout, a tie or no votes), and reveals
 * no total.
 *
 * <p>It sits six addresses after the ballot-proof precompile (0xBA17 after 0xBA11).
 *
 * <p>Input: params (48 bytes) ++ election id (uint64 BE) ++ for the encrypted sum and the statement
 * (AnonymousBallots.outcomeStatementOf: the outcome, cast points, precision, quorum and every
 * partial's key id and commitments), each a uint32 BE length and the bytes ++ proof. Output: 32
 * bytes, 1 for a valid proof and 0 otherwise. Malformed input is an invalid proof, never an error.
 */
public class UniversitasOutcomePrecompiledContract extends AbstractPrecompiledContract {
  private static final Logger LOG =
      LoggerFactory.getLogger(UniversitasOutcomePrecompiledContract.class);
  private static final String PRECOMPILE_NAME = "UNIVERSITAS_OUTCOME";
  private static final Bytes32 VALID = Bytes32.leftPad(Bytes.of(1));
  private static final Bytes32 INVALID = Bytes32.ZERO;
  private static final int HEADER = 48 + 8;

  /** Gas for the fixed work of one call. */
  public static final long BASE_GAS = 4_000_000L;

  /** Gas per byte of input, as the partial-proof precompile. */
  public static final long GAS_PER_BYTE = 32L;

  /** Largest input accepted. */
  public static final int MAX_INPUT = 16 * 1024 * 1024;

  interface StarkLib extends Library {
    int stark_abi_version();

    Pointer stark_outcome_verify_chain(
        byte[] params,
        byte[] ct,
        long ctLen,
        byte[] stmt,
        long stmtLen,
        byte[] proof,
        long proofLen,
        long election,
        int allowDev);

    void stark_free_result(Pointer result);
  }

  private static volatile StarkLib lib;

  private static final Cache<Bytes32, String> RESULTS =
      Caffeine.newBuilder().maximumSize(1024).build();

  private final boolean allowDevParameters;

  /**
   * Loads the native verifier and checks its ABI version.
   *
   * @return true if a matching build is available
   */
  public static synchronized boolean loadNative() {
    if (lib != null) {
      return true;
    }
    try {
      final StarkLib loaded = Native.load("pqballot_stark", StarkLib.class);
      final int version = loaded.stark_abi_version();
      if (version != UniversitasBallotProofPrecompiledContract.EXPECTED_ABI_VERSION) {
        LOG.error(
            "libpqballot_stark has ABI version {}, this node expects {}",
            version,
            UniversitasBallotProofPrecompiledContract.EXPECTED_ABI_VERSION);
        return false;
      }
      lib = loaded;
      return true;
    } catch (UnsatisfiedLinkError | NoClassDefFoundError e) {
      LOG.warn("Universitas outcome verifier (libpqballot_stark) not found: {}", e.getMessage());
      return false;
    }
  }

  /**
   * Creates the precompile; fails if the native verifier cannot be loaded.
   *
   * @param gasCalculator the gas calculator
   */
  public UniversitasOutcomePrecompiledContract(final GasCalculator gasCalculator) {
    this(gasCalculator, false);
  }

  /**
   * Creates the precompile.
   *
   * @param gasCalculator the gas calculator
   * @param allowDevParameters also accept the insecure n = 64 test parameters (tests only)
   */
  public UniversitasOutcomePrecompiledContract(
      final GasCalculator gasCalculator, final boolean allowDevParameters) {
    super(PRECOMPILE_NAME, gasCalculator);
    if (!loadNative()) {
      throw new IllegalStateException(
          "the genesis enables the Universitas proof precompiles, but a libpqballot_stark of ABI"
              + " version "
              + UniversitasBallotProofPrecompiledContract.EXPECTED_ABI_VERSION
              + " is not on jna.library.path; this node would not validate blocks like the others");
    }
    this.allowDevParameters = allowDevParameters;
  }

  @Override
  public long gasRequirement(final Bytes input) {
    return BASE_GAS + GAS_PER_BYTE * input.size();
  }

  @Override
  public PrecompileContractResult computePrecompile(
      final Bytes input, @NotNull final MessageFrame messageFrame) {
    return PrecompileContractResult.success(
        check(input, allowDevParameters) == null ? VALID : INVALID);
  }

  /**
   * Checks one outcome proof and says why it was refused.
   *
   * @param input the precompile input
   * @param allowDev also accept the insecure test parameters
   * @return null when the proof is valid, otherwise the reason
   */
  public static String check(final Bytes input, final boolean allowDev) {
    if (lib == null) {
      return "native verifier not loaded";
    }
    if (input.size() < HEADER + 8 || input.size() > MAX_INPUT) {
      return "input size";
    }
    final byte[][] parts = new byte[2][];
    long off = HEADER;
    for (int i = 0; i < 2; i++) {
      if (off + 4 > input.size()) {
        return "truncated";
      }
      final long len = input.getInt((int) off) & 0xffffffffL;
      off += 4;
      if (len == 0 || off + len > input.size()) {
        return "length " + i;
      }
      parts[i] = input.slice((int) off, (int) len).toArray();
      off += len;
    }
    if (off >= input.size()) {
      return "no proof";
    }
    final Bytes32 cacheKey = Hash.keccak256(Bytes.concatenate(Bytes.of(allowDev ? 1 : 0), input));
    final String cached = RESULTS.getIfPresent(cacheKey);
    if (cached != null) {
      return cached.isEmpty() ? null : cached;
    }
    final byte[] params = input.slice(0, 48).toArray();
    final long election = input.getLong(48);
    final byte[] proof = input.slice((int) off).toArray();
    final Pointer result =
        lib.stark_outcome_verify_chain(
            params,
            parts[0],
            parts[0].length,
            parts[1],
            parts[1].length,
            proof,
            proof.length,
            election,
            allowDev ? 1 : 0);
    final String reason;
    try {
      final int len = result.getInt(0);
      if (len >= 1 && result.getByte(4) == 0) {
        reason = "";
      } else if (len >= 1) {
        final String message =
            new String(result.getByteArray(5, Math.min(len - 1, 512)), StandardCharsets.UTF_8);
        reason = message.isEmpty() ? "invalid" : message;
      } else {
        reason = "empty result";
      }
    } finally {
      lib.stark_free_result(result);
    }
    RESULTS.put(cacheKey, reason);
    return reason.isEmpty() ? null : reason;
  }
}
