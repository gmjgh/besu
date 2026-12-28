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
 * Universitas: judges a complaint about a dealer of trustees' key shares (crates/pqballot-stark,
 * complaint.rs, in governrule_contracts). With k-of-m trustees, the lowest member of each set deals
 * the set's key share to the others, sealed to each recipient's ML-KEM-768 channel key. A recipient
 * who finds a wrong share reveals its channel seed. From it the judge rebuilds the recipient's
 * keys, checks them against the registered encapsulation key, opens the sealed bundle and checks
 * every share against its set's registered public share. Either the dealer or the complainer is at
 * fault, and the chain records which (TrusteeComplaints).
 *
 * <p>It sits two addresses after the ballot-proof precompile (0xBA13 after 0xBA11 and 0xBA12).
 *
 * <p>Input: params (48 bytes) ++ chain id (uint64) ++ contract (20) ++ election id (32) ++ m, k,
 * dealer, recipient (1 byte each) ++ seed (64) ++ encapsulation key (1184) ++ sealed bundle (uint32
 * length and bytes) ++ number of sets (1 byte) ++ per set: mask (uint32), public share (uint32
 * length and bytes), all big-endian. Output: 32 bytes, 1 when the dealer is at fault, 2 when the
 * complainer is, 0 when the complaint cannot be judged. Malformed input gives 0, never an error.
 *
 * <p>The native judge accepts only the chain's fixed parameter set and public shares on its common
 * reference string. Checking one set's share is n^2 multiply-adds per candidate with A in memory:
 * about 0.2 s for two sets of two candidates at n = 4096 and 0.3 s for two sets of eight.
 */
public class UniversitasDealingJudgePrecompiledContract extends AbstractPrecompiledContract {
  private static final Logger LOG =
      LoggerFactory.getLogger(UniversitasDealingJudgePrecompiledContract.class);
  private static final String PRECOMPILE_NAME = "UNIVERSITAS_DEALING_JUDGE";

  /** Gas for the fixed work of one call (ML-KEM, AES-GCM, the rows' sums of A). */
  public static final long BASE_GAS = 8_000_000L;

  /**
   * Gas per byte of input. The public shares are most of the input and the work grows with them: 32
   * gas a byte prices a judgement at roughly 60 to 80 million gas a second, as the proof
   * precompiles.
   */
  public static final long GAS_PER_BYTE = 32L;

  /** Largest input accepted. */
  public static final int MAX_INPUT = 16 * 1024 * 1024;

  /** Verdicts. */
  public static final int DEALER_AT_FAULT = 1;

  /** The dealing was right. */
  public static final int COMPLAINER_AT_FAULT = 2;

  interface StarkLib extends Library {
    int stark_abi_version();

    Pointer stark_judge_dealing_chain(byte[] params, byte[] input, long inputLen, int allowDev);

    void stark_free_result(Pointer result);
  }

  private static volatile StarkLib lib;

  private static final Cache<Bytes32, Integer> RESULTS =
      Caffeine.newBuilder().maximumSize(256).build();

  private final boolean allowDevParameters;

  /**
   * Loads the native judge and checks its ABI version.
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
      LOG.warn("Universitas dealing judge (libpqballot_stark) not found: {}", e.getMessage());
      return false;
    }
  }

  /**
   * Creates the precompile; fails if the native judge cannot be loaded.
   *
   * @param gasCalculator the gas calculator
   */
  public UniversitasDealingJudgePrecompiledContract(final GasCalculator gasCalculator) {
    this(gasCalculator, false);
  }

  /**
   * Creates the precompile.
   *
   * @param gasCalculator the gas calculator
   * @param allowDevParameters also accept the insecure n = 64 test parameters (tests only)
   */
  public UniversitasDealingJudgePrecompiledContract(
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
        Bytes32.leftPad(Bytes.of(judge(input, allowDevParameters))));
  }

  /**
   * Judges one complaint.
   *
   * @param input the precompile input
   * @param allowDev also accept the insecure test parameters
   * @return 1 when the dealer is at fault, 2 when the complainer is, 0 when it cannot be judged
   */
  public static int judge(final Bytes input, final boolean allowDev) {
    if (lib == null || input.size() <= 48 || input.size() > MAX_INPUT) {
      return 0;
    }
    final Bytes32 cacheKey = Hash.keccak256(Bytes.concatenate(Bytes.of(allowDev ? 1 : 0), input));
    final Integer cached = RESULTS.getIfPresent(cacheKey);
    if (cached != null) {
      return cached;
    }
    final byte[] params = input.slice(0, 48).toArray();
    final byte[] rest = input.slice(48).toArray();
    final Pointer result =
        lib.stark_judge_dealing_chain(params, rest, rest.length, allowDev ? 1 : 0);
    int verdict = 0;
    try {
      final int len = result.getInt(0);
      if (len == 2 && result.getByte(4) == 0) {
        final int v = result.getByte(5);
        verdict = v == DEALER_AT_FAULT || v == COMPLAINER_AT_FAULT ? v : 0;
      }
    } finally {
      lib.stark_free_result(result);
    }
    RESULTS.put(cacheKey, verdict);
    return verdict;
  }
}
