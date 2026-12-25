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
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.evm.account.Account;
import org.hyperledger.besu.evm.frame.MessageFrame;
import org.hyperledger.besu.evm.gascalculator.GasCalculator;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.function.Function;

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
 * <p>Input: params (48 bytes) ++ election id (uint64, big-endian) ++ voter (20 bytes) ++ number of
 * public-key chunks (1 byte) ++ the chunk addresses (20 bytes each) ++ uint32 BE ciphertext length
 * ++ ciphertext ++ proof. The public key is read from the chunks' code (BlobStore contracts: a
 * leading zero byte, then the data), so it is never copied through the EVM. Output: 32 bytes, 1 for
 * a valid proof and 0 otherwise. Malformed input is an invalid proof, never an error.
 *
 * <p>The native verifier accepts only the chain's fixed parameter set, keys built on its common
 * reference string (so the matrix A stays in memory), 1 to 64 candidates and inputs of exactly the
 * right size, and checks the proof's shape before the heavy work. That bounds the work of one call,
 * which the gas price is measured against: about 0.15 s at n = 4096.
 *
 * <p>The verifier is native code loaded through JNA ({@code libpqballot_stark}). A node configured
 * with this precompile refuses to start without it, or with a build of another ABI version, because
 * such a node would not validate blocks like the others.
 */
public class UniversitasBallotProofPrecompiledContract extends AbstractPrecompiledContract {
  private static final Logger LOG =
      LoggerFactory.getLogger(UniversitasBallotProofPrecompiledContract.class);
  private static final String PRECOMPILE_NAME = "UNIVERSITAS_BALLOT_PROOF";
  private static final Bytes32 VALID = Bytes32.leftPad(Bytes.of(1));
  private static final Bytes32 INVALID = Bytes32.ZERO;
  private static final int HEADER = 48 + 8 + 20 + 1;

  /** The ABI version of libpqballot_stark this precompile was written for. */
  public static final int EXPECTED_ABI_VERSION = 4;

  /**
   * Gas for one verification: about 0.15 s of one core at n = 4096 with A in memory, priced at
   * roughly 60 million gas a second.
   */
  public static final long BASE_GAS = 9_000_000L;

  /** Gas per byte of input (hashing the proof and the transcript). */
  public static final long GAS_PER_BYTE = 8L;

  /**
   * Gas per public-key chunk: reading it from state, and the per-candidate work it stands for (a
   * chunk holds about 0.75 of a candidate's key, and each candidate adds about 1.4 ms of
   * verification).
   */
  public static final long GAS_PER_CHUNK = 60_000L;

  /** Largest input accepted, and most key chunks. */
  public static final int MAX_INPUT = 2 * 1024 * 1024;

  /** Most public-key chunks. */
  public static final int MAX_CHUNKS = 96;

  interface StarkLib extends Library {
    int stark_abi_version();

    void stark_warm_chain();

    Pointer stark_verify_chain(
        byte[] params,
        byte[] pk,
        long pkLen,
        byte[] ct,
        long ctLen,
        byte[] proof,
        long proofLen,
        long election,
        byte[] voter,
        int allowDev);

    void stark_free_result(Pointer result);
  }

  private static volatile StarkLib lib;

  private static final Cache<Bytes32, String> RESULTS =
      Caffeine.newBuilder().maximumSize(4096).build();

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
      if (version != EXPECTED_ABI_VERSION) {
        LOG.error(
            "libpqballot_stark has ABI version {}, this node expects {}",
            version,
            EXPECTED_ABI_VERSION);
        return false;
      }
      lib = loaded;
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
    this(gasCalculator, false);
  }

  /**
   * Creates the precompile.
   *
   * @param gasCalculator the gas calculator
   * @param allowDevParameters also accept the insecure n = 64 test parameters (tests only)
   */
  public UniversitasBallotProofPrecompiledContract(
      final GasCalculator gasCalculator, final boolean allowDevParameters) {
    super(PRECOMPILE_NAME, gasCalculator);
    if (!loadNative()) {
      throw new IllegalStateException(
          "the genesis enables the Universitas ballot-proof precompile, but a libpqballot_stark of"
              + " ABI version "
              + EXPECTED_ABI_VERSION
              + " is not on jna.library.path; this node would not validate blocks like the others");
    }
    this.allowDevParameters = allowDevParameters;
    lib.stark_warm_chain(); // expand the CRS matrix now, not while importing the first ballot
  }

  @Override
  public long gasRequirement(final Bytes input) {
    final int chunks = input.size() > HEADER ? Byte.toUnsignedInt(input.get(HEADER - 1)) : 0;
    return BASE_GAS + GAS_PER_BYTE * input.size() + GAS_PER_CHUNK * chunks;
  }

  @Override
  public PrecompileContractResult computePrecompile(
      final Bytes input, @NotNull final MessageFrame messageFrame) {
    final boolean ok =
        verify(
            input,
            address -> {
              final Account account = messageFrame.getWorldUpdater().get(address);
              return account == null ? Bytes.EMPTY : account.getCode();
            },
            allowDevParameters);
    return PrecompileContractResult.success(ok ? VALID : INVALID);
  }

  /**
   * Checks one ballot proof.
   *
   * @param input the precompile input
   * @param codeOf reads an account's code from the world state
   * @param allowDev also accept the insecure test parameters
   * @return whether the proof is valid
   */
  public static boolean verify(
      final Bytes input, final Function<Address, Bytes> codeOf, final boolean allowDev) {
    return check(input, codeOf, allowDev) == null;
  }

  /**
   * Checks one ballot proof and says why it was refused.
   *
   * @param input the precompile input
   * @param codeOf reads an account's code from the world state
   * @param allowDev also accept the insecure test parameters
   * @return null when the proof is valid, otherwise the reason
   */
  public static String check(
      final Bytes input, final Function<Address, Bytes> codeOf, final boolean allowDev) {
    if (lib == null) {
      return "native verifier not loaded";
    }
    if (input.size() < HEADER + 4 || input.size() > MAX_INPUT) {
      return "input size";
    }
    final int chunks = Byte.toUnsignedInt(input.get(HEADER - 1));
    final int afterChunks = HEADER + 20 * chunks;
    if (chunks == 0 || chunks > MAX_CHUNKS || input.size() < afterChunks + 4) {
      return "chunk count";
    }
    final ByteArrayOutputStream key = new ByteArrayOutputStream();
    for (int i = 0; i < chunks; i++) {
      final Bytes code = codeOf.apply(Address.wrap(input.slice(HEADER + 20 * i, 20)));
      if (code.size() < 2 || code.get(0) != 0) {
        return "not a BlobStore chunk";
      }
      key.writeBytes(code.slice(1).toArrayUnsafe());
    }
    final byte[] pk = key.toByteArray();
    final long ctLen = input.getInt(afterChunks) & 0xffffffffL;
    final long rest = input.size() - (afterChunks + 4L);
    if (ctLen == 0 || ctLen >= rest) {
      return "ciphertext length";
    }
    // the key covers everything the answer depends on, including whether dev parameters are
    // accepted
    final Bytes32 cacheKey =
        Hash.keccak256(Bytes.concatenate(Bytes.of(allowDev ? 1 : 0), input, Bytes.wrap(pk)));
    final String cached = RESULTS.getIfPresent(cacheKey);
    if (cached != null) {
      return cached.isEmpty() ? null : cached;
    }
    final byte[] params = input.slice(0, 48).toArray();
    final long election = input.getLong(48);
    final byte[] voter = input.slice(56, 20).toArray();
    final byte[] ct = input.slice(afterChunks + 4, (int) ctLen).toArray();
    final byte[] proof = input.slice(afterChunks + 4 + (int) ctLen).toArray();
    final Pointer result =
        lib.stark_verify_chain(
            params,
            pk,
            pk.length,
            ct,
            ct.length,
            proof,
            proof.length,
            election,
            voter,
            allowDev ? 1 : 0);
    final String reason;
    try {
      // [u32 length LE][status byte: 0 = valid][message]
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
