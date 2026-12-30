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

import org.hyperledger.besu.evm.frame.ExceptionalHaltReason;
import org.hyperledger.besu.evm.frame.MessageFrame;
import org.hyperledger.besu.evm.gascalculator.GasCalculator;

import java.util.Optional;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import jakarta.validation.constraints.NotNull;
import org.apache.tuweni.bytes.Bytes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Universitas: Poseidon2 Merkle compression over the Goldilocks field (width 8, Plonky3's round
 * constants), the hash of the voter trees of anonymous elections (AnonymousBallots in
 * governrule_contracts). The same code runs inside the ballot proof, so every root the contract
 * builds is one a ballot can prove membership of. In Solidity one compression costs about 32,000
 * gas; here it costs {@link #GAS}.
 *
 * <p>It sits four addresses after the ballot-proof precompile (0xBA15 after 0xBA11).
 *
 * <p>Input: two digests of 32 bytes (each 4 big-endian 64-bit limbs below the prime). Output: their
 * compression, 32 bytes. Any other input, or a limb not below the prime, fails the call.
 */
public class UniversitasPoseidon2PrecompiledContract extends AbstractPrecompiledContract {
  private static final Logger LOG =
      LoggerFactory.getLogger(UniversitasPoseidon2PrecompiledContract.class);
  private static final String PRECOMPILE_NAME = "UNIVERSITAS_POSEIDON2";

  /** Gas for one compression (about a microsecond of native work). */
  public static final long GAS = 600L;

  interface StarkLib extends Library {
    int stark_abi_version();

    Pointer stark_anon_compress(byte[] input);

    void stark_free_result(Pointer result);
  }

  private static volatile StarkLib lib;

  /**
   * Loads the native code and checks its ABI version.
   *
   * @return true if a matching build is available
   */
  public static synchronized boolean loadNative() {
    if (lib != null) {
      return true;
    }
    try {
      final StarkLib loaded = Native.load("pqballot_stark", StarkLib.class);
      if (loaded.stark_abi_version()
          != UniversitasBallotProofPrecompiledContract.EXPECTED_ABI_VERSION) {
        LOG.error("libpqballot_stark has another ABI version than this node expects");
        return false;
      }
      lib = loaded;
      return true;
    } catch (UnsatisfiedLinkError | NoClassDefFoundError e) {
      LOG.warn("Universitas Poseidon2 (libpqballot_stark) not found: {}", e.getMessage());
      return false;
    }
  }

  /**
   * Creates the precompile; fails if the native code cannot be loaded.
   *
   * @param gasCalculator the gas calculator
   */
  public UniversitasPoseidon2PrecompiledContract(final GasCalculator gasCalculator) {
    super(PRECOMPILE_NAME, gasCalculator);
    if (!loadNative()) {
      throw new IllegalStateException(
          "the genesis enables the Universitas proof precompiles, but a libpqballot_stark of ABI"
              + " version "
              + UniversitasBallotProofPrecompiledContract.EXPECTED_ABI_VERSION
              + " is not on jna.library.path; this node would not validate blocks like the others");
    }
  }

  @Override
  public long gasRequirement(final Bytes input) {
    return GAS;
  }

  @Override
  public PrecompileContractResult computePrecompile(
      final Bytes input, @NotNull final MessageFrame messageFrame) {
    final Bytes out = compress(input);
    return out == null
        ? PrecompileContractResult.halt(null, Optional.of(ExceptionalHaltReason.PRECOMPILE_ERROR))
        : PrecompileContractResult.success(out);
  }

  /**
   * Compresses two digests.
   *
   * @param input 64 bytes
   * @return 32 bytes, or null when the input is not two canonical digests
   */
  public static Bytes compress(final Bytes input) {
    if (lib == null || input.size() != 64) {
      return null;
    }
    final Pointer result = lib.stark_anon_compress(input.toArray());
    try {
      final int len = result.getInt(0);
      if (len == 33 && result.getByte(4) == 0) {
        return Bytes.wrap(result.getByteArray(5, 32));
      }
      return null;
    } finally {
      lib.stark_free_result(result);
    }
  }
}
