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

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;

/**
 * Checks the dealing-judge precompile against the vectors made by crates/pqballot-stark ({@code
 * complaint-vector}, dev parameters): an honest dealing, where the complainer is at fault, and one
 * with a share of another set's key, where the dealer is. The TypeScript judge in packages/pqballot
 * gives the same verdicts on them. Runs only where libpqballot_stark is on jna.library.path, as in
 * the universitas CI job.
 */
class UniversitasDealingJudgePrecompiledContractTest {
  private static byte[] read(final String name) throws IOException {
    try (InputStream in =
        UniversitasDealingJudgePrecompiledContractTest.class.getResourceAsStream(
            "/universitas/complaint/" + name)) {
      return in.readAllBytes();
    }
  }

  private static Bytes input(final String name) throws IOException {
    return Bytes.concatenate(Bytes.wrap(read("params.bin")), Bytes.wrap(read(name + ".bin")));
  }

  @Test
  void namesTheComplainerOfAnHonestDealingAndTheDealerOfAWrongShare() throws IOException {
    assumeTrue(UniversitasDealingJudgePrecompiledContract.loadNative(), "native judge not built");
    assertThat(UniversitasDealingJudgePrecompiledContract.judge(input("honest"), true))
        .isEqualTo(UniversitasDealingJudgePrecompiledContract.COMPLAINER_AT_FAULT);
    assertThat(UniversitasDealingJudgePrecompiledContract.judge(input("bad-share"), true))
        .isEqualTo(UniversitasDealingJudgePrecompiledContract.DEALER_AT_FAULT);
  }

  @Test
  void refusesWhatItCannotJudge() throws IOException {
    assumeTrue(UniversitasDealingJudgePrecompiledContract.loadNative(), "native judge not built");
    final Bytes honest = input("honest");
    // the dev parameters only in tests
    assertThat(UniversitasDealingJudgePrecompiledContract.judge(honest, false)).isZero();
    // another seed does not give the registered channel key (seed at 48 + 8 + 20 + 32 + 4)
    final byte[] otherSeed = honest.toArray();
    otherSeed[48 + 64] ^= 1;
    assertThat(UniversitasDealingJudgePrecompiledContract.judge(Bytes.wrap(otherSeed), true))
        .isZero();
    // trailing bytes, a truncated input, no input
    assertThat(
            UniversitasDealingJudgePrecompiledContract.judge(
                Bytes.concatenate(honest, Bytes.of(0)), true))
        .isZero();
    assertThat(
            UniversitasDealingJudgePrecompiledContract.judge(
                honest.slice(0, honest.size() - 1), true))
        .isZero();
    assertThat(UniversitasDealingJudgePrecompiledContract.judge(Bytes.EMPTY, true)).isZero();
  }

  @Test
  void gasGrowsWithTheInput() throws IOException {
    assumeTrue(UniversitasDealingJudgePrecompiledContract.loadNative(), "native judge not built");
    final UniversitasDealingJudgePrecompiledContract judge =
        new UniversitasDealingJudgePrecompiledContract(new PragueGasCalculator(), true);
    final Bytes honest = input("honest");
    assertThat(judge.gasRequirement(honest))
        .isEqualTo(
            UniversitasDealingJudgePrecompiledContract.BASE_GAS
                + UniversitasDealingJudgePrecompiledContract.GAS_PER_BYTE * honest.size());
  }
}
