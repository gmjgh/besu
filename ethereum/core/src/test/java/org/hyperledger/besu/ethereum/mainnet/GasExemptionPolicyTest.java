/*
 * Copyright contributors to Hyperledger Besu.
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
package org.hyperledger.besu.ethereum.mainnet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.hyperledger.besu.config.GenesisConfigOptions;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.transaction.TransactionInvalidReason;
import org.hyperledger.besu.evm.account.MutableAccount;
import org.hyperledger.besu.evm.worldstate.WorldUpdater;

import java.math.BigInteger;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import org.apache.tuweni.units.bigints.UInt256;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class GasExemptionPolicyTest {

  private static final Address REGISTRY =
      Address.fromHexString("0x0000000000000000000000000000000000009999");
  private static final Address SENDER =
      Address.fromHexString("0x1111111111111111111111111111111111111111");
  private static final Wei MIN_PRICE = Wei.of(1_000_000_000L);

  private final WorldUpdater world = mock(WorldUpdater.class);
  private final MutableAccount registry = mock(MutableAccount.class);
  private final Map<UInt256, UInt256> storage = new HashMap<>();
  private final Transaction tx = mock(Transaction.class);
  private final GasExemptionPolicy policy = new GasExemptionPolicy(REGISTRY, MIN_PRICE);

  @BeforeEach
  void setUp() {
    when(world.get(REGISTRY)).thenReturn(registry);
    when(world.getAccount(REGISTRY)).thenReturn(registry);
    when(registry.getStorageValue(any()))
        .thenAnswer(i -> storage.getOrDefault(i.<UInt256>getArgument(0), UInt256.ZERO));
    doAnswer(
            i -> {
              storage.put(i.getArgument(0), i.getArgument(1));
              return null;
            })
        .when(registry)
        .setStorageValue(any(), any());
    when(tx.getSender()).thenReturn(SENDER);
    when(tx.getGasLimit()).thenReturn(100_000L);
    // defaults: 5M gas per block, 50M per epoch, 7200-block epoch
    final BigInteger defaults =
        BigInteger.valueOf(5_000_000L)
            .or(BigInteger.valueOf(50_000_000L).shiftLeft(64))
            .or(BigInteger.valueOf(7200L).shiftLeft(128));
    storage.put(GasExemptionPolicy.DEFAULTS_SLOT, UInt256.valueOf(defaults));
  }

  @Test
  void slotMatchesSolidityMappingLayout() {
    // cast index address 0x1111111111111111111111111111111111111111 2
    assertThat(GasExemptionPolicy.exemptionSlot(SENDER))
        .isEqualTo(
            UInt256.fromHexString(
                "0x06bb1b9bc4293ba066a12274418b7ea4df183c2e4e6b39591987369520ca3956"));
  }

  @Test
  void payingSendersAreAlwaysValid() {
    assertThat(policy.check(world, tx, MIN_PRICE, 1000, 10).isValid()).isTrue();
  }

  @Test
  void zeroPriceFromNonExemptSenderIsInvalid() {
    final var result = policy.check(world, tx, Wei.ZERO, 1000, 10);
    assertThat(result.isValid()).isFalse();
    assertThat(result.getInvalidReason()).isEqualTo(TransactionInvalidReason.GAS_PRICE_TOO_LOW);
  }

  @Test
  void zeroPriceFromExemptSenderIsValidUntilExpiry() {
    setExemption(true, 0, 2000);
    assertThat(policy.check(world, tx, Wei.ZERO, 1999, 10).isValid()).isTrue();
    assertThat(policy.check(world, tx, Wei.ZERO, 2001, 10).isValid()).isFalse();
  }

  @Test
  void defaultsApplyWhenSenderHasNoOwnQuota() {
    setExemption(true, 0, 0);
    final var exemption = policy.read(world, SENDER);
    assertThat(exemption.gasPerBlock()).isEqualTo(5_000_000L);
    assertThat(exemption.gasPerEpoch()).isEqualTo(50_000_000L);
  }

  @Test
  void perBlockQuotaCapsTransactionGasLimit() {
    setExemption(true, 50_000, 0);
    final var result = policy.check(world, tx, Wei.ZERO, 1000, 10);
    assertThat(result.isValid()).isFalse();
    assertThat(result.getErrorMessage()).contains("per-block quota");
  }

  @Test
  void missingRegistryMeansNobodyIsExempt() {
    when(world.get(REGISTRY)).thenReturn(null);
    assertThat(policy.check(world, tx, Wei.ZERO, 1000, 10).isValid()).isFalse();
  }

  private void setExemption(final boolean exempt, final long gasPerBlock, final long validUntil) {
    final BigInteger packed =
        BigInteger.valueOf(exempt ? 1 : 0)
            .or(BigInteger.valueOf(gasPerBlock).shiftLeft(8))
            .or(BigInteger.valueOf(validUntil).shiftLeft(136));
    storage.put(GasExemptionPolicy.exemptionSlot(SENDER), UInt256.valueOf(packed));
  }

  @Test
  void perBlockQuotaAddsUpAcrossTheBlock() {
    setExemption(true, 250_000, 0); // 100k gas limit each: two fit in a block, the third does not
    for (int i = 0; i < 2; i++) {
      assertThat(policy.check(world, tx, Wei.ZERO, 1000, 5).isValid()).isTrue();
      policy.record(world, tx, Wei.ZERO, 1000, 5);
    }
    final var third = policy.check(world, tx, Wei.ZERO, 1000, 5);
    assertThat(third.isValid()).isFalse();
    assertThat(third.getErrorMessage()).contains("per-block quota");
    assertThat(policy.check(world, tx, Wei.ZERO, 1000, 6).isValid()).isTrue(); // next block
  }

  @Test
  void perEpochQuotaAddsUpAcrossBlocks() {
    setExemption(true, 0, 0); // defaults: 5M per block, 50M per 7200-block epoch
    when(tx.getGasLimit()).thenReturn(4_000_000L);
    for (int block = 0; block < 12; block++) { // 48M in the first epoch
      assertThat(policy.check(world, tx, Wei.ZERO, 1000, block).isValid()).isTrue();
      policy.record(world, tx, Wei.ZERO, 1000, block);
    }
    final var over = policy.check(world, tx, Wei.ZERO, 1000, 12);
    assertThat(over.isValid()).isFalse();
    assertThat(over.getErrorMessage()).contains("per-epoch quota");
    assertThat(policy.check(world, tx, Wei.ZERO, 1000, 7200).isValid()).isTrue(); // next epoch
  }

  private void setAllowance(
      final long remaining, final long gasPerBlock, final long validFrom, final long validUntil) {
    final BigInteger packed =
        BigInteger.valueOf(remaining)
            .or(BigInteger.valueOf(gasPerBlock).shiftLeft(64))
            .or(BigInteger.valueOf(validFrom).shiftLeft(128))
            .or(BigInteger.valueOf(validUntil).shiftLeft(192));
    storage.put(GasExemptionPolicy.allowanceSlot(SENDER), UInt256.valueOf(packed));
  }

  @Test
  void allowanceSlotMatchesSolidityMappingLayout() {
    // cast keccak $(cast abi-encode "f(address,uint256)" 0x1111111111111111111111111111111111111111
    // 5)
    assertThat(GasExemptionPolicy.allowanceSlot(SENDER))
        .isEqualTo(
            UInt256.fromHexString(
                "0xe211e23e74ee2556989cb624831cd15e4324ec0f5e5d9a1c3ec21f309f497c8c"));
  }

  @Test
  void allowanceTakesOverWhenTheQuotaIsUsedUp() {
    setExemption(true, 250_000, 0); // two 100k transactions per block from the ordinary quota
    setAllowance(350_000, 200_000, 900, 2000); // then at most two more from the allowance
    for (int i = 0; i < 4; i++) {
      assertThat(policy.check(world, tx, Wei.ZERO, 1000, 5).isValid()).isTrue();
      policy.record(world, tx, Wei.ZERO, 1000, 5);
    }
    // the ordinary quota was used first, then the allowance: 150k left of it
    assertThat(policy.readAllowance(world, SENDER).remaining()).isEqualTo(150_000L);
    final var fifth = policy.check(world, tx, Wei.ZERO, 1000, 5);
    assertThat(fifth.isValid()).isFalse();
    assertThat(fifth.getErrorMessage()).contains("per-block cap");
    // next block: the ordinary quota again, so the allowance is not touched
    policy.record(world, tx, Wei.ZERO, 1000, 6);
    assertThat(policy.readAllowance(world, SENDER).remaining()).isEqualTo(150_000L);
    // outside its window the allowance gives nothing
    policy.record(world, tx, Wei.ZERO, 1000, 7);
    policy.record(world, tx, Wei.ZERO, 1000, 7);
    assertThat(policy.check(world, tx, Wei.ZERO, 2001, 7).isValid()).isFalse();
    assertThat(policy.check(world, tx, Wei.ZERO, 899, 7).isValid()).isFalse();
    assertThat(policy.check(world, tx, Wei.ZERO, 2000, 7).isValid()).isTrue();
  }

  @Test
  void allowanceCoversASenderWithoutAnExemption() {
    setAllowance(150_000, 0, 0, 2000);
    assertThat(policy.check(world, tx, Wei.ZERO, 1000, 5).isValid()).isTrue();
    policy.record(world, tx, Wei.ZERO, 1000, 5);
    assertThat(policy.readAllowance(world, SENDER).remaining()).isEqualTo(50_000L);
    final var over = policy.check(world, tx, Wei.ZERO, 1000, 6);
    assertThat(over.isValid()).isFalse();
    assertThat(over.getErrorMessage()).contains("only 50000 gas left");
    // paying senders never touch it
    policy.record(world, tx, MIN_PRICE, 1000, 6);
    assertThat(policy.readAllowance(world, SENDER).remaining()).isEqualTo(50_000L);
  }

  @Test
  void usageSlotsAreNotSoliditySlots() {
    // tag ++ 32 bytes is longer than the 64-byte preimages Solidity hashes for mappings
    assertThat(GasExemptionPolicy.usageSlot(SENDER, org.apache.tuweni.bytes.Bytes.of(1)))
        .isNotEqualTo(GasExemptionPolicy.exemptionSlot(SENDER));
  }

  @Test
  void oneSettingWithoutTheOtherRefusesToStart() {
    final GenesisConfigOptions both = mock(GenesisConfigOptions.class);
    when(both.getGasExemptionRegistryAddress()).thenReturn(Optional.of(REGISTRY));
    when(both.getGasExemptionMinGasPrice()).thenReturn(Optional.of(Wei.of(1)));
    assertThat(GasExemptionPolicy.fromConfig(both)).isPresent();

    final GenesisConfigOptions neither = mock(GenesisConfigOptions.class);
    when(neither.getGasExemptionRegistryAddress()).thenReturn(Optional.empty());
    when(neither.getGasExemptionMinGasPrice()).thenReturn(Optional.empty());
    assertThat(GasExemptionPolicy.fromConfig(neither)).isEmpty();

    final GenesisConfigOptions onlyRegistry = mock(GenesisConfigOptions.class);
    when(onlyRegistry.getGasExemptionRegistryAddress()).thenReturn(Optional.of(REGISTRY));
    when(onlyRegistry.getGasExemptionMinGasPrice()).thenReturn(Optional.empty());
    assertThatThrownBy(() -> GasExemptionPolicy.fromConfig(onlyRegistry))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
