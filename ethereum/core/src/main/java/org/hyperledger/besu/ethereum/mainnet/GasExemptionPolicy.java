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

import org.hyperledger.besu.config.GenesisConfigOptions;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.datatypes.Wei;
import org.hyperledger.besu.ethereum.core.Transaction;
import org.hyperledger.besu.ethereum.transaction.TransactionInvalidReason;
import org.hyperledger.besu.evm.account.Account;
import org.hyperledger.besu.evm.worldstate.WorldView;

import java.math.BigInteger;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.units.bigints.UInt256;

/**
 * Universitas consensus rule: a transaction whose effective gas price is below the network minimum
 * is valid only when its sender is listed as exempt in the GasExemptionRegistry contract.
 *
 * <p>The registry's storage is read directly from world state, so every validator reaches the same
 * verdict without running the EVM. The layout must match {@code GasExemptionRegistry.sol}:
 *
 * <ul>
 *   <li>slot 0: Ownable owner
 *   <li>slot 1: defaultGasPerBlock (bits 0-63), defaultGasPerEpoch (64-127), epochBlocks (128-191)
 *   <li>slot 2: mapping(address =&gt; Exemption); Exemption packs exempt (bits 0-7), gasPerBlock
 *       (8-71), gasPerEpoch (72-135), validUntil (136-199)
 * </ul>
 *
 * <p>Version 1 enforces the per-transaction part of the quota (gas limit no greater than the
 * sender's per-block quota). Accumulated per-block and per-epoch quotas are a later step.
 */
public final class GasExemptionPolicy {

  static final UInt256 DEFAULTS_SLOT = UInt256.ONE;
  static final UInt256 EXEMPTIONS_SLOT = UInt256.valueOf(2);
  private static final BigInteger U64_MASK = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);

  private final Address registry;
  private final Wei minGasPrice;

  public GasExemptionPolicy(final Address registry, final Wei minGasPrice) {
    this.registry = registry;
    this.minGasPrice = minGasPrice;
  }

  /**
   * Builds the policy from the genesis file, when both settings are present.
   *
   * @param config genesis options
   * @return the policy, or empty when neither setting is present
   * @throws IllegalArgumentException when only one of the two settings is present
   */
  public static Optional<GasExemptionPolicy> fromConfig(final GenesisConfigOptions config) {
    final Optional<Address> registry = config.getGasExemptionRegistryAddress();
    final Optional<Wei> minPrice = config.getGasExemptionMinGasPrice();
    if (registry.isEmpty() && minPrice.isEmpty()) {
      return Optional.empty();
    }
    if (registry.isEmpty() || minPrice.isEmpty()) {
      // one setting without the other would silently switch the rule off and make zero-price
      // transactions free
      // for everyone, so the node refuses to start
      throw new IllegalArgumentException(
          "gasexemptionregistry and gasexemptionmingasprice must be set together in the genesis config");
    }
    return Optional.of(new GasExemptionPolicy(registry.get(), minPrice.get()));
  }

  public Address getRegistry() {
    return registry;
  }

  public Wei getMinGasPrice() {
    return minGasPrice;
  }

  /**
   * Checks one transaction against the rule.
   *
   * @param world state the transaction executes on
   * @param transaction the transaction
   * @param effectiveGasPrice the price the sender would pay per unit of gas
   * @param timestamp the block timestamp, for exemption expiry
   * @return valid, or GAS_PRICE_TOO_LOW with an explanation
   */
  public ValidationResult<TransactionInvalidReason> check(
      final WorldView world,
      final Transaction transaction,
      final Wei effectiveGasPrice,
      final long timestamp) {
    if (effectiveGasPrice.compareTo(minGasPrice) >= 0) {
      return ValidationResult.valid();
    }
    final Exemption exemption = read(world, transaction.getSender());
    if (!exemption.activeAt(timestamp)) {
      return ValidationResult.invalid(
          TransactionInvalidReason.GAS_PRICE_TOO_LOW,
          String.format(
              "gas price %s is below the network minimum %s and sender %s is not gas-exempt",
              effectiveGasPrice.toHumanReadableString(),
              minGasPrice.toHumanReadableString(),
              transaction.getSender()));
    }
    if (exemption.gasPerBlock() > 0 && transaction.getGasLimit() > exemption.gasPerBlock()) {
      return ValidationResult.invalid(
          TransactionInvalidReason.GAS_PRICE_TOO_LOW,
          String.format(
              "gas-exempt sender %s exceeds its per-block quota: gas limit %d > %d",
              transaction.getSender(), transaction.getGasLimit(), exemption.gasPerBlock()));
    }
    return ValidationResult.valid();
  }

  /**
   * Reads a sender's exemption from the registry's storage.
   *
   * @param world state to read
   * @param account the sender
   * @return the decoded exemption (not exempt when the registry is missing)
   */
  public Exemption read(final WorldView world, final Address account) {
    final Account registryAccount = world.get(registry);
    if (registryAccount == null) {
      return Exemption.NONE;
    }
    final BigInteger packed =
        registryAccount.getStorageValue(exemptionSlot(account)).toUnsignedBigInteger();
    final BigInteger defaults =
        registryAccount.getStorageValue(DEFAULTS_SLOT).toUnsignedBigInteger();
    final boolean exempt = packed.and(BigInteger.valueOf(0xff)).signum() != 0;
    final long perBlock = packed.shiftRight(8).and(U64_MASK).longValue();
    final long perEpoch = packed.shiftRight(72).and(U64_MASK).longValue();
    final long validUntil = packed.shiftRight(136).and(U64_MASK).longValue();
    final long defaultPerBlock = defaults.and(U64_MASK).longValue();
    final long defaultPerEpoch = defaults.shiftRight(64).and(U64_MASK).longValue();
    return new Exemption(
        exempt,
        perBlock == 0 ? defaultPerBlock : perBlock,
        perEpoch == 0 ? defaultPerEpoch : perEpoch,
        validUntil);
  }

  /**
   * Storage slot of {@code _exemptions[account]}: keccak256(pad32(account) ++ pad32(2)).
   *
   * @param account the sender
   * @return the slot key
   */
  public static UInt256 exemptionSlot(final Address account) {
    final Bytes key =
        Bytes.concatenate(
            Bytes32.leftPad(account.getBytes()), Bytes32.leftPad(EXEMPTIONS_SLOT.toBytes()));
    return UInt256.fromBytes(Hash.hash(key).getBytes());
  }

  /**
   * A decoded exemption.
   *
   * @param exempt listed as exempt
   * @param gasPerBlock gas a sender may use per block (0 means no limit)
   * @param gasPerEpoch gas a sender may use per epoch (0 means no limit)
   * @param validUntil unix time the exemption ends (0 means never)
   */
  public record Exemption(boolean exempt, long gasPerBlock, long gasPerEpoch, long validUntil) {
    static final Exemption NONE = new Exemption(false, 0, 0, 0);

    /**
     * Whether the exemption applies at a block time.
     *
     * @param timestamp block timestamp
     * @return true when exempt and not expired
     */
    public boolean activeAt(final long timestamp) {
      return exempt && (validUntil == 0 || Long.compareUnsigned(timestamp, validUntil) <= 0);
    }
  }
}
