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
import org.hyperledger.besu.evm.account.MutableAccount;
import org.hyperledger.besu.evm.worldstate.WorldUpdater;
import org.hyperledger.besu.evm.worldstate.WorldView;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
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
 * <p>Quotas are counted in gas limits, which are known before execution, so every node reaches the
 * same verdict in any execution order. The client keeps two counters per exempt sender in the
 * registry's own storage, at hashed slots that the contract's Solidity layout never uses: the gas
 * limits of the sender's free transactions in the current block, and in the current epoch. Each
 * holds {@code (period << 128) | used}, so a new block or epoch starts from zero without new slots.
 */
public final class GasExemptionPolicy {

  static final UInt256 DEFAULTS_SLOT = UInt256.ONE;
  static final UInt256 EXEMPTIONS_SLOT = UInt256.valueOf(2);
  static final UInt256 ALLOWANCES_SLOT = UInt256.valueOf(5);
  private static final BigInteger U64_MASK = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
  private static final BigInteger U128_MASK =
      BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE);
  private static final Bytes BLOCK_USAGE_TAG =
      Bytes.wrap("universitas.gas-exemption.block-usage".getBytes(StandardCharsets.US_ASCII));
  private static final Bytes EPOCH_USAGE_TAG =
      Bytes.wrap("universitas.gas-exemption.epoch-usage".getBytes(StandardCharsets.US_ASCII));
  private static final Bytes ALLOWANCE_BLOCK_USAGE_TAG =
      Bytes.wrap(
          "universitas.gas-exemption.allowance-block-usage".getBytes(StandardCharsets.US_ASCII));

  /** Where a free transaction's gas comes from. */
  enum Source {
    /** the sender pays at least the minimum price */
    PAID,
    /** the sender's ordinary per-block and per-epoch quota */
    QUOTA,
    /** the sender's one-off allowance, granted by vote for a time window */
    ALLOWANCE
  }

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
   * @param blockNumber the number of the block the transaction goes into, for the quotas
   * @return valid, or GAS_PRICE_TOO_LOW with an explanation
   */
  public ValidationResult<TransactionInvalidReason> check(
      final WorldView world,
      final Transaction transaction,
      final Wei effectiveGasPrice,
      final long timestamp,
      final long blockNumber) {
    return decide(world, transaction, effectiveGasPrice, timestamp, blockNumber).result();
  }

  private record Decision(Source source, ValidationResult<TransactionInvalidReason> result) {}

  private Decision decide(
      final WorldView world,
      final Transaction transaction,
      final Wei effectiveGasPrice,
      final long timestamp,
      final long blockNumber) {
    if (!isBelowMinimum(effectiveGasPrice)) {
      return new Decision(Source.PAID, ValidationResult.valid());
    }
    final Address sender = transaction.getSender();
    final long gas = transaction.getGasLimit();
    final Exemption exemption = read(world, sender);
    String refusal = null;
    if (!exemption.activeAt(timestamp)) {
      refusal =
          String.format(
              "gas price %s is below the network minimum %s and sender %s is not gas-exempt",
              effectiveGasPrice.toHumanReadableString(),
              minGasPrice.toHumanReadableString(),
              sender);
    } else if (exemption.gasPerBlock() > 0) {
      final long used = usage(world, sender, BLOCK_USAGE_TAG, blockNumber);
      if (gas > exemption.gasPerBlock() - Math.min(used, exemption.gasPerBlock())) {
        refusal =
            String.format(
                "gas-exempt sender %s exceeds its per-block quota: %d used + gas limit %d > %d",
                sender, used, gas, exemption.gasPerBlock());
      }
    }
    if (refusal == null && exemption.gasPerEpoch() > 0) {
      final long used = usage(world, sender, EPOCH_USAGE_TAG, epochOf(world, blockNumber));
      if (gas > exemption.gasPerEpoch() - Math.min(used, exemption.gasPerEpoch())) {
        refusal =
            String.format(
                "gas-exempt sender %s exceeds its per-epoch quota: %d used + gas limit %d > %d",
                sender, used, gas, exemption.gasPerEpoch());
      }
    }
    if (refusal == null) {
      return new Decision(Source.QUOTA, ValidationResult.valid());
    }
    // the ordinary quota refuses: an allowance granted by vote may still cover the transaction
    final Allowance allowance = readAllowance(world, sender);
    if (allowance.activeAt(timestamp) && gas <= allowance.remaining()) {
      final long used = usage(world, sender, ALLOWANCE_BLOCK_USAGE_TAG, blockNumber);
      if (allowance.gasPerBlock() == 0
          || gas <= allowance.gasPerBlock() - Math.min(used, allowance.gasPerBlock())) {
        return new Decision(Source.ALLOWANCE, ValidationResult.valid());
      }
      refusal +=
          String.format(
              "; its allowance's per-block cap is reached: %d used + gas limit %d > %d",
              used, gas, allowance.gasPerBlock());
    } else if (allowance.remaining() > 0 && allowance.activeAt(timestamp)) {
      refusal += String.format("; its allowance has only %d gas left", allowance.remaining());
    }
    return new Decision(
        null, ValidationResult.invalid(TransactionInvalidReason.GAS_PRICE_TOO_LOW, refusal));
  }

  /**
   * Whether a price is below the network minimum, so that the transaction needs an exemption.
   *
   * @param effectiveGasPrice the price the sender would pay per unit of gas
   * @return true when the transaction is free or cheaper than the minimum
   */
  public boolean isBelowMinimum(final Wei effectiveGasPrice) {
    return effectiveGasPrice.compareTo(minGasPrice) < 0;
  }

  /**
   * Adds an accepted free transaction's gas limit to its sender's block and epoch counters. Called
   * by the transaction processor right after {@link #check} passed, for a transaction below the
   * minimum price; it changes state, so it is part of consensus.
   *
   * @param world the transaction's world updater
   * @param transaction the transaction
   * @param blockNumber the number of the block the transaction goes into
   */
  public void record(
      final WorldUpdater world,
      final Transaction transaction,
      final Wei effectiveGasPrice,
      final long timestamp,
      final long blockNumber) {
    final Source source =
        decide(world, transaction, effectiveGasPrice, timestamp, blockNumber).source();
    final MutableAccount registryAccount = world.getAccount(registry);
    if (registryAccount == null || source == null || source == Source.PAID) {
      return;
    }
    final Address sender = transaction.getSender();
    final long gas = transaction.getGasLimit();
    if (source == Source.QUOTA) {
      add(registryAccount, usageSlot(sender, BLOCK_USAGE_TAG), blockNumber, gas);
      add(registryAccount, usageSlot(sender, EPOCH_USAGE_TAG), epochOf(world, blockNumber), gas);
      return;
    }
    // drawn from the allowance: lower what is left in the registry's own word, and count the block
    final UInt256 slot = allowanceSlot(sender);
    final BigInteger packed = registryAccount.getStorageValue(slot).toUnsignedBigInteger();
    final long remaining = packed.and(U64_MASK).longValue();
    final BigInteger left = BigInteger.valueOf(Math.max(0L, remaining - gas));
    registryAccount.setStorageValue(slot, UInt256.valueOf(packed.andNot(U64_MASK).or(left)));
    add(registryAccount, usageSlot(sender, ALLOWANCE_BLOCK_USAGE_TAG), blockNumber, gas);
  }

  private static void add(
      final MutableAccount account, final UInt256 slot, final long period, final long gas) {
    final BigInteger stored = account.getStorageValue(slot).toUnsignedBigInteger();
    final long storedPeriod = stored.shiftRight(128).and(U64_MASK).longValue();
    final long used = storedPeriod == period ? stored.and(U128_MASK).longValue() : 0L;
    final long total = used > Long.MAX_VALUE - gas ? Long.MAX_VALUE : used + gas;
    account.setStorageValue(
        slot,
        UInt256.valueOf(BigInteger.valueOf(period).shiftLeft(128).or(BigInteger.valueOf(total))));
  }

  private long usage(
      final WorldView world, final Address sender, final Bytes tag, final long period) {
    final Account registryAccount = world.get(registry);
    if (registryAccount == null) {
      return 0L;
    }
    final BigInteger stored =
        registryAccount.getStorageValue(usageSlot(sender, tag)).toUnsignedBigInteger();
    final long storedPeriod = stored.shiftRight(128).and(U64_MASK).longValue();
    return storedPeriod == period ? stored.and(U128_MASK).longValue() : 0L;
  }

  /** The epoch a block belongs to, from the registry's epoch length (1 when it is unset). */
  private long epochOf(final WorldView world, final long blockNumber) {
    final Account registryAccount = world.get(registry);
    if (registryAccount == null) {
      return blockNumber;
    }
    final long epochBlocks =
        registryAccount
            .getStorageValue(DEFAULTS_SLOT)
            .toUnsignedBigInteger()
            .shiftRight(128)
            .and(U64_MASK)
            .longValue();
    return epochBlocks <= 0 ? blockNumber : blockNumber / epochBlocks;
  }

  /**
   * Slot of a sender's usage counter: keccak256(tag ++ pad32(sender)). The tag makes it distinct
   * from every slot that Solidity derives (those hash 64 bytes).
   *
   * @param sender the sender
   * @param tag which counter
   * @return the slot key
   */
  static UInt256 usageSlot(final Address sender, final Bytes tag) {
    return UInt256.fromBytes(
        Hash.hash(Bytes.concatenate(tag, Bytes32.leftPad(sender.getBytes()))).getBytes());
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
   * Reads a sender's allowance from the registry's storage.
   *
   * @param world state to read
   * @param account the sender
   * @return the decoded allowance (none when the registry is missing)
   */
  public Allowance readAllowance(final WorldView world, final Address account) {
    final Account registryAccount = world.get(registry);
    if (registryAccount == null) {
      return Allowance.NONE;
    }
    final BigInteger packed =
        registryAccount.getStorageValue(allowanceSlot(account)).toUnsignedBigInteger();
    return new Allowance(
        packed.and(U64_MASK).longValue(),
        packed.shiftRight(64).and(U64_MASK).longValue(),
        packed.shiftRight(128).and(U64_MASK).longValue(),
        packed.shiftRight(192).and(U64_MASK).longValue());
  }

  /**
   * Storage slot of {@code _allowances[account]}: keccak256(pad32(account) ++ pad32(5)).
   *
   * @param account the sender
   * @return the slot key
   */
  public static UInt256 allowanceSlot(final Address account) {
    final Bytes key =
        Bytes.concatenate(
            Bytes32.leftPad(account.getBytes()), Bytes32.leftPad(ALLOWANCES_SLOT.toBytes()));
    return UInt256.fromBytes(Hash.hash(key).getBytes());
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
  /**
   * A decoded allowance: a one-off budget of free gas over a time window.
   *
   * @param remaining gas left
   * @param gasPerBlock at most this much per block (0 means no cap)
   * @param validFrom unix time it starts
   * @param validUntil unix time it ends (inclusive)
   */
  public record Allowance(long remaining, long gasPerBlock, long validFrom, long validUntil) {
    static final Allowance NONE = new Allowance(0, 0, 0, 0);

    /**
     * Whether the allowance applies at a block time.
     *
     * @param timestamp block timestamp
     * @return true when some gas is left and the time is within the window
     */
    public boolean activeAt(final long timestamp) {
      return remaining > 0
          && Long.compareUnsigned(timestamp, validFrom) >= 0
          && Long.compareUnsigned(timestamp, validUntil) <= 0;
    }
  }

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
