// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ISafeFirewallGuard} from "../interfaces/ISafeFirewallGuard.sol";

/// @title BucketMath
/// @notice Token-bucket arithmetic (ADR 0012 and its Phase 7 amendment). Internal, so it is compiled
///         into the guard: inlined it is 96 B smaller than a STATICCALL to GuardPolicy, and plain ETH
///         transfers never call the policy (ADR 0026 P.Q1, 7.Q5).
library BucketMath {
    /// @dev A bucket refills its whole cap over this period (ADR 0012).
    uint256 internal constant REFILL_PERIOD = 1 days;

    /// @notice A cap change: settle at the old rate, then clamp to the new cap. Time carried by an
    ///         earlier rounding is discarded, so the new rate never applies to time before the change.
    function settle(uint256 cap, uint256 level, uint256 updatedAt, uint256 nowTs, uint256 newCap)
        internal
        pure
        returns (uint256 newLevel, uint256 newUpdatedAt)
    {
        (newLevel,) = _refill(cap, level, updatedAt, nowTs);
        if (newLevel > newCap) newLevel = newCap;
        newUpdatedAt = nowTs;
    }

    /// @notice A post-check debit: settle, then take `amount`. Reverts `TokenNotCapped` when the cap
    ///         is 0, even for amount 0 (7.Q1), and `OutflowExceedsCap` above the settled level.
    function debit(address token, uint256 cap, uint256 level, uint256 updatedAt, uint256 nowTs, uint256 amount)
        internal
        pure
        returns (uint256 newLevel, uint256 newUpdatedAt)
    {
        if (cap == 0) revert ISafeFirewallGuard.TokenNotCapped(token);
        (newLevel, newUpdatedAt) = _refill(cap, level, updatedAt, nowTs);
        if (amount > newLevel) revert ISafeFirewallGuard.OutflowExceedsCap(token, amount, newLevel);
        newLevel -= amount;
    }

    /// @dev Linear refill at `cap` per REFILL_PERIOD, rounded down. A full bucket restarts the clock.
    ///      Otherwise the clock moves forward only by the time the credited units used, rounded up,
    ///      so the rest carries to the next settlement: a small cap still refills when settled often,
    ///      and the total credited never exceeds `cap * elapsed / REFILL_PERIOD`.
    ///      Overflow: caps are stored in 192 bits and `elapsed < REFILL_PERIOD < 2^17`.
    function _refill(uint256 cap, uint256 level, uint256 updatedAt, uint256 nowTs)
        private
        pure
        returns (uint256, uint256)
    {
        if (level >= cap) return (cap, nowTs);
        uint256 elapsed = nowTs - updatedAt;
        if (elapsed >= REFILL_PERIOD) return (cap, nowTs);
        uint256 refill = cap * elapsed / REFILL_PERIOD;
        if (refill >= cap - level) return (cap, nowTs);
        // The time the whole units used, rounded up (the multiplication after the division is the
        // point: it recovers that time from the rounded-down refill).
        uint256 used = (refill * REFILL_PERIOD + cap - 1) / cap;
        return (level + refill, updatedAt + used);
    }
}
