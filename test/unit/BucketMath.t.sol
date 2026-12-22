// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {BucketMath} from "../../src/libraries/BucketMath.sol";
import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";

/// @notice Calls the internal library externally, so reverts can be expected.
contract BucketMathHarness {
    function settle(uint256 cap, uint256 level, uint256 updatedAt, uint256 nowTs, uint256 newCap)
        external
        pure
        returns (uint256, uint256)
    {
        return BucketMath.settle(cap, level, updatedAt, nowTs, newCap);
    }

    function debit(address token, uint256 cap, uint256 level, uint256 updatedAt, uint256 nowTs, uint256 amount)
        external
        pure
        returns (uint256, uint256)
    {
        return BucketMath.debit(token, cap, level, updatedAt, nowTs, amount);
    }
}

/// @notice O8 and O9 at the arithmetic level (ADR 0012 and its Phase 7 amendment). BucketMath is
///         compiled into the guard, which only stores the result (7.Q5).
contract BucketMathTest is Test {
    uint256 internal constant DAY = 1 days;
    uint256 internal constant MAX_CAP = type(uint192).max;
    uint256 internal constant T0 = 1_700_000_000;
    address internal constant TOKEN = address(0xBEEF);

    BucketMathHarness internal math;

    function setUp() public {
        math = new BucketMathHarness();
    }

    /// @dev The largest amount a debit at `nowTs` can take: the settled level.
    function _available(uint256 cap, uint256 level, uint256 updatedAt, uint256 nowTs) internal view returns (uint256) {
        (uint256 settled,) = math.settle(cap, level, updatedAt, nowTs, cap);
        return settled;
    }

    function testFuzz_Bucket_PerTxNeverExceedsCap(
        uint256 cap,
        uint256 level,
        uint256 updatedAt,
        uint256 elapsed,
        uint256 amount
    ) public view {
        cap = bound(cap, 1, MAX_CAP);
        level = bound(level, 0, cap);
        updatedAt = bound(updatedAt, 0, T0);
        elapsed = bound(elapsed, 0, 10 * 365 days);
        try math.debit(TOKEN, cap, level, updatedAt, updatedAt + elapsed, amount) returns (
            uint256 newLevel, uint256 newUpdatedAt
        ) {
            assertLe(amount, cap, "one transaction takes at most the cap");
            assertLe(newLevel, cap, "level never above the cap");
            assertLe(newUpdatedAt, updatedAt + elapsed, "updatedAt never in the future");
        } catch {}
    }

    /// @dev A greedy spender takes everything available at up to 8 moments inside one 24h window.
    function testFuzz_Bucket_Any24hWindowAtMost2xCap(
        uint256 cap,
        uint256 level,
        uint256 sinceUpdate,
        uint32[8] memory gaps
    ) public view {
        cap = bound(cap, 1, MAX_CAP);
        level = bound(level, 0, cap);
        uint256 updatedAt = T0 - bound(sinceUpdate, 0, 3 * DAY);
        uint256 t = T0;
        uint256 end = T0 + DAY;
        uint256 total;
        for (uint256 i = 0; i < gaps.length && t <= end; i++) {
            uint256 take = _available(cap, level, updatedAt, t);
            (level, updatedAt) = math.debit(TOKEN, cap, level, updatedAt, t, take);
            total += take;
            t += bound(gaps[i], 0, DAY);
        }
        assertLe(total, 2 * cap, "at most 2x cap in any 24h window");
    }

    /// @dev Without the carried time, `cap * step < 1 day` would round every refill down to 0, so a
    ///      Safe that transacts often would never get its small-cap bucket back.
    /// forge-config: default.fuzz.runs = 32
    function testFuzz_Bucket_SmallCapStillRefills(uint256 cap, uint256 step) public view {
        cap = bound(cap, 1, 200);
        step = bound(step, 60, 400);
        uint256 level = 0;
        uint256 updatedAt = T0;
        for (uint256 t = T0 + step; t <= T0 + 2 * DAY; t += step) {
            (level, updatedAt) = math.debit(TOKEN, cap, level, updatedAt, t, 0);
        }
        assertEq(level, cap, "refilled after two days of frequent settlements");
    }

    function test_Bucket_CapChangeDiscardsCarriedTime() public view {
        // cap 1/day, empty, 12h later: nothing credited yet, the 12h carries forward.
        (uint256 level, uint256 updatedAt) = math.debit(TOKEN, 1, 0, T0, T0 + DAY / 2, 0);
        assertEq(level, 0, "nothing whole yet");
        assertEq(updatedAt, T0, "the 12h carries");
        // Raising to 1e18/day must not credit those 12h at the new rate.
        (level, updatedAt) = math.settle(1, level, updatedAt, T0 + DAY / 2, 1e18);
        assertEq(level, 0, "no retroactive refill");
        assertEq(updatedAt, T0 + DAY / 2, "carried time discarded");
        assertEq(_available(1e18, level, updatedAt, T0 + DAY / 2 + 1), 1e18 / DAY, "one second at the new rate");
    }

    function test_Bucket_DebitOnUncappedReverts() public {
        vm.expectRevert(abi.encodeWithSelector(ISafeFirewallGuard.TokenNotCapped.selector, TOKEN));
        math.debit(TOKEN, 0, 0, T0, T0, 0);
    }

    function test_Bucket_DebitAboveLevelReverts() public {
        vm.expectRevert(abi.encodeWithSelector(ISafeFirewallGuard.OutflowExceedsCap.selector, TOKEN, 11, 10));
        math.debit(TOKEN, 100, 10, T0, T0, 11);
    }

    function test_Bucket_FullAfterADay() public view {
        assertEq(_available(100, 0, T0, T0 + DAY), 100, "exactly one day refills completely");
        assertEq(_available(100, 0, T0, T0 + DAY - 1), 99, "one second short");
    }
}
