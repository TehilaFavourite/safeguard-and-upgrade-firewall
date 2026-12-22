// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {OutflowMap} from "../../src/libraries/OutflowMap.sol";
import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";

/// @notice Drives the library directly. Each scenario runs inside one call, because the test
///         runner doesn't keep transient storage across the test contract's separate calls.
contract OutflowMapHarness {
    function addAll(address[] calldata tokens, uint256[] calldata amounts) public {
        for (uint256 i = 0; i < tokens.length; i++) {
            OutflowMap.add(tokens[i], amounts[i]);
        }
    }

    function read() public view returns (address[] memory listed, uint256[] memory totals) {
        uint256 n = OutflowMap.count();
        listed = new address[](n);
        totals = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            (listed[i], totals[i]) = OutflowMap.at(i);
        }
    }

    function addAllThenRead(address[] calldata tokens, uint256[] calldata amounts)
        external
        returns (address[] memory, uint256[] memory)
    {
        addAll(tokens, amounts);
        return read();
    }

    /// @dev Adds, clears, then adds again.
    function addClearAdd(address[] calldata tokens, uint256[] calldata amounts)
        external
        returns (uint256 countAfterClear, address[] memory listed, uint256[] memory totals)
    {
        addAll(tokens, amounts);
        OutflowMap.clear();
        countAfterClear = OutflowMap.count();
        addAll(tokens, amounts);
        (listed, totals) = read();
    }

    /// @dev Junk in the low slots, where the compiler puts the typed `transient` variables, then a
    ///      full add / read / clear cycle.
    function collisionProbe(uint256 lowSlots, uint256 junk, address[] calldata tokens, uint256[] calldata amounts)
        external
        returns (uint256 countBefore, uint256 lastTotal, bool lowIntact)
    {
        for (uint256 i = 0; i < lowSlots; i++) {
            uint256 v = junk ^ i;
            assembly {
                tstore(i, v)
            }
        }
        countBefore = OutflowMap.count();
        addAll(tokens, amounts);
        (, lastTotal) = OutflowMap.at(tokens.length - 1);
        OutflowMap.clear();
        lowIntact = _lowEqual(lowSlots, junk, false);
    }

    function lowSlotsAfterAdd(uint256 lowSlots, address[] calldata tokens, uint256[] calldata amounts)
        external
        returns (bool lowZero)
    {
        addAll(tokens, amounts);
        lowZero = _lowEqual(lowSlots, 0, true);
    }

    function _lowEqual(uint256 n, uint256 junk, bool zero) private view returns (bool) {
        for (uint256 i = 0; i < n; i++) {
            uint256 v;
            assembly {
                v := tload(i)
            }
            if (v != (zero ? 0 : junk ^ i)) return false;
        }
        return true;
    }
}

/// @notice O11 (ADR 0005 and its Phase 7 note).
contract OutflowMapTest is Test {
    /// @dev The guard has about twenty typed transient variables, all value types of at most 32
    ///      bytes, so they sit well inside the first 256 slots.
    uint256 internal constant LOW_SLOTS = 256;

    OutflowMapHarness internal map;

    function setUp() public {
        map = new OutflowMapHarness();
    }

    function _distinct(uint256 n, uint256 firstAmount) internal pure returns (address[] memory t, uint256[] memory a) {
        t = new address[](n);
        a = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            t[i] = address(uint160(0x1000 + i));
            a[i] = firstAmount + i;
        }
    }

    function test_TransientMap_EightTokensAccepted() public {
        (address[] memory t, uint256[] memory a) = _distinct(8, 1);
        (address[] memory listed, uint256[] memory totals) = map.addAllThenRead(t, a);
        assertEq(listed.length, 8, "count");
        for (uint256 i = 0; i < 8; i++) {
            assertEq(listed[i], t[i], "token");
            assertEq(totals[i], a[i], "amount");
        }
    }

    function test_TransientMap_NinthTokenRevertsTooManyTokens() public {
        (address[] memory t, uint256[] memory a) = _distinct(9, 1);
        vm.expectRevert(abi.encodeWithSelector(ISafeFirewallGuard.TooManyTokens.selector, 8));
        map.addAll(t, a);
    }

    function test_TransientMap_EthCountsAsToken() public {
        (address[] memory t, uint256[] memory a) = _distinct(8, 1);
        t[0] = address(0);
        (address[] memory listed,) = map.addAllThenRead(t, a);
        assertEq(listed.length, 8, "ETH is one of the eight");
        (address[] memory nine, uint256[] memory nineAmounts) = _distinct(9, 1);
        nine[0] = address(0);
        vm.expectRevert(abi.encodeWithSelector(ISafeFirewallGuard.TooManyTokens.selector, 8));
        map.addAll(nine, nineAmounts);
    }

    function test_TransientMap_NoCollisionWithTypedTransientVars() public {
        (address[] memory t, uint256[] memory a) = _distinct(8, 100);
        (uint256 countBefore, uint256 lastTotal, bool lowIntact) =
            map.collisionProbe(LOW_SLOTS, uint256(keccak256("junk")), t, a);
        assertEq(countBefore, 0, "low slots don't look like map state");
        assertEq(lastTotal, a[7], "map reads back through the junk");
        assertTrue(lowIntact, "the map never wrote a low slot");
    }

    function test_TransientMap_DoesNotWriteLowSlots() public {
        (address[] memory t, uint256[] memory a) = _distinct(8, 100);
        assertTrue(map.lowSlotsAfterAdd(LOW_SLOTS, t, a), "low slots untouched");
    }

    /// @dev Tokens drawn from a set of four, so repeats accumulate.
    function testFuzz_TransientMap_AddAndReadBack(uint8[12] memory picks, uint64[12] memory amounts) public {
        address[] memory t = new address[](12);
        uint256[] memory a = new uint256[](12);
        uint256[4] memory expected;
        bool[4] memory seen;
        uint256 distinct;
        address[4] memory order;
        for (uint256 i = 0; i < 12; i++) {
            uint256 k = picks[i] % 4;
            t[i] = address(uint160(0x2000 + k));
            a[i] = amounts[i];
            expected[k] += amounts[i];
            if (!seen[k]) {
                seen[k] = true;
                order[distinct++] = t[i];
            }
        }
        (uint256 countAfterClear, address[] memory listed, uint256[] memory totals) = map.addClearAdd(t, a);
        assertEq(countAfterClear, 0, "cleared");
        assertEq(listed.length, distinct, "distinct count");
        for (uint256 i = 0; i < distinct; i++) {
            assertEq(listed[i], order[i], "first-seen order");
            assertEq(totals[i], expected[uint160(listed[i]) - 0x2000], "sum, fresh after clear");
        }
    }
}
