// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {GuardPolicy} from "../../src/GuardPolicy.sol";
import {UpgradeSelectors} from "../../src/libraries/UpgradeSelectors.sol";

/// @dev Exposes the guard's pre-filter, compiled from the same library as the guard (8.Q6).
contract UpgradeSelectorsHarness {
    function isUpgradeClass(bytes4 selector) external pure returns (bool) {
        return UpgradeSelectors.isUpgradeClass(selector);
    }
}

/// @notice Table T is one list shared by the guard's pre-filter and GuardPolicy's classifier
///         (ADR 0026 8.Q6; ADR 0006 Phase 8 amendment).
contract UpgradeSelectorsTest is Test {
    UpgradeSelectorsHarness internal harness;
    GuardPolicy internal policy;
    address internal constant SAFE = address(0x5afe);
    address internal constant TARGET = address(0xa117);
    address internal constant ARG = address(0xa76);

    function setUp() public {
        harness = new UpgradeSelectorsHarness();
        policy = new GuardPolicy();
    }

    /// @dev Canonical calldata for each selector, built from its signature.
    function _call(bytes4 s) internal pure returns (bytes memory) {
        if (s == UpgradeSelectors.UPGRADE_TO_AND_CALL) return abi.encodeWithSelector(s, ARG, hex"01");
        if (s == UpgradeSelectors.ADMIN_UPGRADE_AND_CALL) return abi.encodeWithSelector(s, ARG, ARG, hex"01");
        if (s == UpgradeSelectors.RENOUNCE_OWNERSHIP) return abi.encodeWithSelector(s);
        if (s == UpgradeSelectors.GRANT_ROLE || s == UpgradeSelectors.RENOUNCE_ROLE) {
            return abi.encodeWithSelector(s, bytes32("role"), ARG);
        }
        if (s == UpgradeSelectors.ADMIN_UPGRADE || s == UpgradeSelectors.CHANGE_PROXY_ADMIN) {
            return abi.encodeWithSelector(s, ARG, ARG);
        }
        return abi.encodeWithSelector(s, ARG);
    }

    function _hasImpl(bytes4 s) internal pure returns (bool) {
        return s == UpgradeSelectors.UPGRADE_TO || s == UpgradeSelectors.UPGRADE_TO_AND_CALL
            || s == UpgradeSelectors.ADMIN_UPGRADE || s == UpgradeSelectors.ADMIN_UPGRADE_AND_CALL;
    }

    function test_UpgradeSelectors_EveryTableSelectorPrefilteredAndClassified() public view {
        bytes4[11] memory table = UpgradeSelectors.all();
        for (uint256 i = 0; i < table.length; i++) {
            assertTrue(harness.isUpgradeClass(table[i]), "pre-filter");
            bytes memory payload = abi.encode(
                TARGET, Enum.Operation.Call, _call(table[i]), _hasImpl(table[i]) ? bytes32(uint256(1)) : bytes32(0)
            );
            (GuardPolicy.ExactCallClass cls,, bytes4 selector,) = policy.decodeExactCall(payload, SAFE);
            assertEq(uint8(cls), uint8(GuardPolicy.ExactCallClass.UPGRADE), "classified as UPGRADE");
            assertEq(selector, table[i]);
        }
    }

    /// @dev The constants equal the selectors of their signatures (the `cast sig` list in ADR 0006).
    function test_UpgradeSelectors_MatchSignatures() public pure {
        assertEq(UpgradeSelectors.UPGRADE_TO, bytes4(keccak256("upgradeTo(address)")));
        assertEq(UpgradeSelectors.UPGRADE_TO_AND_CALL, bytes4(keccak256("upgradeToAndCall(address,bytes)")));
        assertEq(UpgradeSelectors.ADMIN_UPGRADE, bytes4(keccak256("upgrade(address,address)")));
        assertEq(UpgradeSelectors.ADMIN_UPGRADE_AND_CALL, bytes4(keccak256("upgradeAndCall(address,address,bytes)")));
        assertEq(UpgradeSelectors.CHANGE_ADMIN, bytes4(keccak256("changeAdmin(address)")));
        assertEq(UpgradeSelectors.CHANGE_PROXY_ADMIN, bytes4(keccak256("changeProxyAdmin(address,address)")));
        assertEq(UpgradeSelectors.TRANSFER_OWNERSHIP, bytes4(keccak256("transferOwnership(address)")));
        assertEq(UpgradeSelectors.GRANT_ROLE, bytes4(keccak256("grantRole(bytes32,address)")));
        assertEq(UpgradeSelectors.BEGIN_DEFAULT_ADMIN_TRANSFER, bytes4(keccak256("beginDefaultAdminTransfer(address)")));
        assertEq(UpgradeSelectors.RENOUNCE_OWNERSHIP, bytes4(keccak256("renounceOwnership()")));
        assertEq(UpgradeSelectors.RENOUNCE_ROLE, bytes4(keccak256("renounceRole(bytes32,address)")));
    }

    function testFuzz_UpgradeSelectors_OtherSelectorsNotUpgradeClass(bytes4 s) public view {
        bytes4[11] memory table = UpgradeSelectors.all();
        for (uint256 i = 0; i < table.length; i++) {
            vm.assume(s != table[i]);
        }
        assertFalse(harness.isUpgradeClass(s));
    }
}
