// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {SelfCallTestBase} from "./SelfCallTestBase.sol";
import {UpgradeAuthority, ImplV2, ImplV3} from "../mocks/UpgradeMocks.sol";

/// @notice Helpers for the Phase 8 suites: the AUTHORITY registry, upgrade items and table T
///         (ADR 0006, 0011, 0015 and 0025 Phase 8 amendments).
abstract contract UpgradeTestBase is SelfCallTestBase {
    uint256 internal constant UPGRADE_MIN_DELAY = 7 days; // ADR 0011
    uint256 internal constant EXIT_MARGIN = 24 hours; // ADR 0011
    uint256 internal constant MAX_PERIOD = 365 days; // 8.Q5
    uint256 internal constant T_COUNT = 11;

    UpgradeAuthority internal authority;
    address internal impl2;
    address internal impl3;

    function setUp() public virtual override {
        super.setUp();
        authority = new UpgradeAuthority(address(safe));
        impl2 = address(new ImplV2());
        impl3 = address(new ImplV3());
    }

    // ---------------------------------------------------------------- registry

    function _authorityPayload(address a, uint256 period) internal pure returns (bytes memory) {
        return abi.encode(a, period);
    }

    function _upgradeDelay(uint256 period) internal pure returns (uint256) {
        return period + EXIT_MARGIN > UPGRADE_MIN_DELAY ? period + EXIT_MARGIN : UPGRADE_MIN_DELAY;
    }

    /// @dev Queues an AUTHORITY item through the signed path and returns its id.
    function _queueAuthority(address a, uint256 period) internal returns (bytes32 id) {
        id = _queueKind(ISafeFirewallGuard.ItemKind.AUTHORITY, _authorityPayload(a, period));
    }

    /// @dev Registers `a` with `period` through the real 48h timelock (a first registration).
    function _register(address a, uint256 period) internal {
        bytes32 id = _queueAuthority(a, period);
        vm.warp(block.timestamp + CONFIG_DELAY);
        _executeItem(id);
    }

    function _deregister(address a) internal returns (bool) {
        return _execSigned(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.remove, (ISafeFirewallGuard.ItemKind.AUTHORITY, abi.encode(_one(a)))),
            Enum.Operation.Call
        );
    }

    // ---------------------------------------------------------------- generic queue and execute

    function _queueKind(ISafeFirewallGuard.ItemKind kind, bytes memory payload) internal returns (bytes32 id) {
        vm.recordLogs();
        assertTrue(
            _execSigned(
                address(guard), 0, abi.encodeCall(ISafeFirewallGuard.queue, (kind, payload)), Enum.Operation.Call
            ),
            "queue failed"
        );
        id = _queuedId(vm.getRecordedLogs());
    }

    function _queueKindExpectRevert(ISafeFirewallGuard.ItemKind kind, bytes memory payload, bytes memory err) internal {
        _execSignedExpectRevert(
            address(guard), 0, abi.encodeCall(ISafeFirewallGuard.queue, (kind, payload)), Enum.Operation.Call, err
        );
    }

    function _executeItem(bytes32 id) internal {
        assertTrue(
            _execSigned(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.execute, (id)), Enum.Operation.Call),
            "execute failed"
        );
    }

    function _executeItemExpectRevert(bytes32 id, bytes memory err) internal {
        _execSignedExpectRevert(
            address(guard), 0, abi.encodeCall(ISafeFirewallGuard.execute, (id)), Enum.Operation.Call, err
        );
    }

    // ---------------------------------------------------------------- upgrade items

    /// @dev The UPGRADE-class payload (8.Q2): `abi.encode(target, Call, data, implCodehash)`.
    function _upgradePayload(address target, bytes memory data, bytes32 implCodehash)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(target, Enum.Operation.Call, data, implCodehash);
    }

    function _callHash(address target, Enum.Operation op, bytes memory data) internal pure returns (bytes32) {
        return keccak256(abi.encode(target, op, data));
    }

    /// @dev Queues an upgrade of `authority` with `data`, binding `impl`'s current codehash (or 0).
    function _queueUpgrade(bytes memory data, address impl) internal returns (bytes32) {
        return _queueKind(
            ISafeFirewallGuard.ItemKind.EXACT_CALL,
            _upgradePayload(address(authority), data, impl == address(0) ? bytes32(0) : impl.codehash)
        );
    }

    function _queueUpgradeExpectRevert(bytes memory payload, bytes memory err) internal {
        _queueKindExpectRevert(ISafeFirewallGuard.ItemKind.EXACT_CALL, payload, err);
    }

    function _execUpgrade(bytes memory data) internal returns (bool) {
        return _execSigned(address(authority), 0, data, Enum.Operation.Call);
    }

    function _execUpgradeExpectRevert(bytes memory data, bytes memory err) internal {
        _execSignedExpectRevert(address(authority), 0, data, Enum.Operation.Call, err);
    }

    function _upgradeToData(address impl) internal pure returns (bytes memory) {
        return abi.encodeCall(UpgradeAuthority.upgradeTo, (impl));
    }

    function _notQueuedUpgrade(bytes memory data) internal view returns (bytes memory) {
        return abi.encodeWithSelector(
            ISafeFirewallGuard.CallNotQueued.selector, _callHash(address(authority), Enum.Operation.Call, data)
        );
    }

    function _notRegistered(address target, bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ISafeFirewallGuard.UpgradeTargetNotRegistered.selector, target, selector);
    }

    function _notAllowedUpgrade(address target, bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ISafeFirewallGuard.UpgradeCallNotAllowed.selector, target, selector);
    }

    // ---------------------------------------------------------------- table T, one canonical call each

    /// @dev Canonical calldata for T selector `i` (the order of `UpgradeSelectors.all()`), and the
    ///      implementation it names (or 0).
    function _tCall(uint256 i) internal view returns (bytes memory data, address impl) {
        address a = _eoaView("t-arg");
        bytes32 role = keccak256("UPGRADER_ROLE");
        if (i == 0) return (abi.encodeCall(UpgradeAuthority.upgradeTo, (impl2)), impl2);
        if (i == 1) return (abi.encodeCall(UpgradeAuthority.upgradeToAndCall, (impl2, hex"c0ffee")), impl2);
        if (i == 2) return (abi.encodeCall(UpgradeAuthority.upgrade, (a, impl2)), impl2);
        if (i == 3) return (abi.encodeCall(UpgradeAuthority.upgradeAndCall, (a, impl2, hex"c0ffee")), impl2);
        if (i == 4) return (abi.encodeCall(UpgradeAuthority.changeAdmin, (a)), address(0));
        if (i == 5) return (abi.encodeCall(UpgradeAuthority.changeProxyAdmin, (a, a)), address(0));
        if (i == 6) return (abi.encodeCall(UpgradeAuthority.transferOwnership, (a)), address(0));
        if (i == 7) return (abi.encodeCall(UpgradeAuthority.grantRole, (role, a)), address(0));
        if (i == 8) return (abi.encodeCall(UpgradeAuthority.beginDefaultAdminTransfer, (a)), address(0));
        if (i == 9) return (abi.encodeCall(UpgradeAuthority.renounceOwnership, ()), address(0));
        return (abi.encodeCall(UpgradeAuthority.renounceRole, (role, a)), address(0));
    }

    function _eoaView(string memory label) internal pure returns (address) {
        return address(uint160(uint256(keccak256(bytes(label)))));
    }
}
