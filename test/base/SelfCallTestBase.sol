// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {IFallbackManager} from "safe-smart-account/contracts/interfaces/IFallbackManager.sol";
import {IModuleManager} from "safe-smart-account/contracts/interfaces/IModuleManager.sol";
import {IOwnerManager} from "safe-smart-account/contracts/interfaces/IOwnerManager.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {TimelockTestBase} from "./TimelockTestBase.sol";

/// @notice Helpers for the Phase 5 self-call suites (ADR 0016, ADR 0024).
abstract contract SelfCallTestBase is TimelockTestBase {
    // SENTINEL_OWNERS, lib/safe-smart-account/contracts/base/OwnerManager.sol:17
    address internal constant SENTINEL_OWNERS = address(0x1);
    // keccak256("fallback_manager.handler.address"), lib/safe-smart-account/contracts/base/FallbackManager.sol:13
    bytes32 internal constant FALLBACK_HANDLER_SLOT =
        0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;
    // ADR 0020, D3
    uint256 internal constant MAX_MODULES = 16;

    // ---------------------------------------------------------------- calldata (one per timelocked function)

    function _enableModuleData(address m) internal pure returns (bytes memory) {
        return abi.encodeCall(IModuleManager.enableModule, (m));
    }

    function _disableModuleData(address prev, address m) internal pure returns (bytes memory) {
        return abi.encodeCall(IModuleManager.disableModule, (prev, m));
    }

    function _setFallbackHandlerData(address h) internal pure returns (bytes memory) {
        return abi.encodeCall(IFallbackManager.setFallbackHandler, (h));
    }

    function _changeThresholdData(uint256 t) internal pure returns (bytes memory) {
        return abi.encodeCall(IOwnerManager.changeThreshold, (t));
    }

    function _addOwnerData(address o, uint256 t) internal pure returns (bytes memory) {
        return abi.encodeCall(IOwnerManager.addOwnerWithThreshold, (o, t));
    }

    function _removeOwnerData(address prev, address o, uint256 t) internal pure returns (bytes memory) {
        return abi.encodeCall(IOwnerManager.removeOwner, (prev, o, t));
    }

    function _swapOwnerData(address prev, address oldOwner, address newOwner) internal pure returns (bytes memory) {
        return abi.encodeCall(IOwnerManager.swapOwner, (prev, oldOwner, newOwner));
    }

    // ---------------------------------------------------------------- queue and execute

    /// @dev Queues `data` through the signed path and returns the item id from the `Queued` event.
    function _queueSelfCall(bytes memory data) internal returns (bytes32 id) {
        vm.recordLogs();
        assertTrue(
            _execSigned(
                address(guard),
                0,
                abi.encodeCall(
                    ISafeFirewallGuard.queue, (ISafeFirewallGuard.ItemKind.EXACT_CALL, _selfCallPayload(data))
                ),
                Enum.Operation.Call
            ),
            "queue(EXACT_CALL) failed"
        );
        id = _queuedId(vm.getRecordedLogs());
    }

    function _queueSelfCallExpectRevert(bytes memory data, bytes memory err) internal {
        _execSignedExpectRevert(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.queue, (ISafeFirewallGuard.ItemKind.EXACT_CALL, _selfCallPayload(data))),
            Enum.Operation.Call,
            err
        );
    }

    function _mature() internal {
        vm.warp(block.timestamp + ESCAPE_DELAY);
    }

    /// @dev Signs and executes `data` as a top-level Call to the Safe.
    function _execSelf(bytes memory data) internal returns (bool) {
        return _execSigned(address(safe), 0, data, Enum.Operation.Call);
    }

    function _execSelfExpectRevert(bytes memory data, bytes memory err) internal {
        _execSignedExpectRevert(address(safe), 0, data, Enum.Operation.Call, err);
    }

    function _queueAndMature(bytes memory data) internal returns (bytes32 id) {
        id = _queueSelfCall(data);
        _mature();
    }

    // ---------------------------------------------------------------- expected errors

    function _notAllowed(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ISafeFirewallGuard.SelfCallNotAllowed.selector, selector);
    }

    function _notQueued(bytes memory data) internal view returns (bytes memory) {
        return abi.encodeWithSelector(ISafeFirewallGuard.CallNotQueued.selector, _selfCallHash(data));
    }

    function _notCanonical(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ISafeFirewallGuard.SelfCallNotCanonical.selector, selector);
    }

    function _notTimelocked(bytes4 selector) internal view returns (bytes memory) {
        return abi.encodeWithSelector(
            ISafeFirewallGuard.CallNotTimelocked.selector, address(safe), uint8(Enum.Operation.Call), selector
        );
    }

    function _tooManyModules() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ISafeFirewallGuard.TooManyModules.selector, MAX_MODULES);
    }

    /// @dev The selector the guard reports: the first 4 bytes, zero-padded when shorter.
    function _selectorOf(bytes memory data) internal pure returns (bytes4) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return bytes4(data); // intended: first 4 bytes, zero-padded
    }

    // ---------------------------------------------------------------- state

    function _isModule(address m) internal view returns (bool) {
        return safe.isModuleEnabled(m);
    }

    function _assertConsumed(bytes32 id, bytes memory data) internal view {
        assertEq(uint8(_status(id)), uint8(ISafeFirewallGuard.ItemStatus.EXECUTED), "item not consumed");
        assertEq(guard.exposedPendingCall(_selfCallHash(data)), bytes32(0), "item still pending");
    }

    function _assertStillQueued(bytes32 id, bytes memory data) internal view {
        assertEq(uint8(_status(id)), uint8(ISafeFirewallGuard.ItemStatus.QUEUED), "item not queued");
        assertEq(guard.exposedPendingCall(_selfCallHash(data)), id, "item not pending");
    }

    /// @dev The Queued event's payload for the single Queued event in `logs`.
    function _queuedPayload(Vm.Log[] memory logs) internal view returns (bytes memory payload) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (
                logs[i].emitter == address(guard) && logs[i].topics.length > 0
                    && logs[i].topics[0] == ISafeFirewallGuard.Queued.selector
            ) {
                (,, payload) = abi.decode(logs[i].data, (uint64, uint64, bytes));
            }
        }
    }
}
