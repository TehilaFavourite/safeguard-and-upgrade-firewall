// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {IGuardManager} from "safe-smart-account/contracts/interfaces/IGuardManager.sol";
import {IModuleManager} from "safe-smart-account/contracts/interfaces/IModuleManager.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {FirewallTestBase} from "./FirewallTestBase.sol";
import {SafeFirewallGuardHarness} from "../harness/SafeFirewallGuardHarness.sol";

/// @notice Helpers for the Phase 4 timelock, escape and guardian suites (ADR 0023).
abstract contract TimelockTestBase is FirewallTestBase {
    /// @dev A replacement guard bound to the same Safe, with a different guardian (so a different address).
    function _replacement(string memory label) internal returns (SafeFirewallGuardHarness) {
        ISafeFirewallGuard.FirewallConfig memory cfg = _config();
        cfg.guardian = _eoa(label);
        return new SafeFirewallGuardHarness(cfg);
    }

    function _queueEscape(address target, bytes32 codehash) internal returns (bytes32 id) {
        vm.recordLogs();
        assertTrue(
            _execSigned(
                address(guard),
                0,
                abi.encodeCall(ISafeFirewallGuard.queueEscape, (target, codehash)),
                Enum.Operation.Call
            ),
            "queueEscape failed"
        );
        id = _queuedId(vm.getRecordedLogs());
    }

    function _queueGuardianChange(address newGuardian) internal returns (bytes32 id) {
        vm.recordLogs();
        assertTrue(
            _execSigned(
                address(guard),
                0,
                abi.encodeCall(
                    ISafeFirewallGuard.queue, (ISafeFirewallGuard.ItemKind.GUARDIAN_CHANGE, abi.encode(newGuardian))
                ),
                Enum.Operation.Call
            ),
            "queue(GUARDIAN_CHANGE) failed"
        );
        id = _queuedId(vm.getRecordedLogs());
    }

    function _setModuleGuardData(address x) internal pure returns (bytes memory) {
        return abi.encodeCall(IModuleManager.setModuleGuard, (x));
    }

    function _setGuardData(address x) internal pure returns (bytes memory) {
        return abi.encodeCall(IGuardManager.setGuard, (x));
    }

    /// @dev The full replacement, in the enforced order (ADR 0014).
    function _executeEscape(address x) internal {
        assertTrue(_execSigned(address(safe), 0, _setModuleGuardData(x), Enum.Operation.Call), "setModuleGuard step");
        assertTrue(_execSigned(address(safe), 0, _setGuardData(x), Enum.Operation.Call), "setGuard step");
    }

    function _status(bytes32 id) internal view returns (ISafeFirewallGuard.ItemStatus) {
        return guard.getItem(id).status;
    }
}
