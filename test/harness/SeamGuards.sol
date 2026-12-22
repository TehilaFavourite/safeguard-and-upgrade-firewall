// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Enum} from "../../src/interfaces/Enum.sol";

import {SafeFirewallGuardHarness} from "./SafeFirewallGuardHarness.sol";
import {SafeSlots} from "../../src/libraries/SafeSlots.sol";
import {CallViewReader} from "../../src/libraries/CallViewReader.sol";

// Test-only guards that override the two `internal virtual` seams (ADR 0020, D1). Nothing in `src/`
// may override these seams; `script/check-seam-overrides.sh` enforces that.

/// @notice Pre-check only: the protected-state comparison is disabled (Phase 2, I2.19).
contract PreCheckOnlyGuard is SafeFirewallGuardHarness {
    constructor(FirewallConfig memory config) SafeFirewallGuardHarness(config) {}

    function _compareProtectedState() internal view override {}
}

/// @notice Post-check only: the delegatecall and self-call policy (`_checkCall`) is disabled (Phase 2, I2.20, I2.13, I2.15).
contract PostCheckOnlyGuard is SafeFirewallGuardHarness {
    constructor(FirewallConfig memory config) SafeFirewallGuardHarness(config) {}

    function _checkCall(address, uint256, CallViewReader.CallView memory, Enum.Operation, ExecutionPath)
        internal
        view
        override
    {}
}

/// @notice Both seams always revert. R2 must still pass (I2.5).
contract PolicyAlwaysRevertsGuard is SafeFirewallGuardHarness {
    error SeamForcedRevert();

    /// @dev Always true. It is an immutable rather than a literal so the compiler can't prove the
    ///      revert is unconditional and flag the guard's code after each seam call as unreachable.
    bool private immutable FORCE_REVERT = true;

    constructor(FirewallConfig memory config) SafeFirewallGuardHarness(config) {}

    function _checkCall(address, uint256, CallViewReader.CallView memory, Enum.Operation, ExecutionPath)
        internal
        view
        override
    {
        if (FORCE_REVERT) revert SeamForcedRevert();
    }

    function _compareProtectedState() internal view override {
        if (FORCE_REVERT) revert SeamForcedRevert();
    }
}

/// @notice Reverts with `CompareRan` whenever the comparison runs, to prove it runs even when the
///         inner call failed (I2.14). A revert marker is used because the seam is `view`, so an
///         override can't record anything.
///         Unarmed it runs the real comparison, so fixtures can be applied through the timelock
///         first (Phase 6, I1.11 flip); the test arms it before the execution under test.
contract CompareSpyGuard is SafeFirewallGuardHarness {
    error CompareRan();

    bool private _armed;

    constructor(FirewallConfig memory config) SafeFirewallGuardHarness(config) {}

    function arm() external {
        _armed = true;
    }

    function _compareProtectedState() internal view override {
        if (_armed) revert CompareRan();
        super._compareProtectedState();
    }
}

/// @notice UNSAFE ORDER, test only: the operation policy is disabled, and the comparison reads the owner
///         list WITHOUT checking the singleton first. That lets an attacker singleton's getter run
///         inside the post-check, to prove the read is a STATICCALL and re-entry can't change state
///         (ADR 0020, decision 7). The production guard never does this.
contract UnsafeOrderGuard is SafeFirewallGuardHarness {
    constructor(FirewallConfig memory config) SafeFirewallGuardHarness(config) {}

    function _checkCall(address, uint256, CallViewReader.CallView memory, Enum.Operation, ExecutionPath)
        internal
        view
        override
    {}

    function _compareProtectedState() internal view override {
        SafeSlots.ownersHash(SAFE);
    }
}
