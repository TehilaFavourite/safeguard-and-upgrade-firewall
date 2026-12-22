// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeFirewallGuard} from "../../src/SafeFirewallGuard.sol";
import {ItemKeys} from "../../src/libraries/ItemKeys.sol";

/// @notice Test-only subclass. Exposes internals that production code keeps internal:
///         - the transient path flag (invariant I1.8);
///         - the generic queue, the key-epoch advance and the executability check (Phase 4). Real
///           CONFIG items and key reductions arrive in Phases 6-8, so these let Phase 4 test the
///           mechanism itself (ADR 0023, D6);
///         - the pending escape and exact-call maps, which have no production views (ADR 0026, S.Q1).
contract SafeFirewallGuardHarness is SafeFirewallGuard {
    constructor(FirewallConfig memory config) SafeFirewallGuard(config) {}

    function exposedActivePath() external view returns (ExecutionPath) {
        return _activePath();
    }

    function exposedQueue(ItemKind kind, bytes32 key, bytes calldata payload) external returns (bytes32) {
        return _queue(kind, key, payload);
    }

    function exposedAdvanceKeyEpoch(bytes32 key) external {
        _advanceKeyEpoch(key);
    }

    function exposedRequireExecutable(bytes32 id) external view {
        _requireExecutable(id);
    }

    function exposedPendingEscape(address target) external view returns (bytes32) {
        return _pendingEscapes[target];
    }

    function exposedPendingCall(bytes32 callHash) external view returns (bytes32) {
        return _pendingCalls[callHash];
    }

    function exposedBucket(address token) external view returns (uint256 cap, uint256 level, uint256 updatedAt) {
        Bucket storage b = _buckets[token];
        return (b.cap, b.level, b.updatedAt);
    }

    // The getters lever 2 removed from production (ADR 0026 budget rule), for the tests only.

    function MULTISEND_CALL_ONLY() external view returns (address) {
        return _multiSendCallOnly;
    }

    function PERMIT2() external view returns (address) {
        return _permit2;
    }

    function POLICY() external view returns (address) {
        return address(_policy);
    }

    function expectedSingleton() external view returns (address) {
        return _expectedSingleton;
    }

    function guardian() external view returns (address) {
        return _guardian;
    }

    function keyEpoch(bytes32 key) external view returns (uint64) {
        return _keyEpochs[key];
    }

    function exposedDelays()
        external
        pure
        returns (uint256 escape, uint256 config, uint256 guardianChange, uint256 expiry)
    {
        return (ESCAPE_DELAY, CONFIG_DELAY, GUARDIAN_DELAY, EXPIRY_WINDOW);
    }

    /// @dev Phase 8: an authority's registered flag and stored (or kept) withdrawal period.
    function exposedAuthority(address a) external view returns (bool registered, uint256 period) {
        bytes32[5] storage words = _config[ItemKeys.authority(a)];
        return (words[0] != bytes32(0), uint256(words[1]));
    }
}
