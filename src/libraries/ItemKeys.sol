// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Enum} from "../interfaces/Enum.sol";
import {ISafeFirewallGuard} from "../interfaces/ISafeFirewallGuard.sol";

/// @title ItemKeys
/// @notice The one place every timelock key is derived (ADR 0023 D6 amendment). Each key is
///         `keccak256(abi.encode(family, fields...))`. The first word is the family, so two
///         families never share a preimage. The guard and GuardPolicy both compile this library in,
///         so there is one implementation of each formula.
library ItemKeys {
    function escape() internal pure returns (bytes32) {
        return keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.ESCAPE));
    }

    function guardian() internal pure returns (bytes32) {
        return keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.GUARDIAN));
    }

    /// @dev `enableModule(m)` items, advanced by a successful `disableModule(m)` (I5.17).
    function module(address m) internal pure returns (bytes32) {
        return keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.MODULE, m));
    }

    function exactCall(address target, Enum.Operation operation, bytes memory data) internal pure returns (bytes32) {
        return keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.EXACT_CALL, target, operation, data));
    }

    function allowEntry(address target, bytes4 selector) internal pure returns (bytes32) {
        return keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.ALLOW_ENTRY, target, selector));
    }

    function valueRecipient(address target) internal pure returns (bytes32) {
        return keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.VALUE_RECIPIENT, target));
    }

    /// @dev Approval spenders (ADR 0004 amendment).
    function spender(address token, address spender_) internal pure returns (bytes32) {
        return keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.SPENDER, token, spender_));
    }

    /// @dev Outflow caps, advanced by `lowerCaps` (ADR 0012 amendment). `address(0)` is ETH.
    function cap(address token) internal pure returns (bytes32) {
        return keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.CAP, token));
    }

    /// @dev Registry items for an upgrade authority (ADR 0025 Phase 8 amendment).
    function authority(address authority_) internal pure returns (bytes32) {
        return keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.AUTHORITY, authority_));
    }

    /// @dev Every upgrade item for `target`; advanced by deregistration (ADR 0011 amendment, 8.Q1).
    function upgrade(address target) internal pure returns (bytes32) {
        return keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.UPGRADE, target));
    }
}
