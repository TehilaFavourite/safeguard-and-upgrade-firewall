// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IGuardFactory} from "./interfaces/IGuardFactory.sol";
import {ISafeFirewallGuard} from "./interfaces/ISafeFirewallGuard.sol";
import {SafeFirewallGuard} from "./SafeFirewallGuard.sol";

/// @title GuardFactory
/// @notice Permissionless, idempotent CREATE2 factory for per-Safe guards (ADR 0007).
/// @dev The caller supplies the guard's creation code and the factory checks it against
///      `GUARD_INITCODE_HASH` (docs/factory-size-plan.md). The guard's code is therefore only in this
///      contract's init code, not its runtime, and the guard gets the EIP-170 budget for itself.
contract GuardFactory is IGuardFactory {
    /// @inheritdoc IGuardFactory
    bytes32 public constant override VERSION = "safe-firewall-guard/v1";

    /// @inheritdoc IGuardFactory
    bytes32 public immutable override GUARD_INITCODE_HASH;

    /// @dev EIP-1014: address = keccak256(0xff ++ deployer ++ salt ++ keccak256(initCode))[12:].
    bytes1 private constant CREATE2_PREFIX = 0xff;

    /// @dev Computed here, not pinned as a literal: `type(...).creationCode` used in the constructor
    ///      lands in this contract's init code only, and the hash matches every build profile
    ///      (coverage builds without the optimizer).
    constructor() {
        GUARD_INITCODE_HASH = keccak256(type(SafeFirewallGuard).creationCode);
    }

    /// @inheritdoc IGuardFactory
    /// @dev Order: hash check, then the idempotent early return (ADR 0007), then CREATE2. The hash
    ///      check comes first, so a wrong `initCode` reverts even for an existing guard and the
    ///      return value depends on `config` alone. Code at the predicted address can only come from
    ///      this factory, with this salt and this exact init code (EIP-1014), so existing code there
    ///      is always this exact guard.
    function deploy(ISafeFirewallGuard.FirewallConfig calldata config, bytes calldata initCode)
        external
        override
        returns (address guard)
    {
        _requireGuardInitCode(initCode);
        bytes32 salt = _salt(config.safe);
        bytes memory code = abi.encodePacked(initCode, abi.encode(config));
        address predicted = _computeAddress(salt, keccak256(code));
        if (predicted.code.length != 0) return predicted;

        // Third assembly exception (engineering-principles.md; ADR 0005): CREATE2 of bytes held in
        // memory. Reads the length word of `code` and creates; no memory writes.
        assembly ("memory-safe") {
            guard := create2(0, add(code, 0x20), mload(code), salt)
        }
        if (guard == address(0)) revert GuardDeployFailed(config.safe, predicted);
        emit GuardDeployed(config.safe, guard, keccak256(abi.encode(config)));
    }

    /// @inheritdoc IGuardFactory
    function predict(ISafeFirewallGuard.FirewallConfig calldata config, bytes calldata initCode)
        external
        view
        override
        returns (address)
    {
        _requireGuardInitCode(initCode);
        return _computeAddress(_salt(config.safe), keccak256(abi.encodePacked(initCode, abi.encode(config))));
    }

    function _requireGuardInitCode(bytes calldata initCode) private view {
        bytes32 actual = keccak256(initCode);
        if (actual != GUARD_INITCODE_HASH) revert InitCodeMismatch(actual, GUARD_INITCODE_HASH);
    }

    /// @dev salt = keccak256(abi.encode(safe, VERSION)) (ADR 0007).
    function _salt(address safe) private pure returns (bytes32) {
        return keccak256(abi.encode(safe, VERSION));
    }

    function _computeAddress(bytes32 salt, bytes32 initCodeHash) private view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(CREATE2_PREFIX, address(this), salt, initCodeHash)))));
    }
}
