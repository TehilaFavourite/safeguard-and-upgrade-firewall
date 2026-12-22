// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ISafeFirewallGuard} from "./ISafeFirewallGuard.sol";

/// @title IGuardFactory
/// @notice Permissionless, idempotent CREATE2 factory for per-Safe guards (ADR 0007).
interface IGuardFactory {
    /// @notice A guard was deployed for `safe`. Not emitted when `deploy` returns an existing guard.
    /// @param configHash `keccak256(abi.encode(config))`, so the alert bot can match a deployment to
    ///        the reviewed config.
    event GuardDeployed(address indexed safe, address indexed guard, bytes32 indexed configHash);

    /// @notice `keccak256(initCode) != GUARD_INITCODE_HASH`: the supplied code isn't the guard's.
    error InitCodeMismatch(bytes32 actual, bytes32 expected);

    /// @notice CREATE2 returned 0, for example because the guard's constructor reverted on `config`.
    error GuardDeployFailed(address safe, address predicted);

    /// @notice Version tag mixed into the CREATE2 salt: `salt = keccak256(abi.encode(safe, VERSION))`.
    function VERSION() external view returns (bytes32);

    /// @notice `keccak256` of the guard's creation code without constructor arguments. Computed in
    ///         the factory's constructor, so the guard's code is only in the factory's init code
    ///         (docs/factory-size-plan.md).
    function GUARD_INITCODE_HASH() external view returns (bytes32);

    /// @notice Deploys the guard for `config`, or returns it if it already exists. Anyone may call.
    /// @dev `initCode` is the guard's creation code without constructor arguments; a wrong one
    ///      reverts with `InitCodeMismatch`, even when the guard exists. Constructor-only config ties
    ///      the address to the config, so a front-runner can only deploy the identical guard.
    ///      Idempotence means that never makes this call revert (ADR 0007). Replacement guards for
    ///      the escape path are deployed this way, outside the Safe (ADR 0014).
    function deploy(ISafeFirewallGuard.FirewallConfig calldata config, bytes calldata initCode)
        external
        returns (address guard);

    /// @notice The address `deploy(config, initCode)` deploys to, or returns. Reverts with
    ///         `InitCodeMismatch` on a wrong `initCode`.
    function predict(ISafeFirewallGuard.FirewallConfig calldata config, bytes calldata initCode)
        external
        view
        returns (address guard);
}
