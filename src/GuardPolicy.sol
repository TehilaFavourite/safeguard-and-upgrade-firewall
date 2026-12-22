// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ISafe} from "./interfaces/ISafe.sol";
import {ISafeFirewallGuard} from "./interfaces/ISafeFirewallGuard.sol";
import {MultiSendDecoder} from "./libraries/MultiSendDecoder.sol";
import {MemoryReader} from "./libraries/MemoryReader.sol";

/// @title GuardPolicy
/// @notice Stateless computation for SafeFirewallGuard (ADR 0026). One shared deployment per chain.
/// @dev Every external function is `pure`. The opcode gate requires zero CALL, DELEGATECALL,
///      CALLCODE, STATICCALL, SLOAD, SSTORE, TLOAD, TSTORE, CREATE, CREATE2 and SELFDESTRUCT
///      (`script/check-guard-opcodes.sh`). The guard reaches it only by STATICCALL, at an address
///      whose codehash its constructor checks against `type(GuardPolicy).runtimeCode`. So this
///      contract must never have immutables or a constructor that changes its code. It never runs
///      on the R1 escape or R2 cancellation path. Reverts use the guard's own errors, which bubble
///      up through the guard unchanged.
contract GuardPolicy {
    uint256 private constant SELECTOR_SIZE = 4;
    uint256 private constant ABI_WORD = 32;
    uint256 private constant ADDRESS_BITS = 160;
    // SENTINEL_MODULES, lib/safe-smart-account/contracts/base/ModuleManager.sol:62
    address private constant SENTINEL_MODULES = address(0x1);

    // ---------------------------------------------------------------- batches (ADR 0003)

    /// @notice Strict MultiSend decoding (`MultiSendDecoder.decode`). Entry offsets are relative
    ///         to `data`, so they stay valid against the caller's copy.
    function decodeBatch(bytes memory data, address safe) external pure returns (MultiSendDecoder.Entry[] memory) {
        return MultiSendDecoder.decode(data, safe);
    }

    // ---------------------------------------------------------------- self-calls (ADR 0024)

    /// @notice Execution-time classification of a self-call with at least 4 bytes of calldata.
    /// @return isDisable True for `disableModule`, whose canonical encoding (5.10) is checked here.
    /// @return mask For a timelocked selector, the fields it may change (5.2); zero for `disableModule`.
    /// @return prev For `disableModule`: the `prev` argument.
    /// @return module For `disableModule`: the module being removed.
    /// @dev Reverts `SelfCallNotAllowed(selector)` for every other selector (I5.8, I5.9).
    function classifySelfCall(bytes memory data)
        external
        pure
        returns (bool isDisable, uint256 mask, address prev, address module)
    {
        bytes4 selector = _selectorOf(data);
        if (selector == ISafe.disableModule.selector) {
            _requireCanonical(data, selector);
            return (true, 0, _addressWord(data, 0), _addressWord(data, 1));
        }
        mask = _maskOf(selector);
        if (mask == 0) revert ISafeFirewallGuard.SelfCallNotAllowed(selector);
    }

    /// @notice Queue-time check (I5.16): a timelocked selector, with the exact ABI length and clean
    ///         address words.
    /// @return selector The function selector.
    /// @return module For `enableModule`: the module, which keys the item (5.11); otherwise zero.
    function queueableSelfCall(bytes memory data) external pure returns (bytes4 selector, address module) {
        selector = _selectorOf(data);
        if (data.length < SELECTOR_SIZE || _maskOf(selector) == 0) {
            revert ISafeFirewallGuard.SelfCallNotTimelocked(selector);
        }
        _requireCanonical(data, selector);
        if (selector == ISafe.enableModule.selector) module = _addressWord(data, 0);
    }

    /// @notice ADR 0024 5.10: `list` with `module` reinserted after `prev` (at the head when `prev`
    ///         is the sentinel), hashed as the guard hashes a module list.
    /// @return inserted False if `prev` isn't in `list` (and isn't the sentinel).
    /// @return hash `keccak256(abi.encode(restored))`.
    function restoredModulesHash(address[] memory list, address prev, address module)
        external
        pure
        returns (bool inserted, bytes32 hash)
    {
        address[] memory restored = new address[](list.length + 1);
        uint256 j = 0;
        if (prev == SENTINEL_MODULES) {
            restored[j++] = module;
            inserted = true;
        }
        for (uint256 i = 0; i < list.length; i++) {
            restored[j++] = list[i];
            if (!inserted && list[i] == prev) {
                restored[j++] = module;
                inserted = true;
            }
        }
        hash = keccak256(abi.encode(restored));
    }

    // ---------------------------------------------------------------- internal

    /// @dev The fields each timelocked function may change (ADR 0024 5.2), as bits `uint8(field)`;
    ///      zero for any other selector.
    function _maskOf(bytes4 selector) private pure returns (uint256) {
        if (selector == ISafe.enableModule.selector) return _bit(ISafeFirewallGuard.ProtectedField.MODULES);
        if (selector == ISafe.setFallbackHandler.selector) {
            return _bit(ISafeFirewallGuard.ProtectedField.FALLBACK_HANDLER);
        }
        if (selector == ISafe.changeThreshold.selector) return _bit(ISafeFirewallGuard.ProtectedField.THRESHOLD);
        if (selector == ISafe.swapOwner.selector) return _bit(ISafeFirewallGuard.ProtectedField.OWNERS);
        if (selector == ISafe.addOwnerWithThreshold.selector || selector == ISafe.removeOwner.selector) {
            return _bit(ISafeFirewallGuard.ProtectedField.OWNERS) | _bit(ISafeFirewallGuard.ProtectedField.THRESHOLD);
        }
        return 0;
    }

    /// @dev I5.16 and ADR 0024 5.10: exact ABI length, and clean high bits in every address word. In
    ///      all seven functions the address arguments are the leading ones.
    function _requireCanonical(bytes memory data, bytes4 selector) private pure {
        (uint256 words, uint256 addressWords) = _argShape(selector);
        if (data.length != SELECTOR_SIZE + words * ABI_WORD) revert ISafeFirewallGuard.SelfCallNotCanonical(selector);
        for (uint256 i = 0; i < addressWords; i++) {
            if (MemoryReader.readUint256(data, SELECTOR_SIZE + i * ABI_WORD) >> ADDRESS_BITS != 0) {
                revert ISafeFirewallGuard.SelfCallNotCanonical(selector);
            }
        }
    }

    /// @dev (ABI words, leading address words) per function, from the Safe's signatures (ISafe.sol).
    function _argShape(bytes4 selector) private pure returns (uint256 words, uint256 addressWords) {
        if (selector == ISafe.enableModule.selector || selector == ISafe.setFallbackHandler.selector) return (1, 1);
        if (selector == ISafe.changeThreshold.selector) return (1, 0);
        if (selector == ISafe.addOwnerWithThreshold.selector) return (2, 1);
        if (selector == ISafe.disableModule.selector) return (2, 2);
        if (selector == ISafe.removeOwner.selector) return (3, 2);
        return (3, 3); // swapOwner
    }

    /// @dev Address argument `index`. Callers have checked the encoding is canonical.
    function _addressWord(bytes memory data, uint256 index) private pure returns (address) {
        return address(uint160(MemoryReader.readUint256(data, SELECTOR_SIZE + index * ABI_WORD)));
    }

    /// @dev The first 4 bytes, zero-padded when `data` is shorter.
    function _selectorOf(bytes memory data) private pure returns (bytes4) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return bytes4(data); // intended: first 4 bytes = selector, zero-padded
    }

    function _bit(ISafeFirewallGuard.ProtectedField field) private pure returns (uint256) {
        return uint256(1) << uint8(field);
    }
}
