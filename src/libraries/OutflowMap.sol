// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ISafeFirewallGuard} from "../interfaces/ISafeFirewallGuard.sol";

/// @title OutflowMap
/// @notice The per-token totals of one guarded execution, in transient storage (ADR 0005 and its
///         Phase 7 note). solc 0.8.28 has no transient mappings or arrays, so this library lays
///         them out by hand.
/// @dev Slots:
///      - `BASE`: the number of distinct tokens;
///      - `BASE + 1 + i`, `i < MAX_TOKENS`: token `i`, in first-seen order;
///      - `keccak256(abi.encode(token, BASE))`: the token's running total;
///      - that slot + 1: 1 once the token is listed.
///      `BASE` is a hash, so none of these is near the typed `transient` variables, which the
///      compiler places from slot 0. The only assembly is the two one-line helpers at the bottom.
///      ETH is `address(0)` and counts as a token.
library OutflowMap {
    uint256 internal constant MAX_TOKENS = 8;
    uint256 private constant BASE = uint256(keccak256("safe-firewall.outflow-map")) - 1;

    /// @dev Adds `amount` to `token`'s total, listing the token on first use. Reverts
    ///      `AmountTooLarge` above 192 bits (no cap can allow it), and `TooManyTokens` for a ninth
    ///      distinct token. A total takes at most one amount per batch entry (MAX_BATCH_CALLS = 32),
    ///      so it stays below 2^197 and the addition can't overflow.
    function add(address token, uint256 amount) internal {
        if (amount > type(uint192).max) revert ISafeFirewallGuard.AmountTooLarge(token, amount);
        uint256 total = _totalSlot(token);
        if (_tload(total + 1) == 0) {
            uint256 n = _tload(BASE);
            if (n == MAX_TOKENS) revert ISafeFirewallGuard.TooManyTokens(MAX_TOKENS);
            _tstore(BASE + 1 + n, uint160(token));
            _tstore(BASE, n + 1);
            _tstore(total + 1, 1);
        }
        _tstore(total, _tload(total) + amount);
    }

    function count() internal view returns (uint256) {
        return _tload(BASE);
    }

    /// @dev Token `i` (first-seen order) and its total. Callers keep `i < count()`.
    function at(uint256 i) internal view returns (address token, uint256 amount) {
        token = address(uint160(_tload(BASE + 1 + i)));
        amount = _tload(_totalSlot(token));
    }

    /// @dev Zeroes every slot `add` wrote. Transient storage lasts for the whole Ethereum
    ///      transaction, so a later Safe execution in it would otherwise see these totals.
    function clear() internal {
        uint256 n = _tload(BASE);
        for (uint256 i = 0; i < n; i++) {
            uint256 listSlot = BASE + 1 + i;
            uint256 total = _totalSlot(address(uint160(_tload(listSlot))));
            _tstore(total, 0);
            _tstore(total + 1, 0);
            _tstore(listSlot, 0);
        }
        _tstore(BASE, 0);
    }

    function _totalSlot(address token) private pure returns (uint256) {
        return uint256(keccak256(abi.encode(token, BASE)));
    }

    function _tload(uint256 slot) private view returns (uint256 value) {
        assembly ("memory-safe") {
            value := tload(slot)
        }
    }

    function _tstore(uint256 slot, uint256 value) private {
        assembly ("memory-safe") {
            tstore(slot, value)
        }
    }
}
