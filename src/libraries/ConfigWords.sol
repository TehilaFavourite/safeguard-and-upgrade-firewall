// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title ConfigWords
/// @notice The layout of a stored config value: `bytes32[5]`, written by GuardPolicy's decoder and
///         read by the guard (ADR 0026 S.Q2, variant C). Shared so the two can't disagree.
/// @dev Word 0 is the header: bit 255 is "exists", bit 254 is `allowValue`, bits 0-7 are the
///      constraint count, and the byte at bits `8 * (i + 1)` is constraint `i`'s head-word index.
///      Words 1-4 are the constraints' required values. A value recipient stores only "exists".
///      A zero header means "not set".
library ConfigWords {
    uint256 internal constant EXISTS = 1 << 255;
    uint256 internal constant ALLOW_VALUE = 1 << 254;
    uint256 internal constant COUNT_MASK = 0xff;
    uint256 internal constant BYTE_BITS = 8;
    uint256 internal constant MAX_CONSTRAINTS = 4;
    /// @dev Items per `remove` payload or `lowerCaps` call (ADR 0023 D3 amendment).
    uint256 internal constant MAX_ITEMS = 32;
}
