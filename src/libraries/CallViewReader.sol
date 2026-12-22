// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {MemoryReader} from "./MemoryReader.sol";

/// @title CallViewReader
/// @notice A window onto call data inside a larger buffer, and the one bounds-checked way to read
///         it (ADR 0020 amendment, 6.Q2). A top-level call's view is its whole calldata. A batch
///         entry's view is its slice of the MultiSend buffer, so nothing is copied.
/// @dev Every read runs `_check` first. It checks that the view fits in its buffer and that the read
///      fits in the view, both without overflow (`a > n || size > n - a`, never an addition). Only
///      then does it delegate to MemoryReader, which checks the absolute read against the buffer.
///      So a read can never reach the next batch entry's bytes.
library CallViewReader {
    struct CallView {
        bytes buf;
        uint256 offset;
        uint256 length;
    }

    /// @notice A read of `size` bytes at `offset` would run past `length`. For a view that doesn't
    ///         fit its buffer: (view offset, view length, buffer length).
    error CallViewOutOfBounds(uint256 offset, uint256 size, uint256 length);

    uint256 private constant SELECTOR_SIZE = 4;
    uint256 private constant WORD_SIZE = 32;
    uint256 private constant BYTE_BITS = 8;

    /// @notice The first 4 bytes of the view. Reverts if the view is shorter.
    /// @dev Not named `selector`: Slither 0.11.6 takes `<library>.selector` for a function-selector
    ///      lookup and fails to build IR for every caller (docs/slither-triage.md).
    function selectorOf(CallView memory v) internal pure returns (bytes4) {
        _check(v, 0, SELECTOR_SIZE);
        return MemoryReader.readBytes4(v.buf, v.offset);
    }

    /// @notice The 32 bytes at `at` within the view.
    function word(CallView memory v, uint256 at) internal pure returns (bytes32) {
        _check(v, at, WORD_SIZE);
        return bytes32(MemoryReader.readUint256(v.buf, v.offset + at));
    }

    /// @notice The first 4 bytes, zero-padded when the view is shorter (for error reports).
    function paddedSelector(CallView memory v) internal pure returns (bytes4 s) {
        uint256 n = v.length;
        if (n >= SELECTOR_SIZE) return selectorOf(v);
        for (uint256 k = 0; k < n; k++) {
            _check(v, k, 1);
            s |= bytes4(bytes1(MemoryReader.readUint8(v.buf, v.offset + k))) >> (k * BYTE_BITS);
        }
    }

    function _check(CallView memory v, uint256 at, uint256 size) private pure {
        uint256 bufLength = v.buf.length;
        uint256 offset = v.offset;
        uint256 length = v.length;
        if (offset > bufLength || length > bufLength - offset) revert CallViewOutOfBounds(offset, length, bufLength);
        if (at > length || size > length - at) revert CallViewOutOfBounds(at, size, length);
    }
}
