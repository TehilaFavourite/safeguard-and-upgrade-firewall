// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {CallViewReader} from "../../src/libraries/CallViewReader.sol";

/// @notice A8 (ADR 0020 amendment, 6.Q2): every policy read of call data goes through one
///         bounds-checked helper. Fuzzed against a byte-by-byte reference, as MemoryReader is. A read
///         must stay inside the view, and the view must stay inside its buffer.
contract CallViewReaderHarness {
    function word(bytes memory buf, uint256 offset, uint256 length, uint256 at) external pure returns (bytes32) {
        return CallViewReader.word(CallViewReader.CallView({buf: buf, offset: offset, length: length}), at);
    }

    function selector(bytes memory buf, uint256 offset, uint256 length) external pure returns (bytes4) {
        return CallViewReader.selectorOf(CallViewReader.CallView({buf: buf, offset: offset, length: length}));
    }
}

contract CallViewReaderTest is Test {
    CallViewReaderHarness internal reader;

    function setUp() public {
        reader = new CallViewReaderHarness();
    }

    function _ref(bytes memory b, uint256 off, uint256 size) internal pure returns (uint256 acc) {
        for (uint256 k = 0; k < size; k++) {
            acc = (acc << 8) | uint8(b[off + k]);
        }
    }

    function _oob(uint256 off, uint256 size, uint256 len) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(CallViewReader.CallViewOutOfBounds.selector, off, size, len);
    }

    /// @dev A valid view and an in-bounds read: the result is the referenced bytes of the buffer.
    function testFuzz_CallView_InBoundsMatchesMemoryReader(bytes memory buf, uint256 off, uint256 len, uint256 at)
        public
        view
    {
        vm.assume(buf.length >= 32);
        off = bound(off, 0, buf.length - 32);
        len = bound(len, 32, buf.length - off);
        at = bound(at, 0, len - 32);
        assertEq(uint256(reader.word(buf, off, len, at)), _ref(buf, off + at, 32), "word");
        assertEq(uint32(reader.selector(buf, off, len)), uint32(_ref(buf, off, 4)), "selector");
    }

    /// @dev A read past the view's end reverts, even when the buffer has the bytes (they belong to
    ///      the next batch entry).
    function testFuzz_CallView_ReadPastViewReverts(bytes memory buf, uint256 off, uint256 len, uint256 at) public {
        vm.assume(buf.length >= 1);
        off = bound(off, 0, buf.length - 1);
        len = bound(len, 0, buf.length - off);
        vm.assume(at > len || 32 > len - at);
        vm.expectRevert(_oob(at, 32, len));
        reader.word(buf, off, len, at);
        if (len < 4) {
            vm.expectRevert(_oob(0, 4, len));
            reader.selector(buf, off, len);
        }
    }

    /// @dev A view that doesn't fit in its buffer reverts on any read, without overflow.
    function testFuzz_CallView_ViewPastBufferReverts(bytes memory buf, uint256 off, uint256 len, uint256 at) public {
        vm.assume(off > buf.length || len > buf.length - off);
        vm.expectRevert(_oob(off, len, buf.length));
        reader.word(buf, off, len, at);
        vm.expectRevert(_oob(off, len, buf.length));
        reader.selector(buf, off, len);
    }
}
