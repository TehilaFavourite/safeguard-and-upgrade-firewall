// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IOwnerManager} from "safe-smart-account/contracts/interfaces/IOwnerManager.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {GuardPolicy} from "../../src/GuardPolicy.sol";
import {SelfCallTestBase} from "../base/SelfCallTestBase.sol";
import {LocalSafe} from "../base/LocalSafe.t.sol";
import {FeatureForkSafe} from "../base/ForkSafe.t.sol";

/// @notice ADR 0026 S.Q1 and G.Q1: the generic `queue(kind, payload)`, `execute(id)` and the merged
///         `cancel(id)`. Payloads must be canonical, and an accepted EXACT_CALL payload's hash is
///         its call hash.
abstract contract GenericQueueTest is SelfCallTestBase {
    uint256 internal constant WORD = 32;

    // ---------------------------------------------------------------- helpers

    function _queueCall(ISafeFirewallGuard.ItemKind kind, bytes memory payload) internal pure returns (bytes memory) {
        return abi.encodeCall(ISafeFirewallGuard.queue, (kind, payload));
    }

    function _queueExpectRevert(ISafeFirewallGuard.ItemKind kind, bytes memory payload, bytes memory err) internal {
        _execSignedExpectRevert(address(guard), 0, _queueCall(kind, payload), Enum.Operation.Call, err);
    }

    function _notCanonicalPayload(ISafeFirewallGuard.ItemKind kind, uint256 length)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSelector(ISafeFirewallGuard.PayloadNotCanonical.selector, kind, length);
    }

    function _exactNotCanonical(uint256 length) internal pure returns (bytes memory) {
        return _notCanonicalPayload(ISafeFirewallGuard.ItemKind.EXACT_CALL, length);
    }

    /// @dev A queueable self-call payload: `changeThreshold(1)` on this Safe.
    function _validPayload() internal view returns (bytes memory) {
        return _selfCallPayload(_changeThresholdData(1));
    }

    function _setWord(bytes memory b, uint256 index, uint256 value) internal pure {
        assembly ("memory-safe") {
            mstore(add(add(b, 0x20), mul(index, 0x20)), value)
        }
    }

    function _expectPolicyRevert(bytes memory payload, bytes memory err) internal {
        vm.expectRevert(err);
        policy.decodeExactCall(payload, address(safe));
    }

    // ---------------------------------------------------------------- kinds

    /// @dev R1: an escape is queued only through `queueEscape`, never through the generic path.
    function test_Queue_EscapeKindRejected() public {
        _queueExpectRevert(
            ISafeFirewallGuard.ItemKind.ESCAPE,
            abi.encode(address(0), bytes32(0)),
            abi.encodeWithSelector(ISafeFirewallGuard.KindNotQueueable.selector, ISafeFirewallGuard.ItemKind.ESCAPE)
        );
    }

    /// @dev A config kind reaches its payload check (ADR 0025 amendment); `hex"01"` isn't canonical.
    function test_Queue_AllowEntryPayloadMustBeCanonical() public {
        _queueExpectRevert(
            ISafeFirewallGuard.ItemKind.ALLOW_ENTRY,
            hex"01",
            _notCanonicalPayload(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, 1)
        );
    }

    /// @dev D2: a matured escape runs as the `setGuard` transaction, never through `execute`.
    function test_Execute_EscapeKindRejected() public {
        bytes32 id = _queueEscape(address(0), bytes32(0));
        vm.warp(block.timestamp + ESCAPE_DELAY);
        _execSignedExpectRevert(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.execute, (id)),
            Enum.Operation.Call,
            abi.encodeWithSelector(
                ISafeFirewallGuard.KindNotExecutable.selector, id, ISafeFirewallGuard.ItemKind.ESCAPE
            )
        );
    }

    /// @dev D2: a matured exact call runs as that exact call, never through `execute`.
    function test_Execute_ExactCallKindRejected() public {
        bytes32 id = _queueAndMature(_changeThresholdData(1));
        _execSignedExpectRevert(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.execute, (id)),
            Enum.Operation.Call,
            abi.encodeWithSelector(
                ISafeFirewallGuard.KindNotExecutable.selector, id, ISafeFirewallGuard.ItemKind.EXACT_CALL
            )
        );
        _assertStillQueued(id, _changeThresholdData(1));
    }

    // ---------------------------------------------------------------- GUARDIAN_CHANGE payload

    function testFuzz_GuardianPayload_WrongLengthRejected(bytes memory payload) public {
        vm.assume(payload.length != WORD);
        _queueExpectRevert(
            ISafeFirewallGuard.ItemKind.GUARDIAN_CHANGE,
            payload,
            _notCanonicalPayload(ISafeFirewallGuard.ItemKind.GUARDIAN_CHANGE, payload.length)
        );
    }

    function testFuzz_GuardianPayload_DirtyAddressWordRejected(uint96 dirt, address g) public {
        vm.assume(dirt != 0);
        bytes memory payload = abi.encode((uint256(dirt) << 160) | uint160(g));
        _queueExpectRevert(
            ISafeFirewallGuard.ItemKind.GUARDIAN_CHANGE,
            payload,
            _notCanonicalPayload(ISafeFirewallGuard.ItemKind.GUARDIAN_CHANGE, WORD)
        );
    }

    function test_GuardianPayload_StoredAsGiven() public {
        address g = _eoa("g");
        bytes32 id = _queueGuardianChange(g);
        assertEq(guard.getItem(id).payloadHash, keccak256(abi.encode(g)), "payload hash");
    }

    // ---------------------------------------------------------------- EXACT_CALL payload: canonical

    /// @dev Through the guard: a non-canonical payload reverts and queues nothing.
    function test_ExactPayload_ShortRejectedThroughGuard() public {
        _queueExpectRevert(ISafeFirewallGuard.ItemKind.EXACT_CALL, hex"", _exactNotCanonical(0));
    }

    function testFuzz_ExactPayload_ShorterThanHeadRejected(bytes memory payload) public {
        vm.assume(payload.length < 4 * WORD);
        _expectPolicyRevert(payload, _exactNotCanonical(payload.length));
    }

    function testFuzz_ExactPayload_DirtyTargetWordRejected(uint96 dirt) public {
        vm.assume(dirt != 0);
        bytes memory p = _validPayload();
        _setWord(p, 0, (uint256(dirt) << 160) | uint160(address(safe)));
        _expectPolicyRevert(p, _exactNotCanonical(p.length));
    }

    function testFuzz_ExactPayload_OperationAboveOneRejected(uint256 op) public {
        op = bound(op, 2, type(uint256).max);
        bytes memory p = _validPayload();
        _setWord(p, 1, op);
        _expectPolicyRevert(p, _exactNotCanonical(p.length));
    }

    function testFuzz_ExactPayload_WrongDataOffsetRejected(uint256 offset) public {
        vm.assume(offset != 3 * WORD);
        bytes memory p = _validPayload();
        _setWord(p, 2, offset);
        _expectPolicyRevert(p, _exactNotCanonical(p.length));
    }

    /// @dev A length past the end of the payload, including values whose padded sum would overflow.
    function testFuzz_ExactPayload_DataLengthPastEndRejected(uint256 dataLength) public {
        bytes memory p = _validPayload();
        dataLength = bound(dataLength, p.length - 4 * WORD + 1, type(uint256).max);
        _setWord(p, 3, dataLength);
        _expectPolicyRevert(p, _exactNotCanonical(p.length));
    }

    /// @dev A shorter declared length that no longer pads to the payload's length.
    function test_ExactPayload_LengthMismatchRejected() public {
        bytes memory p = _validPayload(); // data is 36 bytes, padded to 64
        _setWord(p, 3, 4);
        _expectPolicyRevert(p, _exactNotCanonical(p.length));
    }

    function test_ExactPayload_TrailingWordRejected() public {
        bytes memory p = abi.encodePacked(_validPayload(), bytes32(0));
        _expectPolicyRevert(p, _exactNotCanonical(p.length));
    }

    /// @dev Zero bytes appended past a whole word: the padding loop and `abi.decode` would accept
    ///      them, but the payload's hash would no longer be the call hash (G.Q1).
    function testFuzz_ExactPayload_PartialTrailingWordRejected(uint256 extra) public {
        extra = bound(extra, 1, WORD - 1);
        bytes memory p = abi.encodePacked(_validPayload(), new bytes(extra));
        _expectPolicyRevert(p, _exactNotCanonical(p.length));
    }

    /// @dev Every byte of the padding after `data` must be zero.
    function testFuzz_ExactPayload_DirtyPaddingRejected(uint256 position, uint8 value) public {
        vm.assume(value != 0);
        bytes memory data = _changeThresholdData(1); // 36 bytes: 28 padding bytes follow
        bytes memory p = _selfCallPayload(data);
        position = bound(position, 4 * WORD + data.length, p.length - 1);
        p[position] = bytes1(value);
        _expectPolicyRevert(p, _exactNotCanonical(p.length));
    }

    // ---------------------------------------------------------------- EXACT_CALL payload: delay class

    /// @dev Before Phase 8 only Safe self-calls have a delay class (ADR 0024 amendment).
    function testFuzz_ExactPayload_OtherTargetNotTimelocked(address target) public {
        vm.assume(target != address(safe));
        bytes memory data = _changeThresholdData(1);
        _queueExpectRevert(
            ISafeFirewallGuard.ItemKind.EXACT_CALL,
            abi.encode(target, Enum.Operation.Call, data),
            abi.encodeWithSelector(
                ISafeFirewallGuard.CallNotTimelocked.selector,
                target,
                uint8(Enum.Operation.Call),
                IOwnerManager.changeThreshold.selector
            )
        );
    }

    /// @dev G.Q1: DelegateCall is reserved for the Phase 8 migration class.
    function test_ExactPayload_DelegateCallNotTimelocked() public {
        bytes memory data = _changeThresholdData(1);
        _queueExpectRevert(
            ISafeFirewallGuard.ItemKind.EXACT_CALL,
            abi.encode(address(safe), Enum.Operation.DelegateCall, data),
            abi.encodeWithSelector(
                ISafeFirewallGuard.CallNotTimelocked.selector,
                address(safe),
                uint8(Enum.Operation.DelegateCall),
                IOwnerManager.changeThreshold.selector
            )
        );
    }

    /// @dev 8.Q2: each class has one head shape. A self-call with the upgrade head (offset 0x80 and
    ///      a zero binding word) is otherwise well formed, so only the per-class offset check
    ///      rejects it. Without that check, two payloads would map to the same call hash.
    function test_ExactPayload_SelfCallWithUpgradeHeadRejected() public {
        bytes memory data = _changeThresholdData(1);
        bytes memory tail = abi.encode(data); // [0x20][length][data, padded]
        bytes memory payload = abi.encodePacked(abi.encode(address(safe), uint256(0), uint256(0x80), uint256(0)));
        for (uint256 i = WORD; i < tail.length; i++) {
            payload = bytes.concat(payload, tail[i]);
        }
        _expectPolicyRevert(payload, _exactNotCanonical(payload.length));
        _queueExpectRevert(ISafeFirewallGuard.ItemKind.EXACT_CALL, payload, _exactNotCanonical(payload.length));
    }

    // ---------------------------------------------------------------- G.Q1 hash identity

    function testFuzz_ExactPayload_CanonicalAccepted(uint256 threshold) public view {
        bytes memory data = _changeThresholdData(threshold);
        (GuardPolicy.ExactCallClass cls, bytes32 key, bytes4 selector, bytes32[5] memory words) =
            policy.decodeExactCall(_selfCallPayload(data), address(safe));
        assertEq(uint8(cls), uint8(GuardPolicy.ExactCallClass.SELF_CALL), "class");
        assertEq(words[0], keccak256(_selfCallPayload(data)), "the call hash is the payload hash for a self-call");
        assertEq(selector, IOwnerManager.changeThreshold.selector, "selector");
        assertEq(
            key,
            keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.EXACT_CALL, address(safe), Enum.Operation.Call, data)),
            "key"
        );
    }

    /// @dev Flip any one byte of a canonical payload. If the decoder still accepts it, the payload's
    ///      hash must equal the call hash of what it decodes to, so the pending map keyed by
    ///      `keccak256(payload)` matches the hook's `keccak256(abi.encode(SAFE, Call, data))`.
    function testFuzz_ExactPayload_AcceptedHashIsCallHash(uint256 threshold, uint256 position, uint8 value)
        public
        view
    {
        bytes memory p = _selfCallPayload(_changeThresholdData(threshold));
        position = bound(position, 0, p.length - 1);
        p[position] = bytes1(uint8(p[position]) ^ value);
        try policy.decodeExactCall(p, address(safe)) {
            (address target, Enum.Operation op, bytes memory data) = abi.decode(p, (address, Enum.Operation, bytes));
            assertEq(keccak256(p), keccak256(abi.encode(target, op, data)), "accepted payload is not canonical");
        } catch {}
    }

    // ---------------------------------------------------------------- merged cancel

    function test_Cancel_SafeOutsideSignedPathReverts() public {
        bytes32 id = _queueGuardianChange(_eoa("g"));
        vm.expectRevert(
            abi.encodeWithSelector(ISafeFirewallGuard.NotSignedPath.selector, ISafeFirewallGuard.ExecutionPath.NONE)
        );
        vm.prank(address(safe));
        guard.cancel(id);
    }

    /// @dev The Safe is checked first: a guardian that is the Safe gets the Safe's rules (signed path),
    ///      never a direct guardian cancel.
    function test_Cancel_GuardianThatIsTheSafeHasOnlySafePowers() public {
        bytes32 change = _queueGuardianChange(address(safe));
        vm.warp(block.timestamp + GUARDIAN_DELAY);
        assertTrue(
            _execSigned(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.execute, (change)), Enum.Operation.Call)
        );
        assertEq(guard.guardian(), address(safe), "guardian");

        bytes32 id = _queueAndMature(_changeThresholdData(1));
        vm.expectRevert(
            abi.encodeWithSelector(ISafeFirewallGuard.NotSignedPath.selector, ISafeFirewallGuard.ExecutionPath.NONE)
        );
        vm.prank(address(safe));
        guard.cancel(id);
        _assertStillQueued(id, _changeThresholdData(1));

        assertTrue(_execSigned(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.cancel, (id)), Enum.Operation.Call));
        assertEq(uint8(_status(id)), uint8(ISafeFirewallGuard.ItemStatus.CANCELLED), "signed cancel");
        assertEq(guard.exposedPendingCall(_selfCallHash(_changeThresholdData(1))), bytes32(0), "pending cleared");
    }

    /// @dev The guardian's cancel of an exact-call item clears the pending map, so it can be queued again.
    function test_Cancel_GuardianClearsPendingCall() public {
        bytes memory d = _changeThresholdData(1);
        bytes32 id = _queueSelfCall(d);
        vm.prank(guardianAddr);
        guard.cancel(id);
        assertEq(guard.exposedPendingCall(_selfCallHash(d)), bytes32(0), "pending cleared");
        bytes32 again = _queueSelfCall(d);
        assertEq(guard.exposedPendingCall(_selfCallHash(d)), again, "requeued");
    }
}

contract GenericQueueUnitTest is GenericQueueTest, LocalSafe {}

/// forge-config: default.fuzz.runs = 64
contract GenericQueueForkTest is GenericQueueTest, FeatureForkSafe {}
