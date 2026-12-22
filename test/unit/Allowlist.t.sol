// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {FirewallTestBase} from "../base/FirewallTestBase.sol";
import {TimelockTestBase} from "../base/TimelockTestBase.sol";
import {LocalSafe} from "../base/LocalSafe.t.sol";
import {FeatureForkSafe} from "../base/ForkSafe.t.sol";
import {BatchEncoding} from "../helpers/BatchEncoding.sol";
import {CallLog, RecordingTarget} from "../mocks/Recorders.sol";

/// @notice Phase 6, A1-A14: the allowlist (ADR 0017, ADR 0025 and its Phase 6 amendment).
abstract contract AllowlistTest is TimelockTestBase {
    bytes4 internal constant SEL = bytes4(keccak256("pay(address,uint256)"));
    bytes4 internal constant OTHER_SEL = bytes4(keccak256("other()"));

    CallLog internal callLog;
    address internal target;
    address internal recipient;

    function setUp() public virtual override {
        super.setUp();
        if (infra.singleton == address(0)) return;
        callLog = new CallLog();
        target = address(new RecordingTarget(callLog));
        recipient = _eoa("recipient");
        _capEth(); // Phase 7: ETH value counts against a cap (O2)
    }

    // ---------------------------------------------------------------- helpers

    function _payData(address to, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SEL, to, amount);
    }

    function _constraint(uint8 index, bytes32 value) internal pure returns (ISafeFirewallGuard.Constraint[] memory c) {
        c = new ISafeFirewallGuard.Constraint[](1);
        c[0] = ISafeFirewallGuard.Constraint({index: index, value: value});
    }

    function _word(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    function _notAllowedCall(address to, bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ISafeFirewallGuard.CallNotAllowed.selector, to, selector);
    }

    function _signedCall(address to, uint256 value, bytes memory data) internal returns (bool) {
        return _execSigned(to, value, data, Enum.Operation.Call);
    }

    function _signedCallExpectRevert(address to, uint256 value, bytes memory data, bytes memory err) internal {
        _execSignedExpectRevert(to, value, data, Enum.Operation.Call, err);
    }

    function _queueConfig(ISafeFirewallGuard.ItemKind kind, bytes memory payload) internal returns (bytes32 id) {
        vm.recordLogs();
        assertTrue(
            _execSigned(
                address(guard), 0, abi.encodeCall(ISafeFirewallGuard.queue, (kind, payload)), Enum.Operation.Call
            ),
            "queue failed"
        );
        id = _queuedId(vm.getRecordedLogs());
    }

    function _queueConfigExpectRevert(ISafeFirewallGuard.ItemKind kind, bytes memory payload, bytes memory err)
        internal
    {
        _execSignedExpectRevert(
            address(guard), 0, abi.encodeCall(ISafeFirewallGuard.queue, (kind, payload)), Enum.Operation.Call, err
        );
    }

    function _execute(bytes32 id) internal returns (bool) {
        return _execSigned(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.execute, (id)), Enum.Operation.Call);
    }

    function _remove(ISafeFirewallGuard.ItemKind kind, bytes memory payload) internal returns (bool) {
        return
            _execSigned(
                address(guard), 0, abi.encodeCall(ISafeFirewallGuard.remove, (kind, payload)), Enum.Operation.Call
            );
    }

    /// @dev `remove` payloads are arrays (ADR 0025 Phase 7 amendment).
    struct EntryRef {
        address target;
        bytes4 selector;
    }

    function _entryRefs(address to, bytes4 selector) internal pure returns (bytes memory) {
        EntryRef[] memory refs = new EntryRef[](1);
        refs[0] = EntryRef(to, selector);
        return abi.encode(refs);
    }

    function _removeEntry(address to, bytes4 selector) internal returns (bool) {
        return _remove(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, _entryRefs(to, selector));
    }

    function _isTokenSelector(bytes4 s) internal pure returns (bool) {
        return s == 0xa9059cbb || s == 0x23b872dd || s == 0x095ea7b3 || s == 0x39509351 || s == 0xa22cb465;
    }

    function _forbidden() internal view returns (address[5] memory) {
        return [address(safe), address(guard), address(0), infra.multiSendCallOnly, infra.permit2];
    }

    function _batch(bytes memory packed) internal returns (bool) {
        return _execSigned(infra.multiSendCallOnly, 0, BatchEncoding.wrap(packed), Enum.Operation.DelegateCall);
    }

    function _batchExpectRevert(bytes memory packed, bytes memory err) internal {
        _execSignedExpectRevert(
            infra.multiSendCallOnly, 0, BatchEncoding.wrap(packed), Enum.Operation.DelegateCall, err
        );
    }

    // ================================================================ A1 deny by default

    function test_Allowlist_UnlistedTargetReverts() public {
        _signedCallExpectRevert(target, 0, _payData(recipient, 1), _notAllowedCall(target, SEL));
    }

    function test_Allowlist_UnlistedSelectorReverts() public {
        _allowEntry(target, SEL, false);
        bytes memory d = abi.encodeWithSelector(OTHER_SEL);
        _signedCallExpectRevert(target, 0, d, _notAllowedCall(target, OTHER_SEL));
    }

    function testFuzz_Allowlist_DenyByDefault(address to, bytes memory data) public {
        vm.assume(to != address(safe) && to != address(guard) && to.code.length == 0);
        vm.assume(uint160(to) > 0x10); // precompiles
        vm.assume(data.length >= 4);
        vm.assume(!_isTokenSelector(bytes4(data))); // the outflow rules decide those (Phase 7)
        // forge-lint: disable-next-line(unsafe-typecast)
        _signedCallExpectRevert(to, 0, data, _notAllowedCall(to, bytes4(data))); // intended: selector
    }

    function test_Allowlist_ListedCallPasses() public {
        _allowEntry(target, SEL, false);
        assertTrue(_signedCall(target, 0, _payData(recipient, 1)), "listed call");
        assertEq(callLog.count(), 1, "target called");
    }

    function test_Allowlist_BatchEntryDeniedByDefault() public {
        _allowEntry(target, SEL, false);
        bytes memory packed = abi.encodePacked(
            BatchEncoding.call(target, 0, _payData(recipient, 1)),
            BatchEncoding.call(target, 0, abi.encodeWithSelector(OTHER_SEL))
        );
        _batchExpectRevert(packed, _notAllowedCall(target, OTHER_SEL));
    }

    function test_Allowlist_BatchEntryListedPasses() public {
        _allowEntry(target, SEL, false);
        _allowRecipient(recipient);
        bytes memory packed = abi.encodePacked(
            BatchEncoding.call(target, 0, _payData(recipient, 1)), BatchEncoding.call(recipient, 1 wei, "")
        );
        assertTrue(_batch(packed), "listed batch");
        assertEq(callLog.count(), 1, "target called once");
        assertEq(recipient.balance, 1 wei, "recipient paid");
    }

    // ================================================================ A2 constraints

    function test_Allowlist_FixedRecipientEnforced() public {
        _allowEntry(target, SEL, false, _constraint(0, _word(recipient)));
        assertTrue(_signedCall(target, 0, _payData(recipient, 5)), "constrained call");
    }

    function test_Allowlist_RecipientMismatchReverts() public {
        _allowEntry(target, SEL, false, _constraint(0, _word(recipient)));
        address attacker = _eoa("attacker");
        _signedCallExpectRevert(
            target,
            0,
            _payData(attacker, 5),
            abi.encodeWithSelector(
                ISafeFirewallGuard.ConstraintViolated.selector, target, SEL, uint8(0), _word(attacker), _word(recipient)
            )
        );
    }

    /// @dev Raw-word comparison: high bits on an address word fail, whatever the target's decoder does.
    function test_Allowlist_DirtyWordFailsConstraint() public {
        _allowEntry(target, SEL, false, _constraint(0, _word(recipient)));
        bytes32 dirty = bytes32((uint256(1) << 255) | uint160(recipient));
        bytes memory d = abi.encodeWithSelector(SEL, dirty, uint256(5));
        _signedCallExpectRevert(
            target,
            0,
            d,
            abi.encodeWithSelector(
                ISafeFirewallGuard.ConstraintViolated.selector, target, SEL, uint8(0), dirty, _word(recipient)
            )
        );
    }

    function test_Allowlist_ShortCalldataForConstraintReverts() public {
        _allowEntry(target, SEL, false, _constraint(1, bytes32(uint256(5))));
        bytes memory d = abi.encodeWithSelector(SEL, recipient); // 36 bytes: word 1 is missing
        _signedCallExpectRevert(
            target,
            0,
            d,
            abi.encodeWithSelector(ISafeFirewallGuard.ConstraintOutOfRange.selector, target, SEL, uint8(1), uint256(36))
        );
    }

    function test_Allowlist_FourConstraintsAllChecked() public {
        ISafeFirewallGuard.Constraint[] memory c = new ISafeFirewallGuard.Constraint[](4);
        for (uint8 i = 0; i < 4; i++) {
            c[i] = ISafeFirewallGuard.Constraint({index: i, value: bytes32(uint256(100 + i))});
        }
        _allowEntry(target, SEL, false, c);
        bytes memory ok = abi.encodeWithSelector(SEL, uint256(100), uint256(101), uint256(102), uint256(103));
        assertTrue(_signedCall(target, 0, ok), "all four match");
        for (uint8 i = 0; i < 4; i++) {
            uint256[4] memory w = [uint256(100), 101, 102, 103];
            w[i] = 999;
            bytes memory bad = abi.encodeWithSelector(SEL, w[0], w[1], w[2], w[3]);
            _signedCallExpectRevert(
                target,
                0,
                bad,
                abi.encodeWithSelector(
                    ISafeFirewallGuard.ConstraintViolated.selector,
                    target,
                    SEL,
                    i,
                    bytes32(uint256(999)),
                    bytes32(uint256(100 + i))
                )
            );
        }
    }

    // ================================================================ A3 timelocked whole-entry replacement

    function test_Allowlist_AddIsTimelocked() public {
        bytes32 id =
            _queueConfig(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, _entryPayload(target, SEL, false, _noConstraints()));
        ISafeFirewallGuard.Item memory item = guard.getItem(id);
        assertEq(item.eta, block.timestamp + CONFIG_DELAY, "48h");
        _signedCallExpectRevert(target, 0, _payData(recipient, 1), _notAllowedCall(target, SEL));
        _execSignedExpectRevert(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.execute, (id)),
            Enum.Operation.Call,
            abi.encodeWithSelector(ISafeFirewallGuard.NotMatured.selector, id, item.eta)
        );
        vm.warp(item.eta);
        assertTrue(_execute(id), "execute");
        assertTrue(_signedCall(target, 0, _payData(recipient, 1)), "now allowed");
    }

    function test_Allowlist_RecipientAddIsTimelocked() public {
        bytes32 id = _queueConfig(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, abi.encode(recipient));
        _signedCallExpectRevert(
            recipient,
            1 wei,
            "",
            abi.encodeWithSelector(ISafeFirewallGuard.RecipientNotAllowed.selector, recipient, 1 wei)
        );
        vm.warp(block.timestamp + CONFIG_DELAY);
        assertTrue(_execute(id), "execute");
        assertTrue(_signedCall(recipient, 1 wei, ""), "now allowed");
    }

    /// @dev A replacement replaces everything: the old constraint and allowValue are gone.
    function test_Allowlist_ReplacementIsWholeEntry() public {
        _allowEntry(target, SEL, true, _constraint(0, _word(recipient)));
        address other = _eoa("other");
        _allowEntry(target, SEL, false, _constraint(0, _word(other)));
        assertTrue(_signedCall(target, 0, _payData(other, 1)), "new constraint");
        _signedCallExpectRevert(
            target,
            0,
            _payData(recipient, 1),
            abi.encodeWithSelector(
                ISafeFirewallGuard.ConstraintViolated.selector, target, SEL, uint8(0), _word(recipient), _word(other)
            )
        );
        _signedCallExpectRevert(
            target,
            1 wei,
            _payData(other, 1),
            abi.encodeWithSelector(ISafeFirewallGuard.ValueNotAllowed.selector, target, SEL, 1 wei)
        );
    }

    // ================================================================ A3b removal

    function test_Allowlist_RemoveIsImmediate() public {
        _allowEntry(target, SEL, false);
        assertTrue(_removeEntry(target, SEL), "remove");
        _signedCallExpectRevert(target, 0, _payData(recipient, 1), _notAllowedCall(target, SEL));
    }

    function test_Allowlist_RemoveRecipientIsImmediate() public {
        _allowRecipient(recipient);
        assertTrue(_remove(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, abi.encode(_one(recipient))), "remove");
        _signedCallExpectRevert(
            recipient,
            1 wei,
            "",
            abi.encodeWithSelector(ISafeFirewallGuard.RecipientNotAllowed.selector, recipient, 1 wei)
        );
    }

    function test_Allowlist_RemoveSupersedesPendingAdd() public {
        bytes32 id =
            _queueConfig(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, _entryPayload(target, SEL, false, _noConstraints()));
        assertTrue(_removeEntry(target, SEL), "remove");
        vm.warp(block.timestamp + CONFIG_DELAY);
        _execSignedExpectRevert(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.execute, (id)),
            Enum.Operation.Call,
            abi.encodeWithSelector(ISafeFirewallGuard.ItemSuperseded.selector, id, uint64(0), uint64(1))
        );
    }

    /// @dev Nothing stored: no revert, the epoch still advances and the event still fires.
    function test_Allowlist_RemoveMissingEntryAdvancesEpochAndEmits() public {
        bytes32 key = keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.ALLOW_ENTRY, target, SEL));
        vm.expectEmit(true, false, false, true, address(guard));
        emit ISafeFirewallGuard.KeyEpochAdvanced(key, 1);
        assertTrue(_removeEntry(target, SEL), "remove of a missing entry");
        assertEq(guard.keyEpoch(key), 1, "epoch");
    }

    function test_Allowlist_ReplacementQueuedAfterRemovalSurvives() public {
        _allowEntry(target, SEL, false);
        assertTrue(_removeEntry(target, SEL), "remove");
        _allowEntry(target, SEL, false, _constraint(0, _word(recipient)));
        assertTrue(_signedCall(target, 0, _payData(recipient, 1)), "replacement live");
    }

    function test_Remove_KindNotRemovable() public {
        ISafeFirewallGuard.ItemKind[4] memory kinds = [
            ISafeFirewallGuard.ItemKind.ESCAPE,
            ISafeFirewallGuard.ItemKind.GUARDIAN_CHANGE,
            ISafeFirewallGuard.ItemKind.EXACT_CALL,
            ISafeFirewallGuard.ItemKind.CAP
        ];
        for (uint256 i = 0; i < kinds.length; i++) {
            _execSignedExpectRevert(
                address(guard),
                0,
                abi.encodeCall(ISafeFirewallGuard.remove, (kinds[i], abi.encode(target))),
                Enum.Operation.Call,
                abi.encodeWithSelector(ISafeFirewallGuard.KindNotRemovable.selector, kinds[i])
            );
        }
    }

    function test_Remove_ArrayPayloadRemovesAll() public {
        _apply(_two(_entryItem(target, SEL, false), _entryItem(target, OTHER_SEL, false)));
        EntryRef[] memory refs = new EntryRef[](2);
        refs[0] = EntryRef(target, SEL);
        refs[1] = EntryRef(target, OTHER_SEL);
        assertTrue(_remove(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, abi.encode(refs)), "one call");
        _signedCallExpectRevert(target, 0, _payData(recipient, 1), _notAllowedCall(target, SEL));
        _signedCallExpectRevert(target, 0, abi.encodeWithSelector(OTHER_SEL), _notAllowedCall(target, OTHER_SEL));
        assertEq(guard.keyEpoch(keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.ALLOW_ENTRY, target, SEL))), 1);
        assertEq(guard.keyEpoch(keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.ALLOW_ENTRY, target, OTHER_SEL))), 1);
    }

    function test_Remove_ArrayLengthRules() public {
        uint256[2] memory bad = [uint256(0), 33];
        for (uint256 i = 0; i < bad.length; i++) {
            _execSignedExpectRevert(
                address(guard),
                0,
                abi.encodeCall(
                    ISafeFirewallGuard.remove,
                    (ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, abi.encode(new address[](bad[i])))
                ),
                Enum.Operation.Call,
                abi.encodeWithSelector(ISafeFirewallGuard.ArrayLengthInvalid.selector, bad[i])
            );
        }
        assertTrue(_remove(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, abi.encode(new address[](32))), "32 items");
    }

    function test_Remove_ModulePathRejected() public {
        bytes memory d = abi.encodeCall(
            ISafeFirewallGuard.remove, (ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, abi.encode(target, SEL))
        );
        vm.expectRevert(
            abi.encodeWithSelector(ISafeFirewallGuard.GuardCallRejected.selector, ISafeFirewallGuard.remove.selector)
        );
        module.exec(safe, address(guard), 0, d, Enum.Operation.Call);
    }

    /// @dev Includes the guardian: it can only cancel, never remove.
    function testFuzz_Remove_DirectCallFromNonSafeReverts(address caller) public {
        vm.assume(caller != address(safe));
        vm.expectRevert(abi.encodeWithSelector(ISafeFirewallGuard.NotSafe.selector, caller));
        vm.prank(caller);
        guard.remove(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, abi.encode(target, SEL));
    }

    function test_Remove_GuardianCannotRemove() public {
        vm.expectRevert(abi.encodeWithSelector(ISafeFirewallGuard.NotSafe.selector, guardianAddr));
        vm.prank(guardianAddr);
        guard.remove(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, abi.encode(recipient));
    }

    // ================================================================ A4 value

    function test_Allowlist_EthToValueRecipientPasses() public {
        _allowRecipient(recipient);
        assertTrue(_signedCall(recipient, 1 ether, ""), "transfer");
        assertEq(recipient.balance, 1 ether);
    }

    function test_Allowlist_EthToNonRecipientReverts() public {
        address stranger = _eoa("stranger");
        _signedCallExpectRevert(
            stranger,
            1 ether,
            "",
            abi.encodeWithSelector(ISafeFirewallGuard.RecipientNotAllowed.selector, stranger, 1 ether)
        );
    }

    function test_Allowlist_EmptyCalldataWithoutRecipientReverts() public {
        address stranger = _eoa("stranger");
        _signedCallExpectRevert(
            stranger, 0, "", abi.encodeWithSelector(ISafeFirewallGuard.RecipientNotAllowed.selector, stranger, 0)
        );
    }

    function test_Allowlist_ValueWithoutAllowValueReverts() public {
        _allowEntry(target, SEL, false);
        _signedCallExpectRevert(
            target,
            1 wei,
            _payData(recipient, 1),
            abi.encodeWithSelector(ISafeFirewallGuard.ValueNotAllowed.selector, target, SEL, 1 wei)
        );
    }

    function test_Allowlist_ValueWithAllowValuePasses() public {
        _allowEntry(target, SEL, true);
        assertTrue(_signedCall(target, 1 wei, _payData(recipient, 1)), "value allowed");
    }

    // ================================================================ A5 short calldata

    function testFuzz_Allowlist_CalldataOneToThreeBytesReverts(uint256 n, bytes32 seed) public {
        n = bound(n, 1, 3);
        _allowRecipient(target); // a value recipient doesn't allow non-empty calldata
        bytes memory d = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            d[i] = seed[i];
        }
        _signedCallExpectRevert(
            target, 0, d, abi.encodeWithSelector(ISafeFirewallGuard.CalldataTooShort.selector, target, n)
        );
    }

    // ================================================================ A6 zero selector

    function test_Allowlist_ZeroSelectorNeedsOwnEntry() public {
        bytes memory d = abi.encodeWithSelector(bytes4(0), uint256(1));
        _signedCallExpectRevert(target, 0, d, _notAllowedCall(target, bytes4(0)));
        _allowEntry(target, bytes4(0), false);
        assertTrue(_signedCall(target, 0, d), "zero selector entry");
    }

    function test_Allowlist_ValueRecipientDoesNotAllowZeroSelector() public {
        _allowRecipient(target);
        _signedCallExpectRevert(target, 0, hex"00000000", _notAllowedCall(target, bytes4(0)));
    }

    // ================================================================ A7 forbidden targets

    function test_Queue_ForbiddenEntryTargetsRejected() public {
        address[5] memory f = _forbidden();
        for (uint256 i = 0; i < f.length; i++) {
            _queueConfigExpectRevert(
                ISafeFirewallGuard.ItemKind.ALLOW_ENTRY,
                _entryPayload(f[i], SEL, false, _noConstraints()),
                abi.encodeWithSelector(ISafeFirewallGuard.TargetForbidden.selector, f[i])
            );
        }
    }

    function test_Queue_ForbiddenRecipientsRejected() public {
        address[5] memory f = _forbidden();
        for (uint256 i = 0; i < f.length; i++) {
            _queueConfigExpectRevert(
                ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT,
                abi.encode(f[i]),
                abi.encodeWithSelector(ISafeFirewallGuard.TargetForbidden.selector, f[i])
            );
        }
    }

    // ================================================================ A8 CallView: entries read only themselves

    /// @dev The entry's calldata is 36 bytes. The next entry's bytes, which follow it in the batch
    ///      buffer, would satisfy word 1 if the view leaked past the entry.
    function test_Allowlist_BatchEntryConstraintCannotReadNextEntry() public {
        _allowEntry(target, SEL, false, _constraint(1, bytes32(0)));
        _allowRecipient(recipient);
        bytes memory packed = abi.encodePacked(
            BatchEncoding.call(target, 0, abi.encodeWithSelector(SEL, recipient)), BatchEncoding.call(recipient, 0, "")
        );
        _batchExpectRevert(
            packed,
            abi.encodeWithSelector(ISafeFirewallGuard.ConstraintOutOfRange.selector, target, SEL, uint8(1), uint256(36))
        );
    }

    // ================================================================ A9 module path parity

    function test_Allowlist_ModulePathDeniedByDefault() public {
        vm.expectRevert(_notAllowedCall(target, SEL));
        module.exec(safe, target, 0, _payData(recipient, 1), Enum.Operation.Call);
    }

    function test_Allowlist_ModulePathListedPasses() public {
        _allowEntry(target, SEL, false);
        assertTrue(module.exec(safe, target, 0, _payData(recipient, 1), Enum.Operation.Call), "module call");
        assertEq(callLog.count(), 1);
    }

    function test_Allowlist_ModulePathConstraintEnforced() public {
        _allowEntry(target, SEL, false, _constraint(0, _word(recipient)));
        address attacker = _eoa("attacker");
        vm.expectRevert(
            abi.encodeWithSelector(
                ISafeFirewallGuard.ConstraintViolated.selector, target, SEL, uint8(0), _word(attacker), _word(recipient)
            )
        );
        module.exec(safe, target, 0, _payData(attacker, 1), Enum.Operation.Call);
    }

    // ================================================================ A11 R1 and R2 need no entries

    function test_Allowlist_EscapeAndCancellationNeedNoEntries() public {
        assertTrue(_execSigned(address(safe), 0, "", Enum.Operation.Call), "R2 cancellation");
        bytes32 id = _queueEscape(address(0), bytes32(0));
        vm.warp(block.timestamp + ESCAPE_DELAY);
        assertTrue(_execSigned(address(safe), 0, _setModuleGuardData(address(0)), Enum.Operation.Call), "R1 step 1");
        assertTrue(_execSigned(address(safe), 0, _setGuardData(address(0)), Enum.Operation.Call), "R1 step 2");
        assertEq(uint8(_status(id)), uint8(ISafeFirewallGuard.ItemStatus.EXECUTED), "escape consumed");
    }

    // ================================================================ I2.6 R2 exact shape
    // Each near-cancellation differs from R2 in one field and must get the ordinary decision.

    function test_Cancellation_NonZeroValueIsNotCancellation() public {
        _execSignedExpectRevert(
            address(safe),
            1,
            "",
            Enum.Operation.Call,
            abi.encodeWithSelector(ISafeFirewallGuard.SelfCallNotAllowed.selector, bytes4(0))
        );
    }

    function testFuzz_Cancellation_NonEmptyDataIsNotCancellation(uint256 len, bytes32 seed) public {
        len = bound(len, 1, 3);
        bytes memory data = new bytes(len);
        for (uint256 i; i < len; ++i) {
            data[i] = seed[i];
        }
        bytes4 padded = bytes4(bytes32(seed) & bytes32(uint256(type(uint256).max) << (256 - 8 * len)));
        _execSignedExpectRevert(
            address(safe),
            0,
            data,
            Enum.Operation.Call,
            abi.encodeWithSelector(ISafeFirewallGuard.SelfCallNotAllowed.selector, padded)
        );
    }

    function test_Cancellation_DelegateCallIsNotCancellation() public {
        _execSignedExpectRevert(
            address(safe),
            0,
            "",
            Enum.Operation.DelegateCall,
            abi.encodeWithSelector(ISafeFirewallGuard.DelegateCallNotAllowed.selector, address(safe))
        );
    }

    function test_Cancellation_OtherTargetIsNotCancellation() public {
        address other = _eoa("not-the-safe");
        _execSignedExpectRevert(
            other,
            0,
            "",
            Enum.Operation.Call,
            abi.encodeWithSelector(ISafeFirewallGuard.RecipientNotAllowed.selector, other, uint256(0))
        );
    }

    // ================================================================ A13 EIP-7702

    function test_Allowlist_Eip7702DelegationChangesNothing() public {
        address eoa = _eoa("delegating-eoa");
        _allowEntry(eoa, SEL, false);
        _allowRecipient(eoa);
        _assertEoaDecisions(eoa);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", target)); // EIP-7702 delegation designator
        _assertEoaDecisions(eoa);
    }

    function _assertEoaDecisions(address eoa) internal {
        assertTrue(_signedCall(eoa, 0, _payData(recipient, 1)), "listed selector");
        assertTrue(_signedCall(eoa, 1 wei, ""), "value recipient");
        _signedCallExpectRevert(eoa, 0, abi.encodeWithSelector(OTHER_SEL), _notAllowedCall(eoa, OTHER_SEL));
    }

    // ================================================================ A14 Call only

    function test_Allowlist_DelegateCallToListedTargetRejected() public {
        _allowEntry(target, SEL, false);
        _execSignedExpectRevert(
            target,
            0,
            _payData(recipient, 1),
            Enum.Operation.DelegateCall,
            abi.encodeWithSelector(ISafeFirewallGuard.DelegateCallNotAllowed.selector, target)
        );
    }

    function test_Allowlist_ModuleDelegateCallToListedTargetRejected() public {
        _allowEntry(target, SEL, false);
        vm.expectRevert(abi.encodeWithSelector(ISafeFirewallGuard.ModuleDelegateCallNotAllowed.selector, target));
        module.exec(safe, target, 0, _payData(recipient, 1), Enum.Operation.DelegateCall);
    }

    // ================================================================ payload canonicality (policy, direct)

    function _forbiddenArg() internal view returns (address[4] memory) {
        return [address(safe), address(guard), infra.multiSendCallOnly, infra.permit2];
    }

    function _expectConfigRevert(ISafeFirewallGuard.ItemKind kind, bytes memory payload, bytes memory err) internal {
        vm.expectRevert(err);
        policy.decodeConfig(kind, payload, _forbiddenArg());
    }

    function _entryNotCanonical(uint256 n) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(
            ISafeFirewallGuard.PayloadNotCanonical.selector, ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, n
        );
    }

    function _setWord(bytes memory b, uint256 index, uint256 value) internal pure {
        assembly ("memory-safe") {
            mstore(add(add(b, 0x20), mul(index, 0x20)), value)
        }
    }

    function _validEntry() internal view returns (bytes memory) {
        return _entryPayload(target, SEL, false, _constraint(0, _word(recipient)));
    }

    function testFuzz_EntryPayload_DirtyTargetRejected(uint96 dirt) public {
        vm.assume(dirt != 0);
        bytes memory p = _validEntry();
        _setWord(p, 0, (uint256(dirt) << 160) | uint160(target));
        _expectConfigRevert(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, p, _entryNotCanonical(p.length));
    }

    function testFuzz_EntryPayload_DirtySelectorRejected(uint224 dirt) public {
        vm.assume(dirt != 0);
        bytes memory p = _validEntry();
        _setWord(p, 1, uint256(uint32(SEL)) << 224 | dirt);
        _expectConfigRevert(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, p, _entryNotCanonical(p.length));
    }

    function testFuzz_EntryPayload_BoolAboveOneRejected(uint256 b) public {
        b = bound(b, 2, type(uint256).max);
        bytes memory p = _validEntry();
        _setWord(p, 2, b);
        _expectConfigRevert(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, p, _entryNotCanonical(p.length));
    }

    function testFuzz_EntryPayload_WrongOffsetRejected(uint256 offset) public {
        vm.assume(offset != 0x80);
        bytes memory p = _validEntry();
        _setWord(p, 3, offset);
        _expectConfigRevert(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, p, _entryNotCanonical(p.length));
    }

    function test_EntryPayload_FiveConstraintsRejected() public {
        ISafeFirewallGuard.Constraint[] memory c = new ISafeFirewallGuard.Constraint[](5);
        bytes memory p = _entryPayload(target, SEL, false, c);
        _expectConfigRevert(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, p, _entryNotCanonical(p.length));
    }

    function testFuzz_EntryPayload_CountLengthMismatchRejected(uint256 count) public {
        count = bound(count, 0, 4);
        vm.assume(count != 1);
        bytes memory p = _validEntry(); // one constraint
        _setWord(p, 4, count);
        _expectConfigRevert(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, p, _entryNotCanonical(p.length));
    }

    function testFuzz_EntryPayload_DirtyIndexRejected(uint256 index) public {
        index = bound(index, 256, type(uint256).max);
        bytes memory p = _validEntry();
        _setWord(p, 5, index);
        _expectConfigRevert(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, p, _entryNotCanonical(p.length));
    }

    function testFuzz_EntryPayload_ShortRejected(bytes memory p) public {
        vm.assume(p.length < 5 * 32);
        _expectConfigRevert(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, p, _entryNotCanonical(p.length));
    }

    function testFuzz_EntryPayload_TrailingBytesRejected(uint256 extra) public {
        extra = bound(extra, 1, 64);
        bytes memory p = abi.encodePacked(_validEntry(), new bytes(extra));
        _expectConfigRevert(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, p, _entryNotCanonical(p.length));
    }

    function testFuzz_RecipientPayload_NonCanonicalRejected(bytes memory p, uint96 dirt) public {
        if (p.length == 32) {
            vm.assume(dirt != 0);
            _setWord(p, 0, (uint256(dirt) << 160) | uint160(recipient));
        }
        _expectConfigRevert(
            ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT,
            p,
            abi.encodeWithSelector(
                ISafeFirewallGuard.PayloadNotCanonical.selector, ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, p.length
            )
        );
    }

    function test_ConfigPayload_OtherKindsNotQueueable() public {
        ISafeFirewallGuard.ItemKind[3] memory kinds = [
            ISafeFirewallGuard.ItemKind.ESCAPE,
            ISafeFirewallGuard.ItemKind.GUARDIAN_CHANGE,
            ISafeFirewallGuard.ItemKind.EXACT_CALL
        ];
        for (uint256 i = 0; i < kinds.length; i++) {
            _expectConfigRevert(
                kinds[i],
                abi.encode(target),
                abi.encodeWithSelector(ISafeFirewallGuard.KindNotQueueable.selector, kinds[i])
            );
        }
    }

    function _notCanonical(ISafeFirewallGuard.ItemKind kind, uint256 n) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ISafeFirewallGuard.PayloadNotCanonical.selector, kind, n);
    }

    function testFuzz_RemovalPayload_EntryDirtyWordsRejected(uint96 dirtTarget, uint224 dirtSel) public {
        vm.assume(dirtTarget != 0 || dirtSel != 0);
        bytes memory p = _entryRefs(target, SEL);
        _setWord(p, 2, (uint256(dirtTarget) << 160) | uint160(target));
        _setWord(p, 3, uint256(uint32(SEL)) << 224 | dirtSel);
        vm.expectRevert(_entryNotCanonical(p.length));
        policy.removalKeys(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, p);
    }

    function testFuzz_RemovalPayload_RecipientDirtyWordRejected(uint96 dirt) public {
        vm.assume(dirt != 0);
        bytes memory p = abi.encode(_one(recipient));
        _setWord(p, 2, (uint256(dirt) << 160) | uint160(recipient));
        vm.expectRevert(_notCanonical(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, p.length));
        policy.removalKeys(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, p);
    }

    function testFuzz_RemovalPayload_SpenderDirtyWordRejected(uint96 dirt, bool second) public {
        vm.assume(dirt != 0);
        address[2][] memory pairs = new address[2][](1);
        pairs[0] = [target, recipient];
        bytes memory p = abi.encode(pairs);
        _setWord(p, second ? 3 : 2, (uint256(dirt) << 160) | uint160(second ? recipient : target));
        vm.expectRevert(_notCanonical(ISafeFirewallGuard.ItemKind.SPENDER, p.length));
        policy.removalKeys(ISafeFirewallGuard.ItemKind.SPENDER, p);
    }

    /// @dev A count that doesn't match the length: missing words, or extra ones.
    function testFuzz_RemovalPayload_LengthMismatchRejected(uint256 count, uint256 words) public {
        count = bound(count, 1, 32);
        words = bound(words, 0, 70);
        vm.assume(words != count);
        bytes memory p = new bytes(64 + words * 32);
        _setWord(p, 0, 0x20);
        _setWord(p, 1, count);
        vm.expectRevert(_notCanonical(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, p.length));
        policy.removalKeys(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, p);
    }

    function testFuzz_RemovalPayload_WrongOffsetRejected(uint256 offset) public {
        vm.assume(offset != 0x20);
        bytes memory p = abi.encode(_one(recipient));
        _setWord(p, 0, offset);
        vm.expectRevert(_notCanonical(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, p.length));
        policy.removalKeys(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, p);
    }

    function testFuzz_RemovalPayload_ShortRejected(bytes memory p) public {
        vm.assume(p.length < 64);
        vm.expectRevert(_entryNotCanonical(p.length));
        policy.removalKeys(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, p);
    }

    function test_RemovalPayload_KeysMatchFormula() public view {
        EntryRef[] memory refs = new EntryRef[](2);
        refs[0] = EntryRef(target, SEL);
        refs[1] = EntryRef(recipient, OTHER_SEL);
        bytes32[] memory keys = policy.removalKeys(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, abi.encode(refs));
        assertEq(keys.length, 2);
        assertEq(keys[0], keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.ALLOW_ENTRY, target, SEL)));
        assertEq(keys[1], keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.ALLOW_ENTRY, recipient, OTHER_SEL)));
        keys = policy.removalKeys(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, abi.encode(_one(recipient)));
        assertEq(keys[0], keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.VALUE_RECIPIENT, recipient)));
        address[2][] memory pairs = new address[2][](1);
        pairs[0] = [target, recipient];
        keys = policy.removalKeys(ISafeFirewallGuard.ItemKind.SPENDER, abi.encode(pairs));
        assertEq(keys[0], keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.SPENDER, target, recipient)));
    }
}

contract AllowlistUnitTest is AllowlistTest, LocalSafe {
    function setUp() public override(AllowlistTest, FirewallTestBase) {
        AllowlistTest.setUp();
    }
}

/// forge-config: default.fuzz.runs = 64
contract AllowlistForkTest is AllowlistTest, FeatureForkSafe {
    function setUp() public override(AllowlistTest, FirewallTestBase) {
        AllowlistTest.setUp();
    }
}
