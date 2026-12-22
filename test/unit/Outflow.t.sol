// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {FirewallTestBase} from "../base/FirewallTestBase.sol";
import {TimelockTestBase} from "../base/TimelockTestBase.sol";
import {LocalSafe} from "../base/LocalSafe.t.sol";
import {FeatureForkSafe} from "../base/ForkSafe.t.sol";
import {BatchEncoding} from "../helpers/BatchEncoding.sol";
import {SequenceExecutor} from "../mocks/SequenceExecutor.sol";
import {
    ITokenCalls,
    TestToken,
    NoReturnToken,
    FeeOnTransferToken,
    RevertOnZeroApproveToken,
    TestNft
} from "../mocks/Tokens.sol";

/// @notice Phase 7, O1-O18: outflow caps, approvals and revocations (ADR 0004, 0005, 0012 and
///         their Phase 7 amendments).
abstract contract OutflowTest is TimelockTestBase {
    uint256 internal constant CAP = 1000;
    uint256 internal constant MINTED = 1e30;
    address internal constant ETH = address(0);

    TestToken internal token;
    TestNft internal nft;
    address internal recipient;
    address internal spender;
    address internal stranger;

    function setUp() public virtual override {
        super.setUp();
        if (infra.singleton == address(0)) return;
        token = new TestToken(18);
        token.mint(address(safe), MINTED);
        nft = new TestNft();
        nft.mint(address(safe), 0);
        recipient = _eoa("recipient");
        spender = _eoa("spender");
        stranger = _eoa("stranger");
    }

    // ---------------------------------------------------------------- helpers

    function _transfer(address to, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeCall(ITokenCalls.transfer, (to, amount));
    }

    function _approve(address who, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeCall(ITokenCalls.approve, (who, amount));
    }

    function _increase(address who, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeCall(ITokenCalls.increaseAllowance, (who, amount));
    }

    function _forAll(address operator, bool approved) internal pure returns (bytes memory) {
        return abi.encodeCall(ITokenCalls.setApprovalForAll, (operator, approved));
    }

    /// @dev An entry for `transfer` on `t` and a cap, then a full refill period.
    function _transferReady(address t, uint256 cap) internal {
        _apply(_two(_entryItem(t, ITokenCalls.transfer.selector, false), _capItem(t, cap)));
        vm.warp(block.timestamp + 1 days);
    }

    /// @dev A SPENDER item for (`t`, `who`) and a cap, then a full refill period.
    function _spenderReady(address t, address who, uint256 cap) internal {
        _apply(_two(_spenderItem(t, who), _capItem(t, cap)));
        vm.warp(block.timestamp + 1 days);
    }

    function _call(address to, uint256 value, bytes memory data) internal returns (bool) {
        return _execSigned(to, value, data, Enum.Operation.Call);
    }

    function _callExpectRevert(address to, uint256 value, bytes memory data, bytes memory err) internal {
        _execSignedExpectRevert(to, value, data, Enum.Operation.Call, err);
    }

    function _batch(bytes memory packed) internal returns (bool) {
        return _execSigned(infra.multiSendCallOnly, 0, BatchEncoding.wrap(packed), Enum.Operation.DelegateCall);
    }

    function _batchExpectRevert(bytes memory packed, bytes memory err) internal {
        _execSignedExpectRevert(
            infra.multiSendCallOnly, 0, BatchEncoding.wrap(packed), Enum.Operation.DelegateCall, err
        );
    }

    function _level(address t) internal view returns (uint256 level) {
        (, level,) = guard.exposedBucket(t);
    }

    function _cap(address t) internal view returns (uint256 cap) {
        (cap,,) = guard.exposedBucket(t);
    }

    /// @dev The stored bucket, packed: levels settle lazily, so "unchanged" compares storage.
    function _bucketWords(address t) internal view returns (bytes32) {
        (uint256 cap, uint256 level, uint256 updatedAt) = guard.exposedBucket(t);
        return keccak256(abi.encode(cap, level, updatedAt));
    }

    function _lowerCaps(address[] memory tokens, uint256[] memory caps) internal returns (bool) {
        return _call(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.lowerCaps, (tokens, caps)));
    }

    function _lowerCapsExpectRevert(address[] memory tokens, uint256[] memory caps, bytes memory err) internal {
        _callExpectRevert(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.lowerCaps, (tokens, caps)), err);
    }

    function _uints(uint256 a) internal pure returns (uint256[] memory list) {
        list = new uint256[](1);
        list[0] = a;
    }

    function _queueItem(ConfigItem memory item) internal returns (bytes32 id) {
        vm.recordLogs();
        assertTrue(
            _call(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.queue, (item.kind, item.payload))), "queue"
        );
        id = _queuedId(vm.getRecordedLogs());
    }

    function _queueExpectRevert(ConfigItem memory item, bytes memory err) internal {
        _callExpectRevert(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.queue, (item.kind, item.payload)), err);
    }

    function _executeItem(bytes32 id) internal returns (bool) {
        return _call(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.execute, (id)));
    }

    function _exceeds(address t, uint256 amount, uint256 level) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ISafeFirewallGuard.OutflowExceedsCap.selector, t, amount, level);
    }

    function _notCapped(address t) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ISafeFirewallGuard.TokenNotCapped.selector, t);
    }

    function _countDebits(Vm.Log[] memory logs) internal view returns (uint256 n) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == address(guard) && logs[i].topics[0] == ISafeFirewallGuard.OutflowDebited.selector) {
                n++;
            }
        }
    }

    // ================================================================ O1 cap 0 by default

    function test_Outflow_UnconfiguredTokenTransferReverts() public {
        _allowEntry(address(token), ITokenCalls.transfer.selector, false);
        _callExpectRevert(address(token), 0, _transfer(recipient, 1), _notCapped(address(token)));
    }

    function test_Outflow_UncappedZeroAmountTransferReverts() public {
        _allowEntry(address(token), ITokenCalls.transfer.selector, false);
        _callExpectRevert(address(token), 0, _transfer(recipient, 0), _notCapped(address(token)));
    }

    /// @dev ERC-721 `transferFrom` shares the selector: the id is read as an amount, and an uncapped
    ///      target is rejected even for id 0.
    function test_Outflow_Erc721TransferFromOnUncappedReverts() public {
        _allowEntry(address(nft), ITokenCalls.transferFrom.selector, false);
        bytes memory d = abi.encodeCall(ITokenCalls.transferFrom, (address(safe), recipient, 0));
        _callExpectRevert(address(nft), 0, d, _notCapped(address(nft)));
    }

    // ================================================================ O2 ETH

    function test_Outflow_EthValueDebited() public {
        _allowRecipient(recipient);
        _setCap(ETH, 5 ether);
        vm.expectEmit(true, false, false, true, address(guard));
        emit ISafeFirewallGuard.OutflowDebited(ETH, 1 ether, 4 ether);
        assertTrue(_call(recipient, 1 ether, ""), "eth");
        assertEq(_level(ETH), 4 ether, "level");
    }

    function test_Outflow_EthOverCapReverts() public {
        _allowRecipient(recipient);
        _setCap(ETH, 1 ether);
        _callExpectRevert(recipient, 2 ether, "", _exceeds(ETH, 2 ether, 1 ether));
    }

    function test_Outflow_EthWithoutCapReverts() public {
        _allowRecipient(recipient);
        _callExpectRevert(recipient, 1 wei, "", _notCapped(ETH));
    }

    // ================================================================ O3 counted selectors

    function test_Outflow_TransferNeedsEntryAndCap() public {
        _setCap(address(token), CAP);
        _callExpectRevert(
            address(token),
            0,
            _transfer(recipient, 1),
            abi.encodeWithSelector(
                ISafeFirewallGuard.CallNotAllowed.selector, address(token), ITokenCalls.transfer.selector
            )
        );
        _allowEntry(address(token), ITokenCalls.transfer.selector, false);
        vm.warp(block.timestamp + 1 days);
        assertTrue(_call(address(token), 0, _transfer(recipient, 10)), "transfer");
        assertEq(_level(address(token)), CAP - 10, "counted");
        assertEq(token.balanceOf(recipient), 10, "moved");
    }

    function test_TransferFrom_AnyFromCounted() public {
        address other = _eoa("other");
        token.mint(other, 100);
        vm.prank(other);
        token.approve(address(safe), 100);
        _apply(
            _two(_entryItem(address(token), ITokenCalls.transferFrom.selector, false), _capItem(address(token), CAP))
        );
        vm.warp(block.timestamp + 1 days);
        bytes memory d = abi.encodeCall(ITokenCalls.transferFrom, (other, recipient, 40));
        assertTrue(_call(address(token), 0, d), "transferFrom");
        assertEq(_level(address(token)), CAP - 40, "counted although from != SAFE");
    }

    function test_Approval_CountsFullAmount() public {
        _spenderReady(address(token), spender, CAP);
        assertTrue(_call(address(token), 0, _approve(spender, 100)), "approve 100");
        assertTrue(_call(address(token), 0, _approve(spender, 50)), "approve 50");
        assertEq(_level(address(token)), CAP - 150, "each approval counts in full");
        assertEq(token.allowance(address(safe), spender), 50, "allowance");
    }

    function test_IncreaseAllowance_CountsIncrement() public {
        _spenderReady(address(token), spender, CAP);
        assertTrue(_call(address(token), 0, _increase(spender, 30)), "increase");
        assertEq(_level(address(token)), CAP - 30, "increment counted");
    }

    function test_Approval_MaxUintReverts() public {
        _spenderReady(address(token), spender, CAP);
        _callExpectRevert(
            address(token),
            0,
            _approve(spender, type(uint256).max),
            abi.encodeWithSelector(ISafeFirewallGuard.UnlimitedApproval.selector, address(token), spender)
        );
    }

    function test_IncreaseAllowance_MaxUintReverts() public {
        _spenderReady(address(token), spender, CAP);
        _callExpectRevert(
            address(token),
            0,
            _increase(spender, type(uint256).max),
            abi.encodeWithSelector(ISafeFirewallGuard.UnlimitedApproval.selector, address(token), spender)
        );
    }

    function test_Approval_UnlistedSpenderReverts() public {
        _spenderReady(address(token), spender, CAP);
        _callExpectRevert(
            address(token),
            0,
            _approve(stranger, 100),
            abi.encodeWithSelector(ISafeFirewallGuard.SpenderNotAllowed.selector, address(token), stranger)
        );
    }

    function test_Approval_ListedSpenderPasses() public {
        _spenderReady(address(token), spender, CAP);
        assertTrue(_call(address(token), 0, _approve(spender, 100)), "approve");
        assertEq(token.allowance(address(safe), spender), 100, "allowance");
    }

    function test_Approval_RemovedSpenderReverts() public {
        _spenderReady(address(token), spender, CAP);
        ISafeFirewallGuard.ItemKind kind = ISafeFirewallGuard.ItemKind.SPENDER;
        address[2][] memory pairs = new address[2][](1);
        pairs[0] = [address(token), spender];
        assertTrue(_call(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.remove, (kind, abi.encode(pairs)))));
        _callExpectRevert(
            address(token),
            0,
            _approve(spender, 100),
            abi.encodeWithSelector(ISafeFirewallGuard.SpenderNotAllowed.selector, address(token), spender)
        );
    }

    function test_DecreaseAllowance_IsOrdinaryCall() public {
        bytes memory d = abi.encodeCall(ITokenCalls.decreaseAllowance, (spender, 0));
        _callExpectRevert(
            address(token),
            0,
            d,
            abi.encodeWithSelector(
                ISafeFirewallGuard.CallNotAllowed.selector, address(token), ITokenCalls.decreaseAllowance.selector
            )
        );
        _apply(
            _two(
                _entryItem(address(token), ITokenCalls.decreaseAllowance.selector, false), _capItem(address(token), CAP)
            )
        );
        vm.warp(block.timestamp + 1 days);
        bytes32 before = _bucketWords(address(token));
        assertTrue(_call(address(token), 0, d), "with an entry");
        assertEq(_bucketWords(address(token)), before, "not counted");
    }

    function test_Outflow_NonCanonicalTransferReverts() public {
        _transferReady(address(token), CAP);
        bytes4 sel = ITokenCalls.transfer.selector;
        bytes memory appended = abi.encodePacked(_transfer(recipient, 1), bytes1(0x01));
        _callExpectRevert(
            address(token),
            0,
            appended,
            abi.encodeWithSelector(ISafeFirewallGuard.OutflowNotCanonical.selector, address(token), sel, 69)
        );
        bytes memory dirty = abi.encodePacked(sel, uint256(1) << 200 | uint160(recipient), uint256(1));
        _callExpectRevert(
            address(token),
            0,
            dirty,
            abi.encodeWithSelector(ISafeFirewallGuard.OutflowNotCanonical.selector, address(token), sel, 68)
        );
    }

    function test_Approval_WithValueReverts() public {
        _spenderReady(address(token), spender, CAP);
        _callExpectRevert(
            address(token),
            1 wei,
            _approve(spender, 100),
            abi.encodeWithSelector(
                ISafeFirewallGuard.ValueNotAllowed.selector, address(token), ITokenCalls.approve.selector, 1 wei
            )
        );
    }

    // ================================================================ O4 Permit2

    function test_Approval_Permit2SpenderReverts() public {
        _setCap(address(token), CAP);
        _callExpectRevert(
            address(token),
            0,
            _approve(infra.permit2, 100),
            abi.encodeWithSelector(ISafeFirewallGuard.Permit2ApprovalRejected.selector, address(token), 100)
        );
    }

    function test_Config_AllowlistingPermit2Reverts() public {
        _queueExpectRevert(
            _spenderItem(address(token), infra.permit2),
            abi.encodeWithSelector(ISafeFirewallGuard.TargetForbidden.selector, infra.permit2)
        );
    }

    function test_Config_ForbiddenSpendersRejected() public {
        address[5] memory forbidden =
            [address(safe), address(guard), address(0), infra.multiSendCallOnly, infra.permit2];
        for (uint256 i = 0; i < forbidden.length; i++) {
            bytes memory err = abi.encodeWithSelector(ISafeFirewallGuard.TargetForbidden.selector, forbidden[i]);
            _queueExpectRevert(_spenderItem(address(token), forbidden[i]), err);
            _queueExpectRevert(_spenderItem(forbidden[i], spender), err);
        }
    }

    // ---------------------------------------------------------------- payloads (policy, direct)

    function _forbiddenArg() internal view returns (address[4] memory) {
        return [address(safe), address(guard), infra.multiSendCallOnly, infra.permit2];
    }

    function _setWord(bytes memory b, uint256 index, uint256 value) internal pure {
        assembly ("memory-safe") {
            mstore(add(add(b, 0x20), mul(index, 0x20)), value)
        }
    }

    function testFuzz_SpenderPayload_NonCanonicalRejected(bytes memory p, uint96 dirt, bool second) public {
        if (p.length == 64) {
            vm.assume(dirt != 0);
            p = abi.encode(address(token), spender);
            _setWord(p, second ? 1 : 0, (uint256(dirt) << 160) | uint160(second ? spender : address(token)));
        }
        vm.expectRevert(
            abi.encodeWithSelector(
                ISafeFirewallGuard.PayloadNotCanonical.selector, ISafeFirewallGuard.ItemKind.SPENDER, p.length
            )
        );
        policy.decodeConfig(ISafeFirewallGuard.ItemKind.SPENDER, p, _forbiddenArg());
    }

    function testFuzz_CapPayload_NonCanonicalRejected(bytes memory p, uint96 dirt) public {
        if (p.length == 64) {
            vm.assume(dirt != 0);
            p = abi.encode(address(token), CAP);
            _setWord(p, 0, (uint256(dirt) << 160) | uint160(address(token)));
        }
        vm.expectRevert(
            abi.encodeWithSelector(
                ISafeFirewallGuard.PayloadNotCanonical.selector, ISafeFirewallGuard.ItemKind.CAP, p.length
            )
        );
        policy.decodeConfig(ISafeFirewallGuard.ItemKind.CAP, p, _forbiddenArg());
    }

    function test_CapPayload_Words() public view {
        (bytes32 key, bytes32[5] memory words) =
            policy.decodeConfig(ISafeFirewallGuard.ItemKind.CAP, abi.encode(ETH, CAP), _forbiddenArg());
        assertEq(key, keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.CAP, ETH)), "key");
        assertEq(uint256(words[1]), CAP, "cap word");
        assertEq(address(uint160(uint256(words[2]))), ETH, "token word");
    }

    // ================================================================ O5 revocations

    /// @dev No entries, no SPENDER items, no caps: the revocation still passes (P1).
    function test_Revocation_ApproveZeroPassesUnderHostileConfig() public {
        vm.prank(address(safe));
        token.approve(stranger, 500);
        assertTrue(_call(address(token), 0, _approve(stranger, 0)), "revocation");
        assertEq(token.allowance(address(safe), stranger), 0, "revoked");
    }

    function test_Revocation_NotDebited() public {
        _setCap(address(token), CAP);
        bytes32 before = _bucketWords(address(token));
        vm.recordLogs();
        assertTrue(_call(address(token), 0, _approve(stranger, 0)), "revocation");
        assertEq(_countDebits(vm.getRecordedLogs()), 0, "no debit");
        assertEq(_bucketWords(address(token)), before, "bucket untouched");
    }

    function test_Revocation_WithValueGoesThroughPipeline() public {
        _callExpectRevert(
            address(token),
            1 wei,
            _approve(stranger, 0),
            abi.encodeWithSelector(
                ISafeFirewallGuard.ValueNotAllowed.selector, address(token), ITokenCalls.approve.selector, 1 wei
            )
        );
    }

    function test_Revocation_NonCanonicalIsNotRevocation() public {
        bytes4 sel = ITokenCalls.approve.selector;
        _callExpectRevert(
            address(token),
            0,
            abi.encodePacked(_approve(stranger, 0), bytes1(0)),
            abi.encodeWithSelector(ISafeFirewallGuard.OutflowNotCanonical.selector, address(token), sel, 69)
        );
        _callExpectRevert(
            address(token),
            0,
            abi.encodePacked(sel, uint256(1) << 160 | uint160(stranger), uint256(0)),
            abi.encodeWithSelector(ISafeFirewallGuard.OutflowNotCanonical.selector, address(token), sel, 68)
        );
    }

    function test_Revocation_ApproveZeroToPermit2Passes() public {
        assertTrue(_call(address(token), 0, _approve(infra.permit2, 0)), "revoke Permit2");
    }

    // ================================================================ O6 setApprovalForAll

    function test_SetApprovalForAll_TrueReverts() public {
        _callExpectRevert(
            address(nft),
            0,
            _forAll(stranger, true),
            abi.encodeWithSelector(ISafeFirewallGuard.ApprovalForAllRejected.selector, address(nft), stranger)
        );
    }

    function test_SetApprovalForAll_FalsePasses() public {
        vm.prank(address(safe));
        nft.setApprovalForAll(stranger, true);
        assertTrue(_call(address(nft), 0, _forAll(stranger, false)), "revocation");
        assertFalse(nft.isApprovedForAll(address(safe), stranger), "revoked");
    }

    function test_SetApprovalForAll_DirtyBoolReverts() public {
        bytes4 sel = ITokenCalls.setApprovalForAll.selector;
        _callExpectRevert(
            address(nft),
            0,
            abi.encodePacked(sel, uint256(uint160(stranger)), uint256(2)),
            abi.encodeWithSelector(ISafeFirewallGuard.OutflowNotCanonical.selector, address(nft), sel, 68)
        );
    }

    // ================================================================ O7 bucket mechanics

    function test_Bucket_RefillsLinearly() public {
        _transferReady(address(token), CAP);
        assertTrue(_call(address(token), 0, _transfer(recipient, CAP)), "drain");
        vm.warp(block.timestamp + 12 hours);
        _callExpectRevert(address(token), 0, _transfer(recipient, 501), _exceeds(address(token), 501, 500));
        assertTrue(_call(address(token), 0, _transfer(recipient, 500)), "half refilled");
    }

    function test_Bucket_NeverExceedsCapacity() public {
        _transferReady(address(token), CAP);
        vm.warp(block.timestamp + 10 days);
        _callExpectRevert(address(token), 0, _transfer(recipient, CAP + 1), _exceeds(address(token), CAP + 1, CAP));
    }

    /// @dev O18: `safeTxGas > 0` and a failing inner call: the nonce is used, nothing is debited.
    function test_Bucket_DebitOnlyOnSuccess() public {
        _transferReady(address(token), CAP);
        (, uint256 levelBefore, uint256 updatedBefore) = guard.exposedBucket(address(token));
        bool ok = _execSignedWithGas(
            address(token), 0, _transfer(recipient, MINTED + 1), Enum.Operation.Call, NON_ZERO_SAFE_TX_GAS
        );
        assertFalse(ok, "inner call failed");
        (, uint256 levelAfter, uint256 updatedAfter) = guard.exposedBucket(address(token));
        assertEq(levelAfter, levelBefore, "level");
        assertEq(updatedAfter, updatedBefore, "updatedAt");
    }

    function test_Bucket_DebitEmitsEvent() public {
        _transferReady(address(token), CAP);
        vm.expectEmit(true, false, false, true, address(guard));
        emit ISafeFirewallGuard.OutflowDebited(address(token), 10, CAP - 10);
        assertTrue(_call(address(token), 0, _transfer(recipient, 10)), "transfer");
    }

    // ================================================================ O9 cap changes

    function test_Bucket_SettlesAtOldRateBeforeCapChange() public {
        _transferReady(address(token), CAP);
        assertTrue(_call(address(token), 0, _transfer(recipient, CAP)), "drain");
        vm.warp(block.timestamp + 6 hours);
        assertTrue(_lowerCaps(_one(address(token)), _uints(800)), "lower");
        assertEq(_level(address(token)), 250, "6h at the old rate (1000/day), not the new one (800/day)");
    }

    function test_Bucket_RaiseKeepsLevel() public {
        _transferReady(address(token), CAP);
        bytes32 id = _queueItem(_capItem(address(token), 5 * CAP));
        vm.warp(block.timestamp + CONFIG_DELAY);
        assertTrue(_executeItem(id), "raise");
        assertEq(_cap(address(token)), 5 * CAP, "cap");
        assertEq(_level(address(token)), CAP, "level kept: no instant top-up");
        _callExpectRevert(address(token), 0, _transfer(recipient, CAP + 1), _exceeds(address(token), CAP + 1, CAP));
    }

    function test_Bucket_RaiseIsTimelocked() public {
        bytes32 id = _queueItem(_capItem(address(token), CAP));
        ISafeFirewallGuard.Item memory item = guard.getItem(id);
        _callExpectRevert(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.execute, (id)),
            abi.encodeWithSelector(ISafeFirewallGuard.NotMatured.selector, id, item.eta)
        );
        assertEq(item.eta, block.timestamp + CONFIG_DELAY, "48h");
    }

    function test_Bucket_LowerClampsLevel() public {
        _transferReady(address(token), CAP);
        assertTrue(_lowerCaps(_one(address(token)), _uints(300)), "lower");
        assertEq(_cap(address(token)), 300, "cap");
        assertEq(_level(address(token)), 300, "clamped");
    }

    function test_Bucket_LowerIsImmediate() public {
        _transferReady(address(token), CAP);
        assertTrue(_lowerCaps(_one(address(token)), _uints(300)), "lower");
        _callExpectRevert(address(token), 0, _transfer(recipient, 301), _exceeds(address(token), 301, 300));
    }

    function test_Bucket_FirstCapStartsEmpty() public {
        _allowEntry(address(token), ITokenCalls.transfer.selector, false);
        bytes32 id = _queueItem(_capItem(address(token), CAP));
        vm.warp(block.timestamp + CONFIG_DELAY);
        vm.expectEmit(true, false, false, true, address(guard));
        emit ISafeFirewallGuard.CapSet(address(token), CAP, 0);
        assertTrue(_executeItem(id), "first cap");
        _callExpectRevert(address(token), 0, _transfer(recipient, 1), _exceeds(address(token), 1, 0));
    }

    function test_Config_CapTooLargeRejected() public {
        uint256 tooLarge = uint256(type(uint192).max) + 1;
        _queueExpectRevert(
            _capItem(address(token), tooLarge),
            abi.encodeWithSelector(ISafeFirewallGuard.CapTooLarge.selector, address(token), tooLarge)
        );
        _queueItem(_capItem(address(token), type(uint192).max));
    }

    function test_Config_CapNotRemovable() public {
        _callExpectRevert(
            address(guard),
            0,
            abi.encodeCall(
                ISafeFirewallGuard.remove, (ISafeFirewallGuard.ItemKind.CAP, abi.encode(_one(address(token))))
            ),
            abi.encodeWithSelector(ISafeFirewallGuard.KindNotRemovable.selector, ISafeFirewallGuard.ItemKind.CAP)
        );
    }

    // ================================================================ O10 batches

    function test_Batch_OutflowAccumulatesAcrossInnerCalls() public {
        _transferReady(address(token), CAP);
        bytes memory packed = abi.encodePacked(
            BatchEncoding.call(address(token), 0, _transfer(recipient, 300)),
            BatchEncoding.call(address(token), 0, _transfer(recipient, 400))
        );
        vm.expectEmit(true, false, false, true, address(guard));
        emit ISafeFirewallGuard.OutflowDebited(address(token), 700, CAP - 700);
        assertTrue(_batch(packed), "batch");
        assertEq(_level(address(token)), CAP - 700, "one debit for the batch");
    }

    function test_Batch_AccumulatedOverCapReverts() public {
        _transferReady(address(token), CAP);
        bytes memory packed = abi.encodePacked(
            BatchEncoding.call(address(token), 0, _transfer(recipient, 600)),
            BatchEncoding.call(address(token), 0, _transfer(recipient, 600))
        );
        _batchExpectRevert(packed, _exceeds(address(token), 1200, CAP));
    }

    /// @dev 7.Q5 fix: a single counted amount above 192 bits gets a named error before any sum, so
    ///      two maximum-size transfers in one batch never reach a checked-arithmetic Panic.
    function test_Batch_TwoMaxSizeTransfersGiveNamedError() public {
        _transferReady(address(token), CAP);
        bytes memory packed = abi.encodePacked(
            BatchEncoding.call(address(token), 0, _transfer(recipient, type(uint256).max)),
            BatchEncoding.call(address(token), 0, _transfer(recipient, type(uint256).max))
        );
        _batchExpectRevert(
            packed,
            abi.encodeWithSelector(ISafeFirewallGuard.AmountTooLarge.selector, address(token), type(uint256).max)
        );
    }

    /// @dev Two amounts at the 192-bit limit are summed without overflow and fail on the cap.
    function test_Batch_TwoUint192MaxTransfersSumWithoutOverflow() public {
        uint256 max192 = type(uint192).max;
        token.mint(address(safe), 2 * max192);
        _transferReady(address(token), CAP);
        bytes memory packed = abi.encodePacked(
            BatchEncoding.call(address(token), 0, _transfer(recipient, max192)),
            BatchEncoding.call(address(token), 0, _transfer(recipient, max192))
        );
        _batchExpectRevert(packed, _exceeds(address(token), 2 * max192, CAP));
    }

    function testFuzz_Outflow_AmountAbove192BitsRejected(uint256 amount) public {
        amount = bound(amount, uint256(type(uint192).max) + 1, type(uint256).max);
        _transferReady(address(token), CAP);
        _callExpectRevert(
            address(token),
            0,
            _transfer(recipient, amount),
            abi.encodeWithSelector(ISafeFirewallGuard.AmountTooLarge.selector, address(token), amount)
        );
    }

    // ================================================================ O11 transient map, end to end

    /// @dev Transient storage outlives one Safe execution within an Ethereum transaction, so a total
    ///      left behind would be debited again by the next execution. SequenceExecutor runs three
    ///      executions in one call frame: a success, a failure (`safeTxGas > 0`), and an ETH transfer.
    function test_TransientMap_ClearedAfterPostCheck() public {
        _transferReady(address(token), CAP);
        _allowRecipient(recipient);
        _setCap(ETH, 1 ether);
        SequenceExecutor sequencer = new SequenceExecutor();
        uint256 n = safe.nonce();
        SequenceExecutor.Step[] memory steps = new SequenceExecutor.Step[](3);
        steps[0] = SequenceExecutor.Step(
            address(safe), _signedExecCalldata(address(token), 0, _transfer(recipient, 100), Enum.Operation.Call, 0, n)
        );
        steps[1] = SequenceExecutor.Step(
            address(safe),
            _signedExecCalldata(
                address(token), 0, _transfer(recipient, MINTED + 1), Enum.Operation.Call, NON_ZERO_SAFE_TX_GAS, n + 1
            )
        );
        steps[2] = SequenceExecutor.Step(
            address(safe), _signedExecCalldata(recipient, 1 wei, "", Enum.Operation.Call, 0, n + 2)
        );
        (bool[] memory ok,) = sequencer.run(steps);
        assertTrue(ok[0] && ok[1] && ok[2], "all three executions");
        assertEq(safe.nonce(), n + 3, "three nonces");
        assertEq(_level(address(token)), CAP - 100, "token debited once");
        assertEq(_level(ETH), 1 ether - 1 wei, "eth debited once");
    }

    /// @dev The same three executions on the module path, whose post-hook clears the map separately.
    function test_TransientMap_ClearedAfterModulePostCheck() public {
        _transferReady(address(token), CAP);
        _allowRecipient(recipient);
        _setCap(ETH, 1 ether);
        SequenceExecutor sequencer = new SequenceExecutor();
        SequenceExecutor.Step[] memory steps = new SequenceExecutor.Step[](3);
        steps[0] = SequenceExecutor.Step(
            address(module),
            abi.encodeCall(module.exec, (safe, address(token), 0, _transfer(recipient, 100), Enum.Operation.Call))
        );
        steps[1] = SequenceExecutor.Step(
            address(module),
            abi.encodeCall(
                module.exec, (safe, address(token), 0, _transfer(recipient, MINTED + 1), Enum.Operation.Call)
            )
        );
        steps[2] = SequenceExecutor.Step(
            address(module), abi.encodeCall(module.exec, (safe, recipient, 1 wei, "", Enum.Operation.Call))
        );
        (bool[] memory ok, bytes[] memory ret) = sequencer.run(steps);
        assertTrue(ok[0] && ok[1] && ok[2], "all three module calls returned");
        assertTrue(abi.decode(ret[0], (bool)), "first succeeded");
        assertFalse(abi.decode(ret[1], (bool)), "second failed");
        assertTrue(abi.decode(ret[2], (bool)), "third succeeded");
        assertEq(_level(address(token)), CAP - 100, "token debited once");
        assertEq(_level(ETH), 1 ether - 1 wei, "eth debited once");
    }

    /// @dev Eight distinct tokens pass and get the full post-check (the typed transient snapshot is
    ///      intact); a ninth reverts in the pre-check.
    function test_Outflow_NinthTokenInBatchReverts() public {
        TestToken[] memory tokens = new TestToken[](9);
        ConfigItem[] memory items = new ConfigItem[](18);
        for (uint256 i = 0; i < 9; i++) {
            tokens[i] = new TestToken(18);
            tokens[i].mint(address(safe), CAP);
            items[2 * i] = _entryItem(address(tokens[i]), ITokenCalls.transfer.selector, false);
            items[2 * i + 1] = _capItem(address(tokens[i]), CAP);
        }
        _apply(items);
        vm.warp(block.timestamp + 1 days);
        bytes memory eight;
        for (uint256 i = 0; i < 8; i++) {
            eight = abi.encodePacked(eight, BatchEncoding.call(address(tokens[i]), 0, _transfer(recipient, 1)));
        }
        assertTrue(_batch(eight), "eight tokens");
        bytes memory nine = abi.encodePacked(eight, BatchEncoding.call(address(tokens[8]), 0, _transfer(recipient, 1)));
        _batchExpectRevert(nine, abi.encodeWithSelector(ISafeFirewallGuard.TooManyTokens.selector, 8));
    }

    // ================================================================ O12 non-standard tokens

    function test_WeirdToken_NoReturnValueTransferCounted() public {
        NoReturnToken t = new NoReturnToken();
        t.mint(address(safe), CAP);
        _transferReady(address(t), CAP);
        assertTrue(_call(address(t), 0, _transfer(recipient, 10)), "transfer");
        assertEq(_level(address(t)), CAP - 10, "counted");
    }

    function test_WeirdToken_FeeOnTransferCountsRequestedAmount() public {
        FeeOnTransferToken t = new FeeOnTransferToken();
        t.mint(address(safe), CAP);
        _transferReady(address(t), CAP);
        assertTrue(_call(address(t), 0, _transfer(recipient, 100)), "transfer");
        assertEq(t.balanceOf(recipient), 90, "fee taken");
        assertEq(_level(address(t)), CAP - 100, "requested amount counted");
    }

    function test_WeirdToken_RevertOnZeroApproveRevokedWithOne() public {
        RevertOnZeroApproveToken t = new RevertOnZeroApproveToken();
        vm.prank(address(safe));
        t.approve(stranger, 500);
        _setCap(address(t), CAP);
        assertTrue(_call(address(t), 0, _approve(stranger, 1)), "approve(_, 1) to an unlisted spender");
        assertEq(t.allowance(address(safe), stranger), 1, "residual allowance");
        assertEq(_level(address(t)), CAP - 1, "1 counted");
    }

    // ================================================================ O12b / O17 approve(_, 1)

    function test_Approval_OneToUnlistedSpenderPassesAndCountsOne() public {
        _setCap(address(token), CAP);
        assertTrue(_call(address(token), 0, _approve(stranger, 1)), "approve 1");
        assertEq(_level(address(token)), CAP - 1, "1 counted");
    }

    function test_Approval_TwoToUnlistedSpenderReverts() public {
        _setCap(address(token), CAP);
        _callExpectRevert(
            address(token),
            0,
            _approve(stranger, 2),
            abi.encodeWithSelector(ISafeFirewallGuard.SpenderNotAllowed.selector, address(token), stranger)
        );
    }

    function test_Approval_OneOnZeroDecimalTokenCountsAgainstCap() public {
        TestToken t = new TestToken(0);
        _setCap(address(t), 1);
        assertTrue(_call(address(t), 0, _approve(stranger, 1)), "first");
        _callExpectRevert(address(t), 0, _approve(spender, 1), _exceeds(address(t), 1, 0));
    }

    function test_Approval_OneToPermit2Reverts() public {
        _setCap(address(token), CAP);
        _callExpectRevert(
            address(token),
            0,
            _approve(infra.permit2, 1),
            abi.encodeWithSelector(ISafeFirewallGuard.Permit2ApprovalRejected.selector, address(token), 1)
        );
    }

    function testFuzz_Approval_AnyNonZeroToPermit2Reverts(uint256 amount) public {
        amount = bound(amount, 1, type(uint256).max - 1);
        _callExpectRevert(
            address(token),
            0,
            _approve(infra.permit2, amount),
            abi.encodeWithSelector(ISafeFirewallGuard.Permit2ApprovalRejected.selector, address(token), amount)
        );
    }

    function test_Approval_OneOnUncappedTokenReverts() public {
        _callExpectRevert(address(token), 0, _approve(stranger, 1), _notCapped(address(token)));
    }

    // ================================================================ O13 blocked transaction

    function test_Bucket_BlockedTxBecomesValidAfterRefill() public {
        _transferReady(address(token), CAP);
        assertTrue(_call(address(token), 0, _transfer(recipient, CAP)), "drain");
        SafeTx memory t = _safeTx(address(token), 0, _transfer(recipient, 500), Enum.Operation.Call);
        _execTxExpectRevert(t, _exceeds(address(token), 500, 0));
        vm.warp(block.timestamp + 12 hours);
        assertTrue(_execTx(t), "same signed transaction, no state change");
    }

    // ================================================================ O14 lowerCaps

    function test_LowerCaps_NotCallableDirectly() public {
        vm.expectRevert(abi.encodeWithSelector(ISafeFirewallGuard.NotSafe.selector, stranger));
        vm.prank(stranger);
        guard.lowerCaps(_one(address(token)), _uints(0));
    }

    function test_LowerCaps_ModulePathRejected() public {
        bytes memory d = abi.encodeCall(ISafeFirewallGuard.lowerCaps, (_one(address(token)), _uints(0)));
        vm.expectRevert(
            abi.encodeWithSelector(ISafeFirewallGuard.GuardCallRejected.selector, ISafeFirewallGuard.lowerCaps.selector)
        );
        module.exec(safe, address(guard), 0, d, Enum.Operation.Call);
    }

    function test_LowerCaps_RaiseRejected() public {
        _setCap(address(token), CAP);
        _lowerCapsExpectRevert(
            _one(address(token)),
            _uints(CAP + 1),
            abi.encodeWithSelector(ISafeFirewallGuard.CapNotLower.selector, address(token), CAP, CAP + 1)
        );
    }

    function test_LowerCaps_ZeroToZeroAllowed() public {
        bytes32 key = keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.CAP, address(token)));
        assertTrue(_lowerCaps(_one(address(token)), _uints(0)), "0 -> 0");
        assertEq(guard.keyEpoch(key), 1, "epoch advanced");
    }

    function test_LowerCaps_SettlesThenClamps() public {
        _transferReady(address(token), CAP);
        assertTrue(_call(address(token), 0, _transfer(recipient, 900)), "spend");
        vm.warp(block.timestamp + 12 hours);
        vm.expectEmit(true, false, false, true, address(guard));
        emit ISafeFirewallGuard.CapSet(address(token), 400, 400);
        assertTrue(_lowerCaps(_one(address(token)), _uints(400)), "lower");
        (uint256 cap, uint256 level, uint256 updatedAt) = guard.exposedBucket(address(token));
        assertEq(cap, 400, "cap");
        assertEq(level, 400, "settled to 600 at the old rate, then clamped");
        assertEq(updatedAt, block.timestamp, "updatedAt");
    }

    function test_LowerCaps_SupersedesPendingRaise() public {
        _setCap(address(token), CAP);
        bytes32 id = _queueItem(_capItem(address(token), 5 * CAP));
        assertTrue(_lowerCaps(_one(address(token)), _uints(CAP)), "lower to the same cap");
        vm.warp(block.timestamp + CONFIG_DELAY);
        _callExpectRevert(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.execute, (id)),
            abi.encodeWithSelector(ISafeFirewallGuard.ItemSuperseded.selector, id, uint64(0), uint64(1))
        );
    }

    function test_LowerCaps_ManyTokensOneCall() public {
        TestToken other = new TestToken(18);
        _apply(_two(_capItem(address(token), CAP), _capItem(address(other), CAP)));
        address[] memory tokens = new address[](3);
        tokens[0] = address(token);
        tokens[1] = address(other);
        tokens[2] = ETH;
        uint256[] memory caps = new uint256[](3);
        caps[0] = 10;
        caps[1] = 20;
        assertTrue(_lowerCaps(tokens, caps), "one call");
        assertEq(_cap(address(token)), 10);
        assertEq(_cap(address(other)), 20);
        for (uint256 i = 0; i < 3; i++) {
            assertEq(guard.keyEpoch(keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.CAP, tokens[i]))), 1);
        }
    }

    function test_LowerCaps_ArrayLengthRules() public {
        _lowerCapsExpectRevert(
            new address[](0),
            new uint256[](0),
            abi.encodeWithSelector(ISafeFirewallGuard.ArrayLengthInvalid.selector, 0)
        );
        _lowerCapsExpectRevert(
            new address[](33),
            new uint256[](33),
            abi.encodeWithSelector(ISafeFirewallGuard.ArrayLengthInvalid.selector, 33)
        );
        _lowerCapsExpectRevert(
            new address[](2),
            new uint256[](1),
            abi.encodeWithSelector(ISafeFirewallGuard.ArrayLengthMismatch.selector, 2, 1)
        );
        assertTrue(_lowerCaps(new address[](32), new uint256[](32)), "32 items");
    }

    // ================================================================ O15 module path and batches

    function test_Outflow_ModulePathCounted() public {
        _transferReady(address(token), CAP);
        assertTrue(module.exec(safe, address(token), 0, _transfer(recipient, 10), Enum.Operation.Call), "module");
        assertEq(_level(address(token)), CAP - 10, "counted");
    }

    function test_Approval_ModulePathSpenderRequired() public {
        _spenderReady(address(token), spender, CAP);
        vm.expectRevert(abi.encodeWithSelector(ISafeFirewallGuard.SpenderNotAllowed.selector, address(token), stranger));
        module.exec(safe, address(token), 0, _approve(stranger, 100), Enum.Operation.Call);
        assertTrue(module.exec(safe, address(token), 0, _approve(spender, 100), Enum.Operation.Call), "listed");
        assertEq(_level(address(token)), CAP - 100, "counted");
    }

    function test_Revocation_InBatchAndModulePath() public {
        bytes memory packed = abi.encodePacked(
            BatchEncoding.call(address(token), 0, _approve(stranger, 0)),
            BatchEncoding.call(address(nft), 0, _forAll(stranger, false))
        );
        assertTrue(_batch(packed), "batch of revocations");
        assertTrue(module.exec(safe, address(token), 0, _approve(stranger, 0), Enum.Operation.Call), "module");
    }

    function test_Approval_BatchEntrySpenderRequired() public {
        _spenderReady(address(token), spender, CAP);
        bytes memory packed = abi.encodePacked(BatchEncoding.call(address(token), 0, _approve(stranger, 100)));
        _batchExpectRevert(
            packed, abi.encodeWithSelector(ISafeFirewallGuard.SpenderNotAllowed.selector, address(token), stranger)
        );
    }

    // ================================================================ O16 reserved selectors

    function test_Config_ApprovalSelectorEntryRejected() public {
        bytes4[3] memory reserved = [
            ITokenCalls.approve.selector, ITokenCalls.increaseAllowance.selector, ITokenCalls.setApprovalForAll.selector
        ];
        for (uint256 i = 0; i < reserved.length; i++) {
            _queueExpectRevert(
                _entryItem(address(token), reserved[i], false),
                abi.encodeWithSelector(ISafeFirewallGuard.SelectorReserved.selector, reserved[i])
            );
        }
    }

    // ================================================================ O18 module failure

    function test_Bucket_ModuleFailureDebitsNothing() public {
        _transferReady(address(token), CAP);
        bytes32 before = _bucketWords(address(token));
        assertFalse(
            module.exec(safe, address(token), 0, _transfer(recipient, MINTED + 1), Enum.Operation.Call), "failed"
        );
        assertEq(_bucketWords(address(token)), before, "nothing debited");
        assertTrue(module.exec(safe, address(token), 0, _transfer(recipient, 5), Enum.Operation.Call), "then works");
        assertEq(_level(address(token)), CAP - 5, "only the later success");
    }
}

contract OutflowUnitTest is OutflowTest, LocalSafe {
    function setUp() public override(OutflowTest, FirewallTestBase) {
        OutflowTest.setUp();
    }
}

/// forge-config: default.fuzz.runs = 64
contract OutflowForkTest is OutflowTest, FeatureForkSafe {
    function setUp() public override(OutflowTest, FirewallTestBase) {
        OutflowTest.setUp();
    }
}
