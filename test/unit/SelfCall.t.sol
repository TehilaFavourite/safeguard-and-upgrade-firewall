// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {ISafe} from "safe-smart-account/contracts/interfaces/ISafe.sol";
import {IStorageAccessible} from "safe-smart-account/contracts/interfaces/IStorageAccessible.sol";
import {IGuardManager} from "safe-smart-account/contracts/interfaces/IGuardManager.sol";
import {IModuleManager} from "safe-smart-account/contracts/interfaces/IModuleManager.sol";
import {IOwnerManager} from "safe-smart-account/contracts/interfaces/IOwnerManager.sol";
import {IFallbackManager} from "safe-smart-account/contracts/interfaces/IFallbackManager.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {FirewallTestBase} from "../base/FirewallTestBase.sol";
import {SelfCallTestBase} from "../base/SelfCallTestBase.sol";
import {LocalSafe} from "../base/LocalSafe.t.sol";
import {FeatureForkSafe} from "../base/ForkSafe.t.sol";
import {SafeFirewallGuardHarness} from "../harness/SafeFirewallGuardHarness.sol";
import {PostCheckOnlyGuard} from "../harness/SeamGuards.sol";
import {BatchEncoding} from "../helpers/BatchEncoding.sol";
import {TestModule} from "../mocks/TestModule.sol";

/// @notice Phase 5 self-call policy, signed and module paths: I5.1-I5.6, I5.8-I5.14, I5.16, I5.17
///         (ADR 0016, ADR 0024). The Safe has two modules: `extraModule` (enabled in
///         `_beforeGuardInstall`, so first in the list) and the base `module`.
abstract contract SelfCallTest is SelfCallTestBase {
    address internal extraModule;
    address internal newModule;
    address internal newHandler;
    address internal newOwner;

    function _beforeGuardInstall() internal virtual override {
        extraModule = _eoa("extraModule");
        _execSigned(address(safe), 0, _enableModuleData(extraModule), Enum.Operation.Call);
    }

    function setUp() public virtual override {
        super.setUp();
        newModule = _eoa("newModule");
        newHandler = _eoa("newHandler");
        newOwner = _eoa("newOwner");
    }

    // ================================================================ I5.1 rejected without a matured item

    function test_SelfCall_EnableModule_RevertsWithoutItem() public {
        bytes memory d = _enableModuleData(newModule);
        _execSelfExpectRevert(d, _notQueued(d));
    }

    function test_SelfCall_SetFallbackHandler_RevertsWithoutItem() public {
        bytes memory d = _setFallbackHandlerData(newHandler);
        _execSelfExpectRevert(d, _notQueued(d));
    }

    function test_SelfCall_ChangeThresholdRaise_RevertsWithoutItem() public {
        bytes memory d = _changeThresholdData(THRESHOLD + 1);
        _execSelfExpectRevert(d, _notQueued(d));
    }

    function test_SelfCall_ChangeThresholdLower_RevertsWithoutItem() public {
        bytes memory d = _changeThresholdData(THRESHOLD - 1);
        _execSelfExpectRevert(d, _notQueued(d));
    }

    function test_SelfCall_AddOwnerWithThreshold_RevertsWithoutItem() public {
        bytes memory d = _addOwnerData(newOwner, THRESHOLD);
        _execSelfExpectRevert(d, _notQueued(d));
    }

    function test_SelfCall_RemoveOwner_RevertsWithoutItem() public {
        bytes memory d = _removeOwnerData(owners[0], owners[1], THRESHOLD);
        _execSelfExpectRevert(d, _notQueued(d));
    }

    function test_SelfCall_SwapOwner_RevertsWithoutItem() public {
        bytes memory d = _swapOwnerData(SENTINEL_OWNERS, owners[0], newOwner);
        _execSelfExpectRevert(d, _notQueued(d));
    }

    function test_SelfCall_NotMaturedReverts() public {
        bytes memory d = _changeThresholdData(1);
        bytes32 id = _queueSelfCall(d);
        vm.warp(block.timestamp + ESCAPE_DELAY - 1);
        _execSelfExpectRevert(
            d, abi.encodeWithSelector(ISafeFirewallGuard.NotMatured.selector, id, guard.getItem(id).eta)
        );
    }

    function test_SelfCall_ExpiredReverts() public {
        bytes memory d = _changeThresholdData(1);
        bytes32 id = _queueSelfCall(d);
        uint64 expiresAt = guard.getItem(id).expiresAt;
        vm.warp(expiresAt);
        _execSelfExpectRevert(d, abi.encodeWithSelector(ISafeFirewallGuard.ItemExpired.selector, id, expiresAt));
    }

    /// @dev The item binds the exact calldata: an item for one module doesn't authorize another.
    function test_SelfCall_OtherCalldataThanItemReverts() public {
        _queueAndMature(_enableModuleData(newModule));
        bytes memory other = _enableModuleData(_eoa("otherModule"));
        _execSelfExpectRevert(other, _notQueued(other));
    }

    // ================================================================ I5.2 succeeds with a matured item

    function test_SelfCall_EnableModule_SucceedsWithMaturedItem() public {
        bytes memory d = _enableModuleData(newModule);
        bytes32 id = _queueAndMature(d);
        assertTrue(_execSelf(d));
        assertTrue(_isModule(newModule));
        _assertConsumed(id, d);
    }

    function test_SelfCall_SetFallbackHandler_SucceedsWithMaturedItem() public {
        bytes memory d = _setFallbackHandlerData(newHandler);
        bytes32 id = _queueAndMature(d);
        assertTrue(_execSelf(d));
        assertEq(_readSlotAddress(FALLBACK_HANDLER_SLOT), newHandler);
        _assertConsumed(id, d);
    }

    function test_SelfCall_ChangeThresholdRaise_SucceedsWithMaturedItem() public {
        bytes memory d = _changeThresholdData(THRESHOLD + 1);
        bytes32 id = _queueAndMature(d);
        assertTrue(_execSelf(d));
        assertEq(safe.getThreshold(), THRESHOLD + 1);
        _assertConsumed(id, d);
    }

    function test_SelfCall_ChangeThresholdLower_SucceedsWithMaturedItem() public {
        bytes memory d = _changeThresholdData(THRESHOLD - 1);
        bytes32 id = _queueAndMature(d);
        assertTrue(_execSelf(d));
        assertEq(safe.getThreshold(), THRESHOLD - 1);
        _assertConsumed(id, d);
    }

    function test_SelfCall_AddOwnerWithThreshold_SucceedsWithMaturedItem() public {
        bytes memory d = _addOwnerData(newOwner, THRESHOLD + 1);
        bytes32 id = _queueAndMature(d);
        assertTrue(_execSelf(d));
        assertTrue(safe.isOwner(newOwner));
        assertEq(safe.getThreshold(), THRESHOLD + 1);
        _assertConsumed(id, d);
    }

    function test_SelfCall_RemoveOwner_SucceedsWithMaturedItem() public {
        bytes memory d = _removeOwnerData(owners[0], owners[1], THRESHOLD);
        bytes32 id = _queueAndMature(d);
        assertTrue(_execSelf(d));
        assertFalse(safe.isOwner(owners[1]));
        _assertConsumed(id, d);
    }

    function test_SelfCall_SwapOwner_SucceedsWithMaturedItem() public {
        bytes memory d = _swapOwnerData(SENTINEL_OWNERS, owners[0], newOwner);
        bytes32 id = _queueAndMature(d);
        assertTrue(_execSelf(d));
        assertTrue(safe.isOwner(newOwner));
        assertFalse(safe.isOwner(owners[0]));
        _assertConsumed(id, d);
    }

    function test_SelfCall_ExecuteTwiceReverts() public {
        bytes memory d = _changeThresholdData(1);
        _queueAndMature(d);
        assertTrue(_execSelf(d));
        _execSelfExpectRevert(d, _notQueued(d));
    }

    /// @dev ADR 0024 5.1: a list change during the wait makes `prev` stale. addOwnerWithThreshold prepends,
    ///      so SENTINEL no longer points at owners[0]. With safeTxGas > 0 the inner call fails (GS205,
    ///      OwnerManager.sol:78), the execution returns false and the item stays QUEUED. The signers
    ///      (owners[0], owners[1]) are untouched, so the signatures stay valid.
    function test_SelfCall_StalePrevFailsAndStaysQueued() public {
        bytes memory add = _addOwnerData(newOwner, THRESHOLD); // prepends: SENTINEL -> newOwner
        bytes memory remove = _removeOwnerData(SENTINEL_OWNERS, owners[0], THRESHOLD); // stale after add
        _queueSelfCall(add);
        bytes32 removeId = _queueSelfCall(remove);
        _mature();
        assertTrue(_execSelf(add), "add");

        SafeTx memory t = _safeTx(address(safe), 0, remove, Enum.Operation.Call);
        t.safeTxGas = NON_ZERO_SAFE_TX_GAS;
        assertFalse(_execTx(t), "stale prev must fail");
        assertTrue(safe.isOwner(owners[0]));
        _assertStillQueued(removeId, remove);
    }

    /// @dev Same, with safeTxGas == 0: the whole transaction reverts, and the Safe bubbles up the inner
    ///      revert data (GS205; Safe.sol:184-190).
    function test_SelfCall_StalePrevWithZeroSafeTxGasReverts() public {
        bytes memory add = _addOwnerData(newOwner, THRESHOLD); // prepends: SENTINEL -> newOwner
        bytes memory remove = _removeOwnerData(SENTINEL_OWNERS, owners[0], THRESHOLD); // stale after add
        _queueSelfCall(add);
        bytes32 removeId = _queueSelfCall(remove);
        _mature();
        assertTrue(_execSelf(add), "add");
        _execSelfExpectRevert(remove, bytes("GS205"));
        _assertStillQueued(removeId, remove);
    }

    function test_SelfCall_DelegatecallWithMaturedItemRejected() public {
        bytes memory d = _changeThresholdData(1);
        _queueAndMature(d);
        _execSignedExpectRevert(
            address(safe),
            0,
            d,
            Enum.Operation.DelegateCall,
            abi.encodeWithSelector(ISafeFirewallGuard.DelegateCallNotAllowed.selector, address(safe))
        );
    }

    function test_SelfCall_ValueWithMaturedItemRejected() public {
        bytes memory d = _changeThresholdData(1);
        _queueAndMature(d);
        _execSignedExpectRevert(
            address(safe), 1, d, Enum.Operation.Call, _notAllowed(IOwnerManager.changeThreshold.selector)
        );
    }

    // ================================================================ I5.3 queue(EXACT_CALL) for self-calls

    function test_QueueSelfCall_QueuesWithEvent() public {
        bytes memory d = _enableModuleData(newModule);
        vm.recordLogs();
        assertTrue(
            _execSigned(
                address(guard),
                0,
                abi.encodeCall(ISafeFirewallGuard.queue, (ISafeFirewallGuard.ItemKind.EXACT_CALL, _selfCallPayload(d))),
                Enum.Operation.Call
            )
        );
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 id = _queuedId(logs);
        assertEq(_queuedPayload(logs), _selfCallPayload(d), "event payload is the exact call");
        ISafeFirewallGuard.Item memory item = guard.getItem(id);
        assertEq(uint8(item.kind), uint8(ISafeFirewallGuard.ItemKind.EXACT_CALL));
        assertEq(uint8(item.status), uint8(ISafeFirewallGuard.ItemStatus.QUEUED));
        assertEq(item.payloadHash, _selfCallHash(d));
        assertEq(guard.exposedPendingCall(_selfCallHash(d)), id);
    }

    function test_QueueSelfCall_OnePendingPerCalldata() public {
        bytes memory d = _enableModuleData(newModule);
        bytes32 id = _queueSelfCall(d);
        _queueSelfCallExpectRevert(
            d, abi.encodeWithSelector(ISafeFirewallGuard.CallAlreadyPending.selector, _selfCallHash(d), id)
        );
    }

    function test_QueueSelfCall_AgainAfterCancelGetsNewId() public {
        bytes memory d = _enableModuleData(newModule);
        bytes32 id = _queueSelfCall(d);
        assertTrue(_execSigned(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.cancel, (id)), Enum.Operation.Call));
        bytes32 again = _queueSelfCall(d);
        assertTrue(again != id, "re-queue must get a new id");
        assertEq(guard.exposedPendingCall(_selfCallHash(d)), again);
    }

    /// @dev An expired item is no longer live (ADR 0023), so the same calldata can be queued again
    ///      without anyone calling markExpired first. One second earlier it still blocks.
    function test_QueueSelfCall_AgainAfterExpiryGetsNewId() public {
        bytes memory d = _enableModuleData(newModule);
        bytes32 id = _queueSelfCall(d);
        uint64 expiresAt = guard.getItem(id).expiresAt;
        vm.warp(expiresAt - 1);
        _queueSelfCallExpectRevert(
            d, abi.encodeWithSelector(ISafeFirewallGuard.CallAlreadyPending.selector, _selfCallHash(d), id)
        );
        vm.warp(expiresAt);
        bytes32 again = _queueSelfCall(d);
        assertTrue(again != id, "re-queue must get a new id");
        assertEq(guard.exposedPendingCall(_selfCallHash(d)), again);
    }

    function testFuzz_QueueSelfCall_DirectCallFromNonSafeReverts(address caller) public {
        vm.assume(caller != address(safe));
        vm.expectRevert(abi.encodeWithSelector(ISafeFirewallGuard.NotSafe.selector, caller));
        vm.prank(caller);
        guard.queue(ISafeFirewallGuard.ItemKind.EXACT_CALL, _selfCallPayload(_enableModuleData(newModule)));
    }

    function test_QueueSelfCall_SafeOutsideSignedExecutionReverts() public {
        vm.expectRevert(
            abi.encodeWithSelector(ISafeFirewallGuard.NotSignedPath.selector, ISafeFirewallGuard.ExecutionPath.NONE)
        );
        vm.prank(address(safe));
        guard.queue(ISafeFirewallGuard.ItemKind.EXACT_CALL, _selfCallPayload(_enableModuleData(newModule)));
    }

    /// @dev Config calls are top-level only (ADR 0023 D3): an inner call to the guard is rejected.
    function test_QueueSelfCall_InsideBatchRejected() public {
        bytes memory q = abi.encodeCall(
            ISafeFirewallGuard.queue,
            (ISafeFirewallGuard.ItemKind.EXACT_CALL, _selfCallPayload(_enableModuleData(newModule)))
        );
        _execSignedExpectRevert(
            infra.multiSendCallOnly,
            0,
            BatchEncoding.wrap(BatchEncoding.call(address(guard), 0, q)),
            Enum.Operation.DelegateCall,
            abi.encodeWithSelector(ISafeFirewallGuard.GuardCallRejected.selector, ISafeFirewallGuard.queue.selector)
        );
    }

    // ================================================================ I5.4 72h class and cancellation

    function test_Delays_SelfCallsUseEscapeClass72h() public {
        bytes32 id = _queueSelfCall(_changeThresholdData(1));
        ISafeFirewallGuard.Item memory item = guard.getItem(id);
        assertEq(uint8(item.kind), uint8(ISafeFirewallGuard.ItemKind.EXACT_CALL));
        // forge-lint: disable-next-line(unsafe-typecast)
        assertEq(item.eta, uint64(block.timestamp + ESCAPE_DELAY)); // timestamps fit in uint64
    }

    function test_SelfCall_SignersCancel() public {
        bytes memory d = _changeThresholdData(1);
        bytes32 id = _queueSelfCall(d);
        assertTrue(_execSigned(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.cancel, (id)), Enum.Operation.Call));
        assertEq(uint8(_status(id)), uint8(ISafeFirewallGuard.ItemStatus.CANCELLED));
        assertEq(guard.exposedPendingCall(_selfCallHash(d)), bytes32(0));
        _mature();
        _execSelfExpectRevert(d, _notQueued(d));
    }

    function test_SelfCall_GuardianCancels() public {
        bytes memory d = _changeThresholdData(1);
        bytes32 id = _queueSelfCall(d);
        vm.prank(guardianAddr);
        guard.cancel(id);
        assertEq(uint8(_status(id)), uint8(ISafeFirewallGuard.ItemStatus.CANCELLED));
        _mature();
        _execSelfExpectRevert(d, _notQueued(d));
    }

    // ================================================================ I5.5 field mask

    function test_PostCheck_AuthorizedOwnerChangeAccepted() public {
        address[] memory beforeList = safe.getOwners();
        bytes memory d = _swapOwnerData(SENTINEL_OWNERS, owners[0], newOwner);
        _queueAndMature(d);
        assertTrue(_execSelf(d));
        address[] memory afterList = safe.getOwners();
        assertEq(afterList.length, beforeList.length);
        assertEq(afterList[0], newOwner);
        for (uint256 i = 1; i < afterList.length; i++) {
            assertEq(afterList[i], beforeList[i]);
        }
    }

    // No real v1.5.0 setter changes a second protected field, so a foreign change is simulated:
    // `vm.mockCalls` makes a getter return the true value to the pre-check snapshot and a different
    // value to the post-check. Constraint: the guard must read each mocked field exactly once per hook.
    // `vm.expectCall` pins that count, so if the guard starts reading a field more or less often, the
    // test fails instead of passing on the wrong values.

    function _fakeFallbackHandlerChange() internal returns (bytes memory err) {
        address faked = _eoa("fakedHandler");
        bytes memory getter = abi.encodeCall(IStorageAccessible.getStorageAt, (uint256(FALLBACK_HANDLER_SLOT), 1));
        bytes[] memory ret = new bytes[](2);
        ret[0] = abi.encode(abi.encodePacked(_b32(infra.fallbackHandler)));
        ret[1] = abi.encode(abi.encodePacked(_b32(faked)));
        vm.mockCalls(address(safe), getter, ret);
        vm.expectCall(address(safe), getter, 2);
        err = _changed(ISafeFirewallGuard.ProtectedField.FALLBACK_HANDLER, _b32(infra.fallbackHandler), _b32(faked));
    }

    function _fakeThresholdChange() internal returns (bytes memory err) {
        bytes memory getter = abi.encodeCall(IOwnerManager.getThreshold, ());
        bytes[] memory ret = new bytes[](2);
        ret[0] = abi.encode(THRESHOLD);
        ret[1] = abi.encode(THRESHOLD + 1);
        vm.mockCalls(address(safe), getter, ret);
        vm.expectCall(address(safe), getter, 2);
        err = _changed(ISafeFirewallGuard.ProtectedField.THRESHOLD, bytes32(THRESHOLD), bytes32(THRESHOLD + 1));
    }

    /// @dev Mocks the module list: the true list to the pre-check, `faked` to the post-check.
    function _fakeModuleList(address[] memory faked) internal returns (bytes memory err) {
        address[] memory beforeList = _modules();
        bytes memory getter = abi.encodeCall(IModuleManager.getModulesPaginated, (SENTINEL_MODULES, MAX_MODULES + 1));
        bytes[] memory ret = new bytes[](2);
        ret[0] = abi.encode(beforeList, SENTINEL_MODULES);
        ret[1] = abi.encode(faked, SENTINEL_MODULES);
        vm.mockCalls(address(safe), getter, ret);
        vm.expectCall(address(safe), getter, 2);
        err = _changed(ISafeFirewallGuard.ProtectedField.MODULES, _hashList(beforeList), _hashList(faked));
    }

    /// @dev Mocks the owner list: the true list to the pre-check, `faked` to the post-check.
    function _fakeOwnerList(address[] memory faked) internal returns (bytes memory err) {
        address[] memory beforeList = safe.getOwners();
        bytes memory getter = abi.encodeCall(IOwnerManager.getOwners, ());
        bytes[] memory ret = new bytes[](2);
        ret[0] = abi.encode(beforeList);
        ret[1] = abi.encode(faked);
        vm.mockCalls(address(safe), getter, ret);
        vm.expectCall(address(safe), getter, 2);
        err = _changed(ISafeFirewallGuard.ProtectedField.OWNERS, _hashList(beforeList), _hashList(faked));
    }

    /// @dev Queues and matures `d`, signs its execution, then arms the fake (so signing isn't counted).
    function _assertChangeBeyondItemReverts(bytes memory d, bool fakeThreshold) internal {
        _queueAndMature(d);
        bytes memory sigs = _sign(_txHash(address(safe), 0, d, Enum.Operation.Call, 0, safe.nonce()));
        bytes memory err = fakeThreshold ? _fakeThresholdChange() : _fakeFallbackHandlerChange();
        vm.expectRevert(err);
        safe.execTransaction(address(safe), 0, d, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), sigs);
    }

    function test_PostCheck_ChangeBeyondItemReverts_EnableModule() public {
        _assertChangeBeyondItemReverts(_enableModuleData(newModule), false);
    }

    function test_PostCheck_ChangeBeyondItemReverts_ChangeThreshold() public {
        _assertChangeBeyondItemReverts(_changeThresholdData(1), false);
    }

    function test_PostCheck_ChangeBeyondItemReverts_AddOwnerWithThreshold() public {
        _assertChangeBeyondItemReverts(_addOwnerData(newOwner, THRESHOLD), false);
    }

    function test_PostCheck_ChangeBeyondItemReverts_RemoveOwner() public {
        _assertChangeBeyondItemReverts(_removeOwnerData(owners[0], owners[1], THRESHOLD), false);
    }

    function test_PostCheck_ChangeBeyondItemReverts_SwapOwner() public {
        _assertChangeBeyondItemReverts(_swapOwnerData(SENTINEL_OWNERS, owners[0], newOwner), false);
    }

    /// @dev The fallback handler is inside this item's mask, so the foreign field is the threshold.
    function test_PostCheck_ChangeBeyondItemReverts_SetFallbackHandler() public {
        _assertChangeBeyondItemReverts(_setFallbackHandlerData(newHandler), true);
    }

    /// @dev ADR 0024 5.9: a failed item gets the full comparison, so even a field inside its mask must be
    ///      unchanged. removeOwner with a stale prev fails (GS205); the owner list, inside its mask, is
    ///      faked to change (same setup as test_SelfCall_StalePrevFailsAndStaysQueued).
    function test_PostCheck_FailedItemRequiresFullComparison() public {
        bytes memory add = _addOwnerData(newOwner, THRESHOLD); // prepends: SENTINEL -> newOwner
        bytes memory remove = _removeOwnerData(SENTINEL_OWNERS, owners[0], THRESHOLD); // stale after add
        _queueSelfCall(add);
        bytes32 removeId = _queueSelfCall(remove);
        _mature();
        assertTrue(_execSelf(add), "add");

        bytes memory sigs =
            _sign(_txHash(address(safe), 0, remove, Enum.Operation.Call, NON_ZERO_SAFE_TX_GAS, safe.nonce()));
        address[] memory faked = new address[](1);
        faked[0] = newOwner;
        vm.expectRevert(_fakeOwnerList(faked));
        safe.execTransaction(
            address(safe),
            0,
            remove,
            Enum.Operation.Call,
            NON_ZERO_SAFE_TX_GAS,
            0,
            0,
            address(0),
            payable(address(0)),
            sigs
        );
        vm.clearMockedCalls();
        _assertStillQueued(removeId, remove);
    }

    // ================================================================ I5.6 disableModule

    function test_SelfCall_DisableModuleImmediate() public {
        assertTrue(_execSelf(_disableModuleData(extraModule, address(module))));
        assertFalse(_isModule(address(module)));
    }

    /// @dev The list is [extraModule, module]; removing the last entry leaves exactly [extraModule].
    function test_PostCheck_DisableModuleAcceptsExactRemoval() public {
        assertTrue(_execSelf(_disableModuleData(extraModule, address(module))));
        address[] memory list = _modules();
        assertEq(list.length, 1);
        assertEq(list[0], extraModule);
    }

    /// @dev Removing the head: `prev` is the sentinel, so the check reinserts the module at index 0.
    function test_PostCheck_DisableHeadModuleAcceptsExactRemoval() public {
        assertTrue(_execSelf(_disableModuleData(SENTINEL_MODULES, extraModule)));
        address[] memory list = _modules();
        assertEq(list.length, 1);
        assertEq(list[0], address(module));
    }

    /// @dev The post-check read is faked to show one module more removed than the call names. Same
    ///      technique and read-count constraint as the ChangeBeyondItem tests. The error reports the
    ///      pre-check and post-check hashes, like any other field (ADR 0024 5.10).
    function test_PostCheck_DisableModulePlusOtherListChangeReverts() public {
        bytes memory d = _disableModuleData(extraModule, address(module));
        bytes memory sigs = _sign(_txHash(address(safe), 0, d, Enum.Operation.Call, 0, safe.nonce()));
        vm.expectRevert(_fakeModuleList(new address[](0)));
        safe.execTransaction(address(safe), 0, d, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), sigs);
    }

    /// @dev ADR 0024 5.8: a failed disableModule (wrong prev, GS103) advances no epoch and emits nothing.
    function test_SelfCall_FailedDisableModuleDoesNotAdvanceEpoch() public {
        bytes32 key = guard.getItem(_queueSelfCall(_enableModuleData(address(module)))).key;
        SafeTx memory t =
            _safeTx(address(safe), 0, _disableModuleData(SENTINEL_MODULES, address(module)), Enum.Operation.Call);
        t.safeTxGas = NON_ZERO_SAFE_TX_GAS;
        vm.recordLogs();
        assertFalse(_execTx(t), "wrong prev must fail");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            assertTrue(
                logs[i].topics.length == 0 || logs[i].topics[0] != ISafeFirewallGuard.KeyEpochAdvanced.selector,
                "KeyEpochAdvanced emitted for a failed disableModule"
            );
        }
        assertEq(guard.keyEpoch(key), 0);
        assertTrue(_isModule(address(module)));
    }

    /// @dev ADR 0024 5.9: a failed disableModule gets the full comparison, not the exact-removal rule. The
    ///      post-check list is faked to the list minus `module`, which the exact rule would accept.
    function test_PostCheck_FailedDisableModuleRequiresFullComparison() public {
        bytes memory d = _disableModuleData(SENTINEL_MODULES, address(module)); // wrong prev: GS103
        bytes memory sigs = _sign(_txHash(address(safe), 0, d, Enum.Operation.Call, NON_ZERO_SAFE_TX_GAS, safe.nonce()));
        address[] memory minusModule = new address[](1);
        minusModule[0] = extraModule;
        vm.expectRevert(_fakeModuleList(minusModule));
        safe.execTransaction(
            address(safe), 0, d, Enum.Operation.Call, NON_ZERO_SAFE_TX_GAS, 0, 0, address(0), payable(address(0)), sigs
        );
    }

    // ---------------------------------------------------------------- ADR 0024 5.10: canonical disableModule

    function test_SelfCall_DisableModuleDirtyModuleRejected() public {
        bytes memory dirty = abi.encodePacked(
            IModuleManager.disableModule.selector,
            uint256(uint160(extraModule)),
            (uint256(1) << 160) | uint160(address(module))
        );
        _execSelfExpectRevert(dirty, _notCanonical(IModuleManager.disableModule.selector));
        assertTrue(_isModule(address(module)));
    }

    function test_SelfCall_DisableModuleDirtyPrevRejected() public {
        bytes memory dirty = abi.encodePacked(
            IModuleManager.disableModule.selector,
            (uint256(1) << 160) | uint160(extraModule),
            uint256(uint160(address(module)))
        );
        _execSelfExpectRevert(dirty, _notCanonical(IModuleManager.disableModule.selector));
        assertTrue(_isModule(address(module)));
    }

    function test_SelfCall_DisableModuleWrongLengthRejected() public {
        bytes memory d = _disableModuleData(extraModule, address(module));
        _execSelfExpectRevert(abi.encodePacked(d, uint8(0)), _notCanonical(IModuleManager.disableModule.selector));
        _execSelfExpectRevert(abi.encodePacked(d, bytes32(0)), _notCanonical(IModuleManager.disableModule.selector));
        _execSelfExpectRevert(_truncate(d, d.length - 1), _notCanonical(IModuleManager.disableModule.selector));
    }

    // ================================================================ I5.8 guard slots without an escape

    function test_SelfCall_SetGuardWithoutEscapeRejected() public {
        address other = address(new SafeFirewallGuardHarness(_config()));
        _execSelfExpectRevert(
            abi.encodeCall(IGuardManager.setGuard, (other)), _notAllowed(IGuardManager.setGuard.selector)
        );
    }

    function test_SelfCall_SetModuleGuardWithoutEscapeRejected() public {
        address other = address(new SafeFirewallGuardHarness(_config()));
        _execSelfExpectRevert(
            abi.encodeCall(IModuleManager.setModuleGuard, (other)), _notAllowed(IModuleManager.setModuleGuard.selector)
        );
    }

    // ================================================================ I5.9 every other self-call

    function _isRuledSelector(bytes4 s) internal pure returns (bool) {
        return s == IModuleManager.enableModule.selector || s == IModuleManager.disableModule.selector
            || s == IFallbackManager.setFallbackHandler.selector || s == IOwnerManager.changeThreshold.selector
            || s == IOwnerManager.addOwnerWithThreshold.selector || s == IOwnerManager.removeOwner.selector
            || s == IOwnerManager.swapOwner.selector || s == IGuardManager.setGuard.selector
            || s == IModuleManager.setModuleGuard.selector;
    }

    function testFuzz_SelfCall_OtherSelectorRejected(bytes memory data) public {
        vm.assume(data.length >= 4 && !_isRuledSelector(_selectorOf(data)));
        _execSelfExpectRevert(data, _notAllowed(_selectorOf(data)));
    }

    function test_SelfCall_ListedSafeFunctionsRejected() public {
        bytes[5] memory calls = [
            abi.encodeCall(ISafe.setup, (owners, 1, address(0), "", address(0), address(0), 0, payable(address(0)))),
            abi.encodeWithSignature("simulateAndRevert(address,bytes)", address(0), ""),
            abi.encodeCall(ISafe.approveHash, (bytes32(uint256(1)))),
            abi.encodeCall(
                ISafe.execTransaction,
                (address(0), 0, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), "")
            ),
            abi.encodeCall(IOwnerManager.getOwners, ())
        ];
        for (uint256 i = 0; i < calls.length; i++) {
            _execSelfExpectRevert(calls[i], _notAllowed(_selectorOf(calls[i])));
        }
    }

    function test_SelfCall_ShortCalldataRejected() public {
        bytes[3] memory calls = [bytes(hex"01"), bytes(hex"0102"), bytes(hex"010203")];
        for (uint256 i = 0; i < calls.length; i++) {
            _execSelfExpectRevert(calls[i], _notAllowed(_selectorOf(calls[i])));
        }
    }

    /// @dev Any value > 0 to the Safe is rejected, whatever the calldata (I5.9), including empty
    ///      calldata and the calldata of a timelocked function.
    function testFuzz_SelfCall_ValueToSafeRejected(uint256 value, bytes memory data) public {
        value = bound(value, 1, SAFE_STARTING_BALANCE);
        _execSignedExpectRevert(address(safe), value, data, Enum.Operation.Call, _notAllowed(_selectorOf(data)));
    }

    /// @dev Regression: R2 is unchanged.
    function test_SelfCall_EmptyValueZeroStillCancels() public {
        uint256 n = safe.nonce();
        assertTrue(_execSelf(""));
        assertEq(safe.nonce(), n + 1);
    }

    // ================================================================ I5.11-I5.13 module path

    struct Case {
        address to;
        uint256 value;
        bytes data;
    }

    /// @dev Same pre-check pipeline on both paths: each representative call has the same pass/fail
    ///      outcome. Delegatecalls are left out: modules may never delegatecall (Phase 2), a documented
    ///      difference. The revert reasons may differ (a module gets SelfCallNotAllowed where the signers
    ///      get CallNotQueued); only the outcome is compared.
    function test_ModulePath_SamePolicyOutcomeAsSigned() public {
        address recipient = _eoa("recipient");
        Case[6] memory cases = [
            Case(recipient, 1 wei, ""),
            Case(recipient, 0, hex"12345678"),
            Case(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.markExpired, (bytes32(0)))),
            Case(address(safe), 0, _setFallbackHandlerData(newHandler)),
            Case(address(safe), 1 wei, ""),
            Case(address(safe), 0, hex"01")
        ];
        for (uint256 i = 0; i < cases.length; i++) {
            uint256 snap = vm.snapshotState();
            bytes memory signedCall =
                _signedExecCalldata(cases[i].to, cases[i].value, cases[i].data, Enum.Operation.Call, 0, safe.nonce());
            (bool signedOk,) = address(safe).call(signedCall);
            vm.revertToState(snap);
            (bool moduleCallOk, bytes memory ret) = address(module)
                .call(
                    abi.encodeCall(
                        TestModule.exec, (safe, cases[i].to, cases[i].value, cases[i].data, Enum.Operation.Call)
                    )
                );
            bool moduleOk = moduleCallOk && abi.decode(ret, (bool));
            vm.revertToState(snap);
            assertEq(moduleOk, signedOk, string.concat("parity case ", vm.toString(i)));
        }
    }

    /// @dev The documented parity exception (ADR 0024 5.4).
    function test_ModulePath_DisableModuleRejected() public {
        vm.expectRevert(_notAllowed(IModuleManager.disableModule.selector));
        module.exec(safe, address(safe), 0, _disableModuleData(SENTINEL_MODULES, extraModule), Enum.Operation.Call);
    }

    function test_ModulePath_CannotQueueSelfCall() public {
        bytes memory q = abi.encodeCall(
            ISafeFirewallGuard.queue,
            (ISafeFirewallGuard.ItemKind.EXACT_CALL, _selfCallPayload(_enableModuleData(newModule)))
        );
        vm.expectRevert(
            abi.encodeWithSelector(ISafeFirewallGuard.GuardCallRejected.selector, ISafeFirewallGuard.queue.selector)
        );
        module.exec(safe, address(guard), 0, q, Enum.Operation.Call);
    }

    function test_ModulePath_CannotCancelSelfCallItem() public {
        bytes32 id = _queueSelfCall(_changeThresholdData(1));
        vm.expectRevert(
            abi.encodeWithSelector(ISafeFirewallGuard.GuardCallRejected.selector, ISafeFirewallGuard.cancel.selector)
        );
        module.exec(safe, address(guard), 0, abi.encodeCall(ISafeFirewallGuard.cancel, (id)), Enum.Operation.Call);
        assertEq(uint8(_status(id)), uint8(ISafeFirewallGuard.ItemStatus.QUEUED));
    }

    function test_ModulePath_CannotExecuteMaturedSelfCallItem() public {
        bytes memory d = _changeThresholdData(1);
        bytes32 id = _queueAndMature(d);
        vm.expectRevert(_notAllowed(IOwnerManager.changeThreshold.selector));
        module.exec(safe, address(safe), 0, d, Enum.Operation.Call);
        _assertStillQueued(id, d);
    }

    function test_ModulePath_SetModuleGuardZeroRejected() public {
        vm.expectRevert(_notAllowed(IModuleManager.setModuleGuard.selector));
        module.exec(
            safe, address(safe), 0, abi.encodeCall(IModuleManager.setModuleGuard, (address(0))), Enum.Operation.Call
        );
        assertEq(_readSlotAddress(MODULE_GUARD_STORAGE_SLOT), address(guard));
    }

    // ================================================================ I5.14 threshold-raise freeze

    function test_SelfCall_ThresholdRaiseToNofNIsTimelocked() public {
        bytes memory d = _changeThresholdData(OWNER_COUNT);
        _execSelfExpectRevert(d, _notQueued(d));
        bytes32 id = _queueSelfCall(d);
        vm.warp(block.timestamp + ESCAPE_DELAY - 1);
        _execSelfExpectRevert(
            d, abi.encodeWithSelector(ISafeFirewallGuard.NotMatured.selector, id, guard.getItem(id).eta)
        );
        vm.warp(block.timestamp + 1);
        assertTrue(_execSelf(d));
        assertEq(safe.getThreshold(), OWNER_COUNT);
    }

    function test_Guardian_CancelsQueuedThresholdRaise() public {
        bytes memory d = _changeThresholdData(OWNER_COUNT);
        bytes32 id = _queueSelfCall(d);
        vm.prank(guardianAddr);
        guard.cancel(id);
        _mature();
        _execSelfExpectRevert(d, _notQueued(d));
        assertEq(safe.getThreshold(), THRESHOLD);
    }

    // ================================================================ I5.16 canonical encoding at queue

    function test_QueueSelfCall_SelectorNotTimelockedRejected() public {
        bytes[5] memory calls = [
            _disableModuleData(extraModule, address(module)),
            abi.encodeCall(IGuardManager.setGuard, (address(0))),
            abi.encodeCall(IModuleManager.setModuleGuard, (address(0))),
            abi.encodeCall(IOwnerManager.getOwners, ()),
            bytes(hex"01")
        ];
        for (uint256 i = 0; i < calls.length; i++) {
            _queueSelfCallExpectRevert(calls[i], _notTimelocked(_selectorOf(calls[i])));
        }
    }

    function _timelockedCalls() internal view returns (bytes[6] memory) {
        return [
            _enableModuleData(newModule),
            _setFallbackHandlerData(newHandler),
            _changeThresholdData(1),
            _addOwnerData(newOwner, THRESHOLD),
            _removeOwnerData(owners[0], owners[1], THRESHOLD),
            _swapOwnerData(SENTINEL_OWNERS, owners[0], newOwner)
        ];
    }

    function _truncate(bytes memory b, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = b[i];
        }
    }

    function test_QueueSelfCall_WrongLengthRejected() public {
        bytes[6] memory calls = _timelockedCalls();
        for (uint256 i = 0; i < calls.length; i++) {
            bytes4 sel = _selectorOf(calls[i]);
            _queueSelfCallExpectRevert(abi.encodePacked(calls[i], uint8(0)), _notCanonical(sel));
            _queueSelfCallExpectRevert(abi.encodePacked(calls[i], bytes32(0)), _notCanonical(sel));
            _queueSelfCallExpectRevert(_truncate(calls[i], calls[i].length - 1), _notCanonical(sel));
        }
    }

    /// @dev Every address word of every timelocked function: enableModule (1), setFallbackHandler (1),
    ///      addOwnerWithThreshold (1), removeOwner (2), swapOwner (3). changeThreshold has none.
    function testFuzz_QueueSelfCall_DirtyAddressWordRejected(uint8 which, uint96 dirt) public {
        vm.assume(dirt != 0);
        bytes[6] memory calls = _timelockedCalls();
        // (call index, word index) for each address word.
        uint8[2][8] memory words = [
            [uint8(0), uint8(0)],
            [uint8(1), uint8(0)],
            [uint8(3), uint8(0)],
            [uint8(4), uint8(0)],
            [uint8(4), uint8(1)],
            [uint8(5), uint8(0)],
            [uint8(5), uint8(1)],
            [uint8(5), uint8(2)]
        ];
        uint8[2] memory w = words[bound(which, 0, words.length - 1)];
        bytes memory d = calls[w[0]];
        uint256 offset = 4 + 32 * uint256(w[1]);
        uint256 word;
        assembly ("memory-safe") {
            word := mload(add(add(d, 0x20), offset))
        }
        word |= uint256(dirt) << 160;
        assembly ("memory-safe") {
            mstore(add(add(d, 0x20), offset), word)
        }
        _queueSelfCallExpectRevert(d, _notCanonical(_selectorOf(d)));
    }

    /// @dev Dirty calldata is a different calldata: it can't use the item of its clean twin.
    function test_SelfCall_DirtyCalldataDoesNotMatchCleanItem() public {
        _queueAndMature(_enableModuleData(newModule));
        bytes memory dirty =
            abi.encodePacked(IModuleManager.enableModule.selector, (uint256(1) << 160) | uint160(newModule));
        _execSelfExpectRevert(dirty, _notQueued(dirty));
        assertFalse(_isModule(newModule));
    }

    /// @dev Characterization of why I5.16 exists. Called by the Safe itself, outside any guarded
    ///      execution, enableModule with a dirty address word: the canonical mainnet v1.5.0 singleton
    ///      (solc 0.7.6, ABI coder v1) truncates it and enables the low 160 bits; the local 0.8.28 build
    ///      (ABI coder v2) rejects it with empty revert data.
    function _safeTruncatesDirtyAddresses() internal pure virtual returns (bool);

    function test_SelfCall_DirtyAddressWordBehaviourBySafeBuild() public {
        bytes memory dirty =
            abi.encodePacked(IModuleManager.enableModule.selector, (uint256(1) << 160) | uint160(newModule));
        vm.prank(address(safe));
        (bool ok, bytes memory ret) = address(safe).call(dirty);
        if (_safeTruncatesDirtyAddresses()) {
            assertTrue(ok, "mainnet singleton should truncate and accept");
            assertTrue(_isModule(newModule), "the truncated address is enabled");
        } else {
            assertFalse(ok, "local build should reject the dirty word");
            assertEq(ret, "", "ABI decoder revert carries no data");
            assertFalse(_isModule(newModule));
        }
    }

    // ================================================================ I5.17 disableModule supersedes enableModule

    /// @dev `module` is enabled, and an item to (re-)enable it is pending. Disabling it advances its key
    ///      epoch, so the pending item can't bring it back.
    function test_SelfCall_DisableModuleSupersedesPendingEnableModule() public {
        bytes memory reenable = _enableModuleData(address(module));
        bytes32 id = _queueSelfCall(reenable);
        bytes32 key = guard.getItem(id).key;

        vm.expectEmit(true, false, false, true, address(guard));
        emit ISafeFirewallGuard.KeyEpochAdvanced(key, 1);
        assertTrue(_execSelf(_disableModuleData(extraModule, address(module))));

        _mature();
        _execSelfExpectRevert(reenable, abi.encodeWithSelector(ISafeFirewallGuard.ItemSuperseded.selector, id, 0, 1));
        assertFalse(_isModule(address(module)));
    }

    function test_SelfCall_DisableModuleLeavesOtherModulesItems() public {
        bytes memory d = _enableModuleData(newModule);
        bytes32 id = _queueSelfCall(d);
        assertTrue(_execSelf(_disableModuleData(extraModule, address(module))));
        _mature();
        assertTrue(_execSelf(d));
        assertTrue(_isModule(newModule));
        _assertConsumed(id, d);
    }
}

/// @notice I5.7: every self-call inside a batch is rejected at the pre-check.
abstract contract SelfCallBatchTest is SelfCallTestBase {
    function _execBatchExpectRevert(bytes memory packed, bytes memory err) internal {
        _execSignedExpectRevert(
            infra.multiSendCallOnly, 0, BatchEncoding.wrap(packed), Enum.Operation.DelegateCall, err
        );
    }

    function test_Batch_SelfCallEntryRejected() public {
        _execBatchExpectRevert(
            BatchEncoding.call(address(safe), 0, _setFallbackHandlerData(_eoa("newHandler"))),
            _notAllowed(IFallbackManager.setFallbackHandler.selector)
        );
    }

    /// @dev `to == 0` is normalized to the Safe (MultiSendCallOnly.sol:44), so it is a self-call.
    function test_Batch_ZeroToSelfCallEntryRejected() public {
        _execBatchExpectRevert(
            BatchEncoding.call(address(0), 0, _setFallbackHandlerData(_eoa("newHandler"))),
            _notAllowed(IFallbackManager.setFallbackHandler.selector)
        );
    }

    /// @dev Items are top-level only: a matured item doesn't authorize the same calldata in a batch.
    function test_Batch_MaturedItemEntryRejected() public {
        bytes memory d = _changeThresholdData(1);
        bytes32 id = _queueAndMature(d);
        _execBatchExpectRevert(
            BatchEncoding.call(address(safe), 0, d), _notAllowed(IOwnerManager.changeThreshold.selector)
        );
        _assertStillQueued(id, d);
    }

    function test_Batch_DisableModuleEntryRejected() public {
        _execBatchExpectRevert(
            BatchEncoding.call(address(safe), 0, _disableModuleData(SENTINEL_MODULES, address(module))),
            _notAllowed(IModuleManager.disableModule.selector)
        );
    }

    function test_Batch_ValueToSafeEntryRejected() public {
        _execBatchExpectRevert(BatchEncoding.call(address(safe), 1 wei, ""), _notAllowed(bytes4(0)));
    }
}

/// @notice I5.10 at queue: the Safe already has MAX_MODULES modules.
abstract contract SelfCallModuleLimitAtMaxTest is SelfCallTestBase {
    function _beforeGuardInstall() internal virtual override {
        // setUp already enabled `module`; add MAX_MODULES - 1 more.
        for (uint256 i = 1; i < MAX_MODULES; i++) {
            // forge-lint: disable-next-line(unsafe-typecast)
            _execSigned(address(safe), 0, _enableModuleData(address(uint160(0x30000 + i))), Enum.Operation.Call); // i <= 16
        }
    }

    function test_QueueSelfCall_EnableModuleAtMaxRejected() public {
        assertEq(_modules().length, MAX_MODULES);
        _queueSelfCallExpectRevert(_enableModuleData(_eoa("newModule")), _tooManyModules());
    }
}

/// @notice I5.10 at execute: two items both fit at queue, but only one fits at execute.
abstract contract SelfCallModuleLimitNearMaxTest is SelfCallTestBase {
    function _beforeGuardInstall() internal virtual override {
        // setUp already enabled `module`; add MAX_MODULES - 2 more.
        for (uint256 i = 1; i < MAX_MODULES - 1; i++) {
            // forge-lint: disable-next-line(unsafe-typecast)
            _execSigned(address(safe), 0, _enableModuleData(address(uint160(0x30000 + i))), Enum.Operation.Call); // i <= 16
        }
    }

    function test_SelfCall_SecondEnableModuleOverMaxRejectedAtExecute() public {
        assertEq(_modules().length, MAX_MODULES - 1);
        bytes memory first = _enableModuleData(_eoa("firstModule"));
        bytes memory second = _enableModuleData(_eoa("secondModule"));
        _queueSelfCall(first);
        bytes32 secondId = _queueSelfCall(second);
        _mature();
        assertTrue(_execSelf(first));
        _execSelfExpectRevert(second, _tooManyModules());
        _assertStillQueued(secondId, second);
    }
}

/// @notice I5.15: the self-call rule lives in the `_checkCall` seam, for top-level calls and batch
///         entries. With the seam disabled (`PostCheckOnlyGuard`), self-calls reach the post-check.
abstract contract SelfCallSeamTest is SelfCallTestBase {
    function _newGuard(ISafeFirewallGuard.FirewallConfig memory config)
        internal
        virtual
        override
        returns (SafeFirewallGuardHarness)
    {
        return new PostCheckOnlyGuard(config);
    }

    function test_Seam_PostCheckOnlyGuardSkipsSelfCallRule() public {
        address h = _eoa("newHandler");
        _execSelfExpectRevert(
            _setFallbackHandlerData(h),
            _changed(ISafeFirewallGuard.ProtectedField.FALLBACK_HANDLER, _b32(infra.fallbackHandler), _b32(h))
        );
    }

    function test_Seam_BatchEntriesUseTheSeam() public {
        address h = _eoa("newHandler");
        _execSignedExpectRevert(
            infra.multiSendCallOnly,
            0,
            BatchEncoding.wrap(BatchEncoding.call(address(safe), 0, _setFallbackHandlerData(h))),
            Enum.Operation.DelegateCall,
            _changed(ISafeFirewallGuard.ProtectedField.FALLBACK_HANDLER, _b32(infra.fallbackHandler), _b32(h))
        );
    }
}

// ---------------------------------------------------------------- variants (ADR 0013)

contract SelfCallUnitTest is SelfCallTest, LocalSafe {
    function _beforeGuardInstall() internal override(SelfCallTest, FirewallTestBase) {
        SelfCallTest._beforeGuardInstall();
    }

    function setUp() public override(SelfCallTest, FirewallTestBase) {
        SelfCallTest.setUp();
    }

    function _safeTruncatesDirtyAddresses() internal pure override returns (bool) {
        return false;
    }
}

/// forge-config: default.fuzz.runs = 64
contract SelfCallForkTest is SelfCallTest, FeatureForkSafe {
    function _beforeGuardInstall() internal override(SelfCallTest, FirewallTestBase) {
        SelfCallTest._beforeGuardInstall();
    }

    function setUp() public override(SelfCallTest, FirewallTestBase) {
        SelfCallTest.setUp();
    }

    function _safeTruncatesDirtyAddresses() internal pure override returns (bool) {
        return true;
    }
}

contract SelfCallBatchUnitTest is SelfCallBatchTest, LocalSafe {}

/// forge-config: default.fuzz.runs = 64
contract SelfCallBatchForkTest is SelfCallBatchTest, FeatureForkSafe {}

contract SelfCallModuleLimitAtMaxUnitTest is SelfCallModuleLimitAtMaxTest, LocalSafe {
    function _beforeGuardInstall() internal override(SelfCallModuleLimitAtMaxTest, FirewallTestBase) {
        SelfCallModuleLimitAtMaxTest._beforeGuardInstall();
    }
}

/// forge-config: default.fuzz.runs = 64
contract SelfCallModuleLimitAtMaxForkTest is SelfCallModuleLimitAtMaxTest, FeatureForkSafe {
    function _beforeGuardInstall() internal override(SelfCallModuleLimitAtMaxTest, FirewallTestBase) {
        SelfCallModuleLimitAtMaxTest._beforeGuardInstall();
    }
}

contract SelfCallModuleLimitNearMaxUnitTest is SelfCallModuleLimitNearMaxTest, LocalSafe {
    function _beforeGuardInstall() internal override(SelfCallModuleLimitNearMaxTest, FirewallTestBase) {
        SelfCallModuleLimitNearMaxTest._beforeGuardInstall();
    }
}

/// forge-config: default.fuzz.runs = 64
contract SelfCallModuleLimitNearMaxForkTest is SelfCallModuleLimitNearMaxTest, FeatureForkSafe {
    function _beforeGuardInstall() internal override(SelfCallModuleLimitNearMaxTest, FirewallTestBase) {
        SelfCallModuleLimitNearMaxTest._beforeGuardInstall();
    }
}

contract SelfCallSeamUnitTest is SelfCallSeamTest, LocalSafe {
    function _newGuard(ISafeFirewallGuard.FirewallConfig memory config)
        internal
        override(SelfCallSeamTest, FirewallTestBase)
        returns (SafeFirewallGuardHarness)
    {
        return SelfCallSeamTest._newGuard(config);
    }
}

/// forge-config: default.fuzz.runs = 64
contract SelfCallSeamForkTest is SelfCallSeamTest, FeatureForkSafe {
    function _newGuard(ISafeFirewallGuard.FirewallConfig memory config)
        internal
        override(SelfCallSeamTest, FirewallTestBase)
        returns (SafeFirewallGuardHarness)
    {
        return SelfCallSeamTest._newGuard(config);
    }
}
