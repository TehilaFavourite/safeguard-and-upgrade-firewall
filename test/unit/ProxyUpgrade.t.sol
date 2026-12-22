// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {GuardPolicy} from "../../src/GuardPolicy.sol";
import {UpgradeSelectors} from "../../src/libraries/UpgradeSelectors.sol";
import {FirewallTestBase} from "../base/FirewallTestBase.sol";
import {UpgradeTestBase} from "../base/UpgradeTestBase.sol";
import {LocalSafe} from "../base/LocalSafe.t.sol";
import {FeatureForkSafe} from "../base/ForkSafe.t.sol";
import {BatchEncoding} from "../helpers/BatchEncoding.sol";
import {UpgradeAuthority} from "../mocks/UpgradeMocks.sol";

/// @notice Phase 8: administered proxy upgrades (P8.1-P8.9, P8.13-P8.15; ADR 0006, 0011 and 0025
///         Phase 8 amendments).
abstract contract ProxyUpgradeTest is UpgradeTestBase {
    uint256 internal constant WORD = 32;

    function setUp() public virtual override {
        super.setUp();
        _register(address(authority), 0);
    }

    function _item(bytes32 id) internal view returns (ISafeFirewallGuard.Item memory) {
        return guard.getItem(id);
    }

    // ================================================================ P8.1 only as matured items

    function test_ProxyUpgrade_EachTableSelectorRevertsWithoutItem() public {
        for (uint256 i = 0; i < T_COUNT; i++) {
            (bytes memory data,) = _tCall(i);
            _execUpgradeExpectRevert(data, _notQueuedUpgrade(data));
        }
    }

    function test_ProxyUpgrade_EachTableSelectorSucceedsWithMaturedItem() public {
        for (uint256 i = 0; i < T_COUNT; i++) {
            (bytes memory data, address impl) = _tCall(i);
            bytes32 id = _queueUpgrade(data, impl);
            vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
            uint256 callsBefore = authority.calls();
            assertTrue(_execUpgrade(data), "matured upgrade runs");
            assertEq(authority.calls(), callsBefore + 1, "the authority ran the call");
            assertEq(authority.lastSelector(), bytes4(data), "the queued selector ran");
            assertEq(uint8(_item(id).status), uint8(ISafeFirewallGuard.ItemStatus.EXECUTED), "consumed");
        }
    }

    function test_ProxyUpgrade_BeforeDelayReverts() public {
        bytes memory data = _upgradeToData(impl2);
        bytes32 id = _queueUpgrade(data, impl2);
        uint64 eta = _item(id).eta;
        vm.warp(eta - 1);
        _execUpgradeExpectRevert(data, abi.encodeWithSelector(ISafeFirewallGuard.NotMatured.selector, id, eta));
        vm.warp(eta);
        assertTrue(_execUpgrade(data), "at eta");
        assertEq(authority.implementation(), impl2, "upgraded");
    }

    /// @dev A failed inner call (`safeTxGas > 0`) doesn't consume the item; a success does, once.
    function test_ProxyUpgrade_ItemConsumedOnSuccessOnly() public {
        bytes memory data = _upgradeToData(impl2);
        bytes32 id = _queueUpgrade(data, impl2);
        vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
        authority.setFailing(true);
        assertFalse(
            _execSignedWithGas(address(authority), 0, data, Enum.Operation.Call, NON_ZERO_SAFE_TX_GAS), "inner fails"
        );
        authority.setFailing(false);
        assertEq(uint8(_item(id).status), uint8(ISafeFirewallGuard.ItemStatus.QUEUED), "still queued");
        assertTrue(_execUpgrade(data), "then succeeds");
        assertEq(uint8(_item(id).status), uint8(ISafeFirewallGuard.ItemStatus.EXECUTED), "consumed");
        _execUpgradeExpectRevert(data, _notQueuedUpgrade(data));
    }

    function test_ProxyUpgrade_InBatchRejected() public {
        bytes memory data = _upgradeToData(impl2);
        _queueUpgrade(data, impl2);
        vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
        _execSignedExpectRevert(
            infra.multiSendCallOnly,
            0,
            BatchEncoding.wrap(BatchEncoding.call(address(authority), 0, data)),
            Enum.Operation.DelegateCall,
            _notAllowedUpgrade(address(authority), UpgradeSelectors.UPGRADE_TO)
        );
    }

    function test_ProxyUpgrade_ModulePathRejected() public {
        bytes memory data = _upgradeToData(impl2);
        _queueUpgrade(data, impl2);
        vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
        vm.expectRevert(_notAllowedUpgrade(address(authority), UpgradeSelectors.UPGRADE_TO));
        module.exec(safe, address(authority), 0, data, Enum.Operation.Call);
    }

    function test_ProxyUpgrade_WithValueRejected() public {
        bytes memory data = abi.encodeCall(UpgradeAuthority.upgradeToAndCall, (impl2, hex""));
        _queueUpgrade(data, impl2);
        vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
        _execSignedExpectRevert(
            address(authority),
            1 wei,
            data,
            Enum.Operation.Call,
            _notAllowedUpgrade(address(authority), UpgradeSelectors.UPGRADE_TO_AND_CALL)
        );
    }

    // ================================================================ P8.2 fail closed on unregistered targets

    /// @dev An ALLOW_ENTRY for a T selector can't be queued (8.Q5), so a pre-existing one is
    ///      simulated with `vm.store`. The T check still rejects the call: an entry is never an
    ///      upgrade path (G.Q2).
    function test_ProxyUpgrade_UnregisteredTargetRejectedEvenIfAllowlisted() public {
        UpgradeAuthority other = new UpgradeAuthority(address(safe));
        bytes32 key = keccak256(
            abi.encode(ISafeFirewallGuard.KeyFamily.ALLOW_ENTRY, address(other), UpgradeSelectors.UPGRADE_TO)
        );
        bytes32 slot = keccak256(abi.encode(key, uint256(9))); // _config, `forge inspect` slot 9
        vm.store(address(guard), slot, bytes32(uint256(1 << 255))); // ConfigWords.EXISTS
        _execSignedExpectRevert(
            address(other),
            0,
            _upgradeToData(impl2),
            Enum.Operation.Call,
            _notRegistered(address(other), UpgradeSelectors.UPGRADE_TO)
        );
    }

    function testFuzz_ProxyUpgrade_TableSelectorOnUnregisteredRejected(uint256 which, address target) public {
        vm.assume(target != address(authority) && target != address(safe) && target != address(guard));
        (bytes memory data,) = _tCall(bound(which, 0, T_COUNT - 1));
        _execSignedExpectRevert(target, 0, data, Enum.Operation.Call, _notRegistered(target, bytes4(data)));
    }

    function test_ProxyUpgrade_DeregisteredTargetRejected() public {
        assertTrue(_deregister(address(authority)), "deregister");
        bytes memory data = _upgradeToData(impl2);
        _execUpgradeExpectRevert(data, _notRegistered(address(authority), UpgradeSelectors.UPGRADE_TO));
    }

    function test_Config_TableSelectorEntryRejected() public {
        bytes4[T_COUNT] memory table = UpgradeSelectors.all();
        for (uint256 i = 0; i < T_COUNT; i++) {
            _queueKindExpectRevert(
                ISafeFirewallGuard.ItemKind.ALLOW_ENTRY,
                _entryPayload(_eoa("entry-target"), table[i], false, _noConstraints()),
                abi.encodeWithSelector(ISafeFirewallGuard.SelectorReserved.selector, table[i])
            );
        }
    }

    function test_ProxyUpgrade_QueueOnUnregisteredRejected() public {
        UpgradeAuthority other = new UpgradeAuthority(address(safe));
        _queueUpgradeExpectRevert(
            _upgradePayload(address(other), _upgradeToData(impl2), impl2.codehash),
            _notRegistered(address(other), UpgradeSelectors.UPGRADE_TO)
        );
    }

    /// @dev The Safe is never an upgrade target: GuardPolicy rejects a T selector on the Safe as
    ///      not timelocked, before registration is looked up (the Safe also can't be registered:
    ///      it is a forbidden authority).
    function test_ProxyUpgrade_TableSelectorOnSafeNotTimelocked() public {
        bytes memory payload = _upgradePayload(address(safe), _upgradeToData(impl2), impl2.codehash);
        bytes memory err = abi.encodeWithSelector(
            ISafeFirewallGuard.CallNotTimelocked.selector, address(safe), uint8(0), UpgradeSelectors.UPGRADE_TO
        );
        vm.expectRevert(err);
        policy.decodeExactCall(payload, address(safe));
        _queueUpgradeExpectRevert(payload, err);
    }

    // ================================================================ P8.3 every grantRole

    function testFuzz_ProxyUpgrade_AnyGrantRoleIsUpgradeClass(bytes32 role, address account) public {
        bytes memory data = abi.encodeCall(UpgradeAuthority.grantRole, (role, account));
        _execUpgradeExpectRevert(data, _notQueuedUpgrade(data));
        _queueUpgrade(data, address(0));
        vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
        assertTrue(_execUpgrade(data), "matured grant");
        assertTrue(authority.hasRole(role, account), "granted");
    }

    // ================================================================ P8.4 delay at queue

    function testFuzz_ProxyUpgrade_DelayIsMaxOf7dAndWithdrawalPlus24h(uint256 period) public {
        period = bound(period, 0, MAX_PERIOD);
        UpgradeAuthority other = new UpgradeAuthority(address(safe));
        _register(address(other), period);
        bytes memory data = _upgradeToData(impl2);
        bytes32 id =
            _queueKind(ISafeFirewallGuard.ItemKind.EXACT_CALL, _upgradePayload(address(other), data, impl2.codehash));
        uint256 expected = block.timestamp + _upgradeDelay(period);
        assertEq(_item(id).eta, expected, "eta = now + max(7d, wp + 24h)");
        vm.warp(expected - 1);
        _execSignedExpectRevert(
            address(other),
            0,
            data,
            Enum.Operation.Call,
            abi.encodeWithSelector(ISafeFirewallGuard.NotMatured.selector, id, expected)
        );
        vm.warp(expected);
        assertTrue(_execSigned(address(other), 0, data, Enum.Operation.Call), "at the delay");
    }

    function test_ProxyUpgrade_ItemRecordsQueuedAt() public {
        uint256 t = block.timestamp;
        bytes32 id = _queueUpgrade(_upgradeToData(impl2), impl2);
        assertEq(_item(id).queuedAt, t, "queuedAt");
        assertEq(_item(id).key, keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.UPGRADE, address(authority))), "key");
    }

    // ================================================================ P8.5 execute-time delay and registration

    /// @dev Raising the period after queueing extends the wait to queuedAt + upgradeDelay(new).
    function test_ProxyUpgrade_RaisedPeriodExtendsPendingUpgrade() public {
        bytes memory data = _upgradeToData(impl2);
        uint256 queuedAt = block.timestamp;
        bytes32 id = _queueUpgrade(data, impl2);
        bytes32 raise = _queueAuthority(address(authority), 10 days);
        vm.warp(block.timestamp + CONFIG_DELAY);
        _executeItem(raise);
        vm.warp(queuedAt + UPGRADE_MIN_DELAY);
        uint256 readyAt = queuedAt + _upgradeDelay(10 days);
        _execUpgradeExpectRevert(data, abi.encodeWithSelector(ISafeFirewallGuard.NotMatured.selector, id, readyAt));
        vm.warp(readyAt);
        assertTrue(_execUpgrade(data), "after the extended delay");
    }

    function test_ProxyUpgrade_AtExtendedBoundaryMinusOneReverts() public {
        bytes memory data = _upgradeToData(impl2);
        uint256 queuedAt = block.timestamp;
        bytes32 id = _queueUpgrade(data, impl2);
        bytes32 raise = _queueAuthority(address(authority), 8 days);
        vm.warp(block.timestamp + CONFIG_DELAY);
        _executeItem(raise);
        uint256 readyAt = queuedAt + _upgradeDelay(8 days);
        vm.warp(readyAt - 1);
        _execUpgradeExpectRevert(data, abi.encodeWithSelector(ISafeFirewallGuard.NotMatured.selector, id, readyAt));
    }

    function test_ProxyUpgrade_DeregisteredTargetKillsPendingUpgrade() public {
        bytes memory data = _upgradeToData(impl2);
        _queueUpgrade(data, impl2);
        vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
        assertTrue(_deregister(address(authority)), "deregister");
        _execUpgradeExpectRevert(data, _notRegistered(address(authority), UpgradeSelectors.UPGRADE_TO));
    }

    /// @dev The extension can pass `expiresAt` (eta + 14 days): the item is then dead (G.Q4).
    function test_ProxyUpgrade_ExtendedPastExpiryIsDead() public {
        bytes memory data = _upgradeToData(impl2);
        bytes32 id = _queueUpgrade(data, impl2);
        uint64 expiresAt = _item(id).expiresAt;
        bytes32 raise = _queueAuthority(address(authority), 30 days);
        vm.warp(block.timestamp + CONFIG_DELAY);
        _executeItem(raise);
        vm.warp(expiresAt);
        _execUpgradeExpectRevert(data, abi.encodeWithSelector(ISafeFirewallGuard.ItemExpired.selector, id, expiresAt));
    }

    // ================================================================ P8.6 binding

    function test_ProxyUpgrade_ImplAddressMismatchReverts() public {
        _queueUpgrade(_upgradeToData(impl2), impl2);
        vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
        bytes memory other = _upgradeToData(impl3);
        _execUpgradeExpectRevert(other, _notQueuedUpgrade(other));
    }

    /// @dev The code at the bound address changes after queueing (`vm.etch` stands in for a
    ///      metamorphic redeploy, which can't happen inside one forge test transaction).
    function test_ProxyUpgrade_ImplCodehashChangedReverts() public {
        bytes memory data = _upgradeToData(impl2);
        bytes32 bound = impl2.codehash;
        _queueUpgrade(data, impl2);
        vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
        vm.etch(impl2, impl3.code);
        _execUpgradeExpectRevert(
            data, abi.encodeWithSelector(ISafeFirewallGuard.BoundCodeMismatch.selector, impl2, bound, impl3.codehash)
        );
    }

    /// @dev The initializer is bound because the exact data is in the call hash (8.Q2).
    function test_ProxyUpgrade_InitCalldataMismatchReverts() public {
        _queueUpgrade(abi.encodeCall(UpgradeAuthority.upgradeToAndCall, (impl2, hex"01")), impl2);
        vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
        bytes memory other = abi.encodeCall(UpgradeAuthority.upgradeToAndCall, (impl2, hex"02"));
        _execUpgradeExpectRevert(other, _notQueuedUpgrade(other));
    }

    // ================================================================ P8.7 withdrawal period

    function test_WithdrawalPeriod_RegisterIs48h() public {
        UpgradeAuthority other = new UpgradeAuthority(address(safe));
        bytes32 id = _queueAuthority(address(other), 3 days);
        assertEq(_item(id).eta, block.timestamp + CONFIG_DELAY, "48h");
        vm.warp(block.timestamp + CONFIG_DELAY - 1);
        _executeItemExpectRevert(id, abi.encodeWithSelector(ISafeFirewallGuard.NotMatured.selector, id, _item(id).eta));
        vm.warp(block.timestamp + 1);
        _executeItem(id);
    }

    function test_WithdrawalPeriod_RaiseIs48h() public {
        bytes32 id = _queueAuthority(address(authority), 5 days);
        assertEq(_item(id).eta, block.timestamp + CONFIG_DELAY, "a raise is 48h");
    }

    function test_WithdrawalPeriod_LowerWaitsCurrentUpgradeDelay() public {
        bytes32 raise = _queueAuthority(address(authority), 10 days);
        vm.warp(block.timestamp + CONFIG_DELAY);
        _executeItem(raise);
        bytes32 lower = _queueAuthority(address(authority), 1 days);
        assertEq(_item(lower).eta, block.timestamp + _upgradeDelay(10 days), "a lowering waits the current delay");
    }

    function test_WithdrawalPeriod_RaiseCancelsPendingLowering() public {
        bytes32 first = _queueAuthority(address(authority), 10 days);
        vm.warp(block.timestamp + CONFIG_DELAY);
        _executeItem(first);
        bytes32 lower = _queueAuthority(address(authority), 1 days);
        bytes32 raise = _queueAuthority(address(authority), 20 days);
        vm.warp(block.timestamp + CONFIG_DELAY);
        _executeItem(raise);
        vm.warp(_item(lower).eta);
        bytes32 key = _item(lower).key;
        _executeItemExpectRevert(
            lower,
            abi.encodeWithSelector(
                ISafeFirewallGuard.ItemSuperseded.selector, lower, _item(lower).keyEpoch, guard.keyEpoch(key)
            )
        );
    }

    function test_Deregister_IsImmediate() public {
        bytes memory data = _upgradeToData(impl2);
        _queueUpgrade(data, impl2);
        assertTrue(_deregister(address(authority)), "deregistered in the same block");
        _queueUpgradeExpectRevert(
            _upgradePayload(address(authority), data, impl2.codehash),
            _notRegistered(address(authority), UpgradeSelectors.UPGRADE_TO)
        );
    }

    // ================================================================ P8.8 public event

    function test_Events_ProxyUpgradeQueued() public {
        bytes memory data = abi.encodeCall(UpgradeAuthority.upgradeToAndCall, (impl2, hex"c0ffee"));
        bytes memory expected = _upgradePayload(address(authority), data, impl2.codehash);
        vm.recordLogs();
        _execSigned(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.queue, (ISafeFirewallGuard.ItemKind.EXACT_CALL, expected)),
            Enum.Operation.Call
        );
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(_queuedPayload(logs), expected, "the full payload is in the event");
        (address target, Enum.Operation op, bytes memory d, bytes32 h) =
            abi.decode(_queuedPayload(logs), (address, Enum.Operation, bytes, bytes32));
        assertEq(target, address(authority));
        assertEq(uint8(op), uint8(Enum.Operation.Call));
        assertEq(d, data, "data, initializer included");
        assertEq(h, impl2.codehash, "bound codehash");
    }

    // ================================================================ P8.9 canonical payloads

    /// @dev Flip any byte of a canonical upgrade payload. If the policy still accepts it, the
    ///      payload must be the unique encoding of what it decodes to.
    function testFuzz_UpgradePayload_NonCanonicalRejected(uint256 which, uint256 position, uint8 value) public view {
        (bytes memory data, address impl) = _tCall(bound(which, 0, T_COUNT - 1));
        bytes memory p =
            _upgradePayload(address(authority), data, impl == address(0) ? bytes32(0) : bytes32(uint256(1)));
        position = bound(position, 0, p.length - 1);
        p[position] = bytes1(uint8(p[position]) ^ value);
        try policy.decodeExactCall(p, address(safe)) returns (
            GuardPolicy.ExactCallClass, bytes32, bytes4, bytes32[5] memory words
        ) {
            (address t, Enum.Operation op, bytes memory d, bytes32 h) =
                abi.decode(p, (address, Enum.Operation, bytes, bytes32));
            assertEq(keccak256(p), keccak256(abi.encode(t, op, d, h)), "accepted payload is not canonical");
            assertEq(words[0], keccak256(abi.encode(t, op, d)), "call hash");
        } catch {}
    }

    function test_UpgradePayload_DirtyImplWordRejected() public {
        bytes memory data = _upgradeToData(impl2);
        data[4] = 0x01; // a high byte of the address word
        _queueUpgradeExpectRevert(
            _upgradePayload(address(authority), data, impl2.codehash),
            abi.encodeWithSelector(
                ISafeFirewallGuard.UpgradeCallNotCanonical.selector, UpgradeSelectors.UPGRADE_TO, data.length
            )
        );
    }

    function test_UpgradePayload_ZeroImplRejected() public {
        bytes memory data = _upgradeToData(address(0));
        _queueUpgradeExpectRevert(
            _upgradePayload(address(authority), data, bytes32(uint256(1))),
            abi.encodeWithSelector(
                ISafeFirewallGuard.UpgradeCallNotCanonical.selector, UpgradeSelectors.UPGRADE_TO, data.length
            )
        );
    }

    function test_UpgradePayload_NonZeroBindingForNoImplSelectorRejected() public {
        bytes memory p = _upgradePayload(
            address(authority), abi.encodeCall(UpgradeAuthority.transferOwnership, (_eoa("o"))), bytes32(uint256(1))
        );
        _queueUpgradeExpectRevert(
            p,
            abi.encodeWithSelector(
                ISafeFirewallGuard.PayloadNotCanonical.selector, ISafeFirewallGuard.ItemKind.EXACT_CALL, p.length
            )
        );
    }

    /// @dev An upgrade in the self-call shape (no binding word) is not canonical for its class.
    function test_UpgradePayload_WrongHeadShapeRejected() public {
        bytes memory p = abi.encode(address(authority), Enum.Operation.Call, _upgradeToData(impl2));
        _queueUpgradeExpectRevert(
            p,
            abi.encodeWithSelector(
                ISafeFirewallGuard.PayloadNotCanonical.selector, ISafeFirewallGuard.ItemKind.EXACT_CALL, p.length
            )
        );
    }

    /// @dev `upgradeToAndCall(impl, bytes)`: a wrong offset, a wrong length or dirty padding of
    ///      the `bytes` argument is not canonical (8.Q2).
    function testFuzz_UpgradeData_AndCallNonCanonicalBytesRejected(uint256 mutation, uint8 value) public {
        vm.assume(value != 0);
        bytes memory data = abi.encodeCall(UpgradeAuthority.upgradeToAndCall, (impl2, hex"c0ffee"));
        mutation = bound(mutation, 0, 2);
        if (mutation == 0) {
            data[4 + 2 * WORD - 1] = bytes1(uint8(0x40) ^ value); // the offset word
        }
        // the length word: 4-32 would still be a canonical encoding of other bytes, so skip those
        else if (mutation == 1) {
            vm.assume((uint8(3) ^ value) < 4 || (uint8(3) ^ value) > WORD);
            data[4 + 3 * WORD - 1] = bytes1(uint8(3) ^ value);
        } else {
            data[data.length - 1] = bytes1(value); // the padding
        }
        _queueUpgradeExpectRevert(
            _upgradePayload(address(authority), data, impl2.codehash),
            abi.encodeWithSelector(
                ISafeFirewallGuard.UpgradeCallNotCanonical.selector, UpgradeSelectors.UPGRADE_TO_AND_CALL, data.length
            )
        );
    }

    function test_UpgradeData_WrongFixedLengthRejected() public {
        bytes memory data = abi.encodePacked(_upgradeToData(impl2), bytes32(0));
        _queueUpgradeExpectRevert(
            _upgradePayload(address(authority), data, impl2.codehash),
            abi.encodeWithSelector(
                ISafeFirewallGuard.UpgradeCallNotCanonical.selector, UpgradeSelectors.UPGRADE_TO, data.length
            )
        );
    }

    // ================================================================ P8.13 bound code exists, not a 7702 designator

    function test_ProxyUpgrade_QueueWithUndeployedImplRejected() public {
        address none = _eoa("no-code");
        bytes32 h = keccak256("some code");
        _queueUpgradeExpectRevert(
            _upgradePayload(address(authority), _upgradeToData(none), h),
            abi.encodeWithSelector(ISafeFirewallGuard.BoundCodeMismatch.selector, none, h, none.codehash)
        );
    }

    /// @dev A funded EOA has codehash keccak256(""), so binding that hash still needs code.
    function test_ProxyUpgrade_QueueWithEmptyCodeHashRejected() public {
        address eoa = _eoa("funded");
        vm.deal(eoa, 1 ether);
        bytes32 h = keccak256("");
        _queueUpgradeExpectRevert(
            _upgradePayload(address(authority), _upgradeToData(eoa), h),
            abi.encodeWithSelector(ISafeFirewallGuard.BoundCodeMismatch.selector, eoa, h, eoa.codehash)
        );
    }

    function test_ProxyUpgrade_QueueWithWrongHashRejected() public {
        _queueUpgradeExpectRevert(
            _upgradePayload(address(authority), _upgradeToData(impl2), impl3.codehash),
            abi.encodeWithSelector(ISafeFirewallGuard.BoundCodeMismatch.selector, impl2, impl3.codehash, impl2.codehash)
        );
    }

    function test_ProxyUpgrade_QueueWith7702ImplRejected() public {
        address delegated = _eoa("delegated");
        vm.etch(delegated, abi.encodePacked(hex"ef0100", impl2));
        _queueUpgradeExpectRevert(
            _upgradePayload(address(authority), _upgradeToData(delegated), delegated.codehash),
            abi.encodeWithSelector(ISafeFirewallGuard.BoundCodeIsDelegation.selector, delegated)
        );
    }

    /// @dev At execute a designator can only differ from the bound (non-designator) hash, so the
    ///      hash check is what rejects it (8.Q4: rejected at both points).
    function test_ProxyUpgrade_ExecuteAfterImplBecomes7702Rejected() public {
        bytes memory data = _upgradeToData(impl2);
        bytes32 bound = impl2.codehash;
        _queueUpgrade(data, impl2);
        vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
        vm.etch(impl2, abi.encodePacked(hex"ef0100", impl3));
        _execUpgradeExpectRevert(
            data, abi.encodeWithSelector(ISafeFirewallGuard.BoundCodeMismatch.selector, impl2, bound, impl2.codehash)
        );
    }

    // ================================================================ P8.14 deregister and re-register

    function test_Deregister_ThenReregisterLowerWaitsOldUpgradeDelay() public {
        bytes32 raise = _queueAuthority(address(authority), 31 days);
        vm.warp(block.timestamp + CONFIG_DELAY);
        _executeItem(raise);
        assertTrue(_deregister(address(authority)), "deregister");
        bytes32 again = _queueAuthority(address(authority), 0);
        assertEq(_item(again).eta, block.timestamp + _upgradeDelay(31 days), "lower than the kept period");
    }

    function test_Deregister_ThenReregisterHigherIs48h() public {
        bytes32 raise = _queueAuthority(address(authority), 1 days);
        vm.warp(block.timestamp + CONFIG_DELAY);
        _executeItem(raise);
        assertTrue(_deregister(address(authority)), "deregister");
        assertEq(_item(_queueAuthority(address(authority), 1 days)).eta, block.timestamp + CONFIG_DELAY, "equal");
        assertEq(_item(_queueAuthority(address(authority), 2 days)).eta, block.timestamp + CONFIG_DELAY, "higher");
    }

    function test_Deregister_ReregisterDoesNotRevivePendingUpgrade() public {
        bytes memory data = _upgradeToData(impl2);
        bytes32 id = _queueUpgrade(data, impl2);
        uint64 epoch = _item(id).keyEpoch;
        assertTrue(_deregister(address(authority)), "deregister");
        _register(address(authority), 0);
        vm.warp(_item(id).eta);
        _execUpgradeExpectRevert(
            data,
            abi.encodeWithSelector(ISafeFirewallGuard.ItemSuperseded.selector, id, epoch, guard.keyEpoch(_item(id).key))
        );
    }

    function test_Deregister_KeepsPeriod() public {
        bytes32 raise = _queueAuthority(address(authority), 9 days);
        vm.warp(block.timestamp + CONFIG_DELAY);
        _executeItem(raise);
        assertTrue(_deregister(address(authority)), "deregister");
        (bool registered, uint256 period) = guard.exposedAuthority(address(authority));
        assertFalse(registered, "flag cleared");
        assertEq(period, 9 days, "period kept");
    }

    function test_Remove_AuthorityArrayDeregistersAll() public {
        UpgradeAuthority other = new UpgradeAuthority(address(safe));
        _register(address(other), 0);
        address[] memory list = new address[](2);
        list[0] = address(authority);
        list[1] = address(other);
        assertTrue(
            _execSigned(
                address(guard),
                0,
                abi.encodeCall(ISafeFirewallGuard.remove, (ISafeFirewallGuard.ItemKind.AUTHORITY, abi.encode(list))),
                Enum.Operation.Call
            ),
            "remove both"
        );
        (bool a,) = guard.exposedAuthority(address(authority));
        (bool b,) = guard.exposedAuthority(address(other));
        assertFalse(a || b, "both deregistered");
    }

    // ================================================================ P8.15 AUTHORITY payload

    function testFuzz_AuthorityPayload_NonCanonicalRejected(uint96 dirt, uint256 extra) public {
        vm.assume(dirt != 0);
        bytes memory dirty = abi.encode((uint256(dirt) << 160) | uint160(address(authority)), uint256(0));
        _queueKindExpectRevert(
            ISafeFirewallGuard.ItemKind.AUTHORITY,
            dirty,
            abi.encodeWithSelector(
                ISafeFirewallGuard.PayloadNotCanonical.selector, ISafeFirewallGuard.ItemKind.AUTHORITY, dirty.length
            )
        );
        extra = bound(extra, 1, 64);
        bytes memory longer = abi.encodePacked(_authorityPayload(address(authority), 0), new bytes(extra));
        _queueKindExpectRevert(
            ISafeFirewallGuard.ItemKind.AUTHORITY,
            longer,
            abi.encodeWithSelector(
                ISafeFirewallGuard.PayloadNotCanonical.selector, ISafeFirewallGuard.ItemKind.AUTHORITY, longer.length
            )
        );
    }

    function test_Config_ForbiddenAuthoritiesRejected() public {
        address[5] memory forbidden =
            [address(safe), address(guard), infra.multiSendCallOnly, guard.PERMIT2(), address(0)];
        for (uint256 i = 0; i < forbidden.length; i++) {
            _queueKindExpectRevert(
                ISafeFirewallGuard.ItemKind.AUTHORITY,
                _authorityPayload(forbidden[i], 0),
                abi.encodeWithSelector(ISafeFirewallGuard.TargetForbidden.selector, forbidden[i])
            );
        }
    }

    function test_Config_PeriodTooLargeRejected() public {
        _queueKindExpectRevert(
            ISafeFirewallGuard.ItemKind.AUTHORITY,
            _authorityPayload(address(authority), MAX_PERIOD + 1),
            abi.encodeWithSelector(ISafeFirewallGuard.PeriodTooLarge.selector, MAX_PERIOD + 1)
        );
    }

    function test_Config_Period365DaysAccepted() public {
        bytes32 id = _queueAuthority(address(authority), MAX_PERIOD);
        vm.warp(block.timestamp + CONFIG_DELAY);
        _executeItem(id);
        (bool registered, uint256 period) = guard.exposedAuthority(address(authority));
        assertTrue(registered);
        assertEq(period, MAX_PERIOD);
    }
}

contract ProxyUpgradeUnitTest is ProxyUpgradeTest, LocalSafe {
    function setUp() public override(ProxyUpgradeTest, FirewallTestBase) {
        ProxyUpgradeTest.setUp();
    }
}

/// forge-config: default.fuzz.runs = 64
contract ProxyUpgradeForkTest is ProxyUpgradeTest, FeatureForkSafe {
    function setUp() public override(ProxyUpgradeTest, FirewallTestBase) {
        ProxyUpgradeTest.setUp();
    }
}
