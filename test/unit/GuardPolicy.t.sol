// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {GuardPolicy} from "../../src/GuardPolicy.sol";
import {SafeFirewallGuard} from "../../src/SafeFirewallGuard.sol";
import {FirewallTestBase} from "../base/FirewallTestBase.sol";
import {TimelockTestBase} from "../base/TimelockTestBase.sol";
import {LocalSafe} from "../base/LocalSafe.t.sol";
import {FeatureForkSafe} from "../base/ForkSafe.t.sol";
import {BatchEncoding} from "../helpers/BatchEncoding.sol";
import {SafeFirewallGuardHarness} from "../harness/SafeFirewallGuardHarness.sol";

/// @notice ADR 0026: the codehash-pinned GuardPolicy. It is never on the paths that must always work
///         (plain calls, module calls, R1 escape, R2 cancellation), and those still work when the
///         policy always reverts.
abstract contract GuardPolicyTest is TimelockTestBase {
    /// @dev PUSH1 0 PUSH1 0 REVERT: reverts every call with empty data.
    bytes internal constant ALWAYS_REVERTS = hex"60006000fd";

    /// @dev Phase 6 (I1.11 flip): the transfers below need their recipient allowlisted. That runs
    ///      before any `expectCall` count starts.
    function setUp() public virtual override {
        super.setUp();
        _allowRecipient(_eoa("recipient"));
        _capEth(); // Phase 7: ETH value counts against a cap (O2)
    }

    // ---------------------------------------------------------------- P.Q2 codehash pin

    /// @dev `type(GuardPolicy).runtimeCode` only compiles while GuardPolicy has no immutables, and
    ///      only equals the deployed code while its constructor doesn't change it. If either breaks,
    ///      this test (or the build) fails, and the guard's constructor check would reject every
    ///      deployment.
    function test_Policy_CodehashMatchesRuntimeCode() public {
        bytes32 expected = keccak256(type(GuardPolicy).runtimeCode);
        assertEq(address(new GuardPolicy()).codehash, expected, "fresh deployment");
        assertEq(address(policy).codehash, expected, "fixture");
    }

    function test_Constructor_StoresPolicy() public view {
        assertEq(guard.POLICY(), address(policy));
    }

    function test_Constructor_RevertsOnPolicyWithoutCode() public {
        ISafeFirewallGuard.FirewallConfig memory cfg = _config();
        cfg.policy = _eoa("notAPolicy");
        vm.expectRevert(_mismatch(cfg.policy));
        new SafeFirewallGuard(cfg);
    }

    function test_Constructor_RevertsOnPolicyWithOtherCode() public {
        ISafeFirewallGuard.FirewallConfig memory cfg = _config();
        cfg.policy = address(guard);
        vm.expectRevert(_mismatch(cfg.policy));
        new SafeFirewallGuard(cfg);
    }

    // ---------------------------------------------------------------- P.Q1 never called

    function test_Policy_NotCalledBySignedTransfer() public {
        vm.expectCall(address(policy), bytes(""), 0);
        assertTrue(_execSigned(_eoa("recipient"), 1 wei, "", Enum.Operation.Call));
    }

    function test_Policy_NotCalledByModuleTransaction() public {
        vm.expectCall(address(policy), bytes(""), 0);
        assertTrue(module.exec(safe, _eoa("recipient"), 1 wei, "", Enum.Operation.Call));
    }

    function test_Policy_NotCalledByCancellation() public {
        vm.expectCall(address(policy), bytes(""), 0);
        assertTrue(_execSigned(address(safe), 0, "", Enum.Operation.Call));
    }

    /// @dev The whole R1 sequence: queueEscape, then setModuleGuard and setGuard after the delay.
    function test_Policy_NotCalledByEscapePath() public {
        SafeFirewallGuardHarness next = _replacement("nextGuardian");
        vm.expectCall(address(policy), bytes(""), 0);
        _queueEscape(address(next), address(next).codehash);
        vm.warp(block.timestamp + ESCAPE_DELAY);
        _executeEscape(address(next));
        assertEq(_readSlotAddress(GUARD_STORAGE_SLOT), address(next));
    }

    function test_Policy_NotCalledByCancelEscape() public {
        bytes32 id = _queueEscape(address(0), bytes32(0));
        vm.expectCall(address(policy), bytes(""), 0);
        assertTrue(
            _execSigned(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.cancelEscape, (id)), Enum.Operation.Call)
        );
    }

    /// @dev Positive control for the count-0 tests: the same expectation style does see a batch's call.
    function test_Policy_CalledOnceByBatch() public {
        vm.expectCall(address(policy), abi.encodeWithSelector(GuardPolicy.decodeBatch.selector), 1);
        assertTrue(
            _execSigned(
                infra.multiSendCallOnly,
                0,
                BatchEncoding.wrap(BatchEncoding.call(_eoa("recipient"), 1 wei, "")),
                Enum.Operation.DelegateCall
            )
        );
    }

    // ---------------------------------------------------------------- policy always reverts

    function test_RevertingPolicy_EscapeStillWorks() public {
        SafeFirewallGuardHarness next = _replacement("nextGuardian");
        vm.etch(address(policy), ALWAYS_REVERTS);
        _queueEscape(address(next), address(next).codehash);
        vm.warp(block.timestamp + ESCAPE_DELAY);
        _executeEscape(address(next));
        assertEq(_readSlotAddress(GUARD_STORAGE_SLOT), address(next));
        assertEq(_readSlotAddress(MODULE_GUARD_STORAGE_SLOT), address(next));
    }

    function test_RevertingPolicy_CancelEscapeStillWorks() public {
        vm.etch(address(policy), ALWAYS_REVERTS);
        bytes32 id = _queueEscape(address(0), bytes32(0));
        assertTrue(
            _execSigned(address(guard), 0, abi.encodeCall(ISafeFirewallGuard.cancelEscape, (id)), Enum.Operation.Call)
        );
        assertEq(uint8(_status(id)), uint8(ISafeFirewallGuard.ItemStatus.CANCELLED));
    }

    function test_RevertingPolicy_CancellationStillWorks() public {
        vm.etch(address(policy), ALWAYS_REVERTS);
        uint256 nonce = safe.nonce();
        assertTrue(_execSigned(address(safe), 0, "", Enum.Operation.Call));
        assertEq(safe.nonce(), nonce + 1);
    }

    function test_RevertingPolicy_PlainTransfersStillWork() public {
        vm.etch(address(policy), ALWAYS_REVERTS);
        address recipient = _eoa("recipient");
        assertTrue(_execSigned(recipient, 1 wei, "", Enum.Operation.Call));
        assertTrue(module.exec(safe, recipient, 1 wei, "", Enum.Operation.Call));
        assertEq(recipient.balance, 2 wei);
    }

    /// @dev Positive control: the policy is really on the batch path, so a reverting policy blocks
    ///      batches (fail closed). Its empty revert data bubbles up.
    function test_RevertingPolicy_BatchFailsClosed() public {
        vm.etch(address(policy), ALWAYS_REVERTS);
        _execSignedExpectRevert(
            infra.multiSendCallOnly,
            0,
            BatchEncoding.wrap(BatchEncoding.call(_eoa("recipient"), 1 wei, "")),
            Enum.Operation.DelegateCall,
            bytes("")
        );
    }

    function _mismatch(address target) internal view returns (bytes memory) {
        return abi.encodeWithSelector(
            ISafeFirewallGuard.PolicyCodehashMismatch.selector,
            target,
            target.codehash,
            keccak256(type(GuardPolicy).runtimeCode)
        );
    }
}

contract GuardPolicyUnitTest is GuardPolicyTest, LocalSafe {
    function setUp() public override(GuardPolicyTest, FirewallTestBase) {
        GuardPolicyTest.setUp();
    }
}

contract GuardPolicyForkTest is GuardPolicyTest, FeatureForkSafe {
    function setUp() public override(GuardPolicyTest, FirewallTestBase) {
        GuardPolicyTest.setUp();
    }
}
