// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ITransactionGuard} from "safe-smart-account/contracts/base/GuardManager.sol";
import {IModuleGuard} from "safe-smart-account/contracts/base/ModuleManager.sol";
import {IERC165} from "safe-smart-account/contracts/interfaces/IERC165.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {SafeFirewallGuardHarness} from "../harness/SafeFirewallGuardHarness.sol";
import {FirewallTestBase} from "../base/FirewallTestBase.sol";
import {LocalSafe} from "../base/LocalSafe.t.sol";
import {FeatureForkSafe} from "../base/ForkSafe.t.sol";

/// @notice I1.12 / I4.19: a top-level call with `to == GUARD` reverts unless its selector is on the
///         closed list of guard functions the Safe may call (ADR 0018). Batch inner calls are covered in
///         BatchPolicy.t.sol, module calls below. I1.11: anything else passes until the allowlist
///         (scaffolding only).
abstract contract GuardCallTest is FirewallTestBase {
    /// @dev The closed list (I4.19, ADR 0018 as amended by ADR 0026 S.Q1; self-call queueing I5.3):
    ///      the only guard selectors a signed Safe call may target.
    function _permitted() internal pure returns (bytes4[7] memory) {
        return [
            ISafeFirewallGuard.queueEscape.selector,
            ISafeFirewallGuard.cancelEscape.selector,
            ISafeFirewallGuard.queue.selector,
            ISafeFirewallGuard.execute.selector,
            ISafeFirewallGuard.cancel.selector,
            ISafeFirewallGuard.remove.selector,
            ISafeFirewallGuard.lowerCaps.selector
        ];
    }

    function _isPermitted(bytes4 sel) internal pure returns (bool) {
        bytes4[7] memory p = _permitted();
        for (uint256 i = 0; i < p.length; i++) {
            if (p[i] == sel) return true;
        }
        return false;
    }

    function _rejection(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ISafeFirewallGuard.GuardCallRejected.selector, selector);
    }

    // ---------------------------------------------------------------- I1.12 signed path

    function test_GuardCall_SignedHookSelectorsRevert() public {
        bytes[4] memory calls = [
            abi.encodeCall(
                ITransactionGuard.checkTransaction,
                (address(0), 0, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), "", address(0))
            ),
            abi.encodeCall(ITransactionGuard.checkAfterExecution, (bytes32(0), true)),
            abi.encodeCall(IModuleGuard.checkModuleTransaction, (address(0), 0, "", Enum.Operation.Call, address(0))),
            abi.encodeCall(IModuleGuard.checkAfterModuleExecution, (bytes32(0), true))
        ];
        for (uint256 i = 0; i < calls.length; i++) {
            _execSignedExpectRevert(address(guard), 0, calls[i], Enum.Operation.Call, _rejection(bytes4(calls[i])));
        }
    }

    function testFuzz_GuardCall_SignedAnySelectorReverts(bytes calldata data) public {
        vm.assume(data.length >= 4 && !_isPermitted(bytes4(data[:4])));
        _execSignedExpectRevert(address(guard), 0, data, Enum.Operation.Call, _rejection(bytes4(data[:4])));
    }

    function test_GuardCall_SignedEmptyCalldataReverts() public {
        _execSignedExpectRevert(address(guard), 0, "", Enum.Operation.Call, _rejection(bytes4(0)));
    }

    function test_GuardCall_SignedDelegatecallToGuardReverts() public {
        bytes memory data = abi.encodeCall(ITransactionGuard.checkAfterExecution, (bytes32(0), true));
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes memory expected = _rejection(bytes4(data)); // intended: the first 4 bytes are the selector
        _execSignedExpectRevert(address(guard), 0, data, Enum.Operation.DelegateCall, expected);
    }

    // ---------------------------------------------------------------- I4.19 the closed list

    /// @dev Every other guard function, including all hooks, the guardian's and the views, is rejected
    ///      when the Safe targets it. `POLICY` and `guardian` are no longer guard functions (lever 2,
    ///      ADR 0026) but stay listed: a selector the guard lacks must still be rejected at step 7.
    function test_GuardCall_NonPermittedGuardFunctionsRejected() public {
        bytes4[10] memory rejected = [
            ITransactionGuard.checkTransaction.selector,
            ITransactionGuard.checkAfterExecution.selector,
            IModuleGuard.checkModuleTransaction.selector,
            IModuleGuard.checkAfterModuleExecution.selector,
            SafeFirewallGuardHarness.POLICY.selector,
            ISafeFirewallGuard.markExpired.selector,
            SafeFirewallGuardHarness.guardian.selector,
            ISafeFirewallGuard.getItem.selector,
            ISafeFirewallGuard.SAFE.selector,
            IERC165.supportsInterface.selector
        ];
        for (uint256 i = 0; i < rejected.length; i++) {
            assertFalse(_isPermitted(rejected[i]), "a hook or non-Safe function is on the permitted list");
            _execSignedExpectRevert(
                address(guard),
                0,
                abi.encodePacked(rejected[i], bytes32(0)),
                Enum.Operation.Call,
                abi.encodeWithSelector(ISafeFirewallGuard.GuardCallRejected.selector, rejected[i])
            );
        }
    }

    /// @dev Permitted selectors pass step 7. Their own checks run next, so the revert, if any, is not
    ///      GuardCallRejected. `cancel` of an unknown id is used as the probe.
    function test_GuardCall_PermittedSelectorPassesStep7() public {
        _execSignedExpectRevert(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.cancel, (bytes32(uint256(1)))),
            Enum.Operation.Call,
            abi.encodeWithSelector(
                ISafeFirewallGuard.ItemNotQueued.selector, bytes32(uint256(1)), ISafeFirewallGuard.ItemStatus.NONE
            )
        );
    }

    /// @dev A12 (6.Q5): `remove` passes step 7; its own kind check runs next.
    function test_GuardCall_RemovePassesStep7() public {
        _execSignedExpectRevert(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.remove, (ISafeFirewallGuard.ItemKind.ESCAPE, bytes(""))),
            Enum.Operation.Call,
            abi.encodeWithSelector(ISafeFirewallGuard.KindNotRemovable.selector, ISafeFirewallGuard.ItemKind.ESCAPE)
        );
    }

    /// @dev O14: `lowerCaps` is on the closed list; its own length check runs next.
    function test_GuardCall_LowerCapsPassesStep7() public {
        _execSignedExpectRevert(
            address(guard),
            0,
            abi.encodeCall(ISafeFirewallGuard.lowerCaps, (new address[](0), new uint256[](0))),
            Enum.Operation.Call,
            abi.encodeWithSelector(ISafeFirewallGuard.ArrayLengthInvalid.selector, 0)
        );
    }

    /// @dev I5.3: `queue` passes step 7; its own delay-class check (I5.16, ADR 0026) runs next.
    function test_GuardCall_QueuePassesStep7() public {
        _execSignedExpectRevert(
            address(guard),
            0,
            abi.encodeCall(
                ISafeFirewallGuard.queue, (ISafeFirewallGuard.ItemKind.EXACT_CALL, _selfCallPayload(hex"01"))
            ),
            Enum.Operation.Call,
            abi.encodeWithSelector(
                ISafeFirewallGuard.CallNotTimelocked.selector, address(safe), uint8(0), bytes4(hex"01")
            )
        );
    }

    /// @dev On the module path, even permitted selectors are rejected (ADR 0014).
    function test_GuardCall_ModulePathRejectsPermittedSelectors() public {
        bytes4[7] memory p = _permitted();
        for (uint256 i = 0; i < p.length; i++) {
            vm.expectRevert(abi.encodeWithSelector(ISafeFirewallGuard.GuardCallRejected.selector, p[i]));
            module.exec(safe, address(guard), 0, abi.encodePacked(p[i], bytes32(0)), Enum.Operation.Call);
        }
    }

    // ---------------------------------------------------------------- I1.12 module path

    /// @dev The module pre-hook reverts before execution (ModuleManager.sol:107), so the revert
    ///      propagates through the module.
    function test_GuardCall_ModuleCallReverts() public {
        bytes memory data = abi.encodeCall(ITransactionGuard.checkAfterExecution, (bytes32(0), true));
        // forge-lint: disable-next-line(unsafe-typecast)
        vm.expectRevert(_rejection(bytes4(data))); // intended: the first 4 bytes are the selector
        module.exec(safe, address(guard), 0, data, Enum.Operation.Call);
    }
}

contract GuardCallUnitTest is GuardCallTest, LocalSafe {}

/// forge-config: default.fuzz.runs = 64
contract GuardCallForkTest is GuardCallTest, FeatureForkSafe {}
