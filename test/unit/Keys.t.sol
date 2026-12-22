// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {SelfCallTestBase} from "../base/SelfCallTestBase.sol";
import {LocalSafe} from "../base/LocalSafe.t.sol";
import {FeatureForkSafe} from "../base/ForkSafe.t.sol";

/// @notice A10 (ADR 0023 D6 amendment, 6.Q7): every key is `keccak256(abi.encode(family, fields...))`,
///         and keys of different families never collide.
abstract contract KeysTest is SelfCallTestBase {
    bytes4 internal constant SEL = bytes4(keccak256("pay(address,uint256)"));

    function _key(bytes32 id) internal view returns (bytes32) {
        return guard.getItem(id).key;
    }

    function _queueKind(ISafeFirewallGuard.ItemKind kind, bytes memory payload) internal returns (bytes32 id) {
        vm.recordLogs();
        assertTrue(
            _execSigned(
                address(guard), 0, abi.encodeCall(ISafeFirewallGuard.queue, (kind, payload)), Enum.Operation.Call
            )
        );
        id = _queuedId(vm.getRecordedLogs());
    }

    function test_Keys_EscapeAndGuardian() public {
        assertEq(_key(_queueEscape(address(0), bytes32(0))), keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.ESCAPE)));
        assertEq(_key(_queueGuardianChange(_eoa("g"))), keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.GUARDIAN)));
    }

    function test_Keys_ExactCallAndModule() public {
        bytes memory d = _changeThresholdData(1);
        assertEq(
            _key(_queueSelfCall(d)),
            keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.EXACT_CALL, address(safe), Enum.Operation.Call, d))
        );
        address m = _eoa("m");
        assertEq(
            _key(_queueSelfCall(_enableModuleData(m))), keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.MODULE, m))
        );
    }

    function test_Keys_EntryAndRecipient() public {
        address t = _eoa("t");
        assertEq(
            _key(_queueKind(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, _entryPayload(t, SEL, false, _noConstraints()))),
            keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.ALLOW_ENTRY, t, SEL))
        );
        assertEq(
            _key(_queueKind(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, abi.encode(t))),
            keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.VALUE_RECIPIENT, t))
        );
    }

    function test_Keys_AuthorityAndUpgrade() public {
        address a = _eoa("authority");
        assertEq(
            _key(_queueKind(ISafeFirewallGuard.ItemKind.AUTHORITY, abi.encode(a, uint256(0)))),
            keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.AUTHORITY, a))
        );
    }

    function test_Keys_SpenderAndCap() public {
        address t = _eoa("t");
        address s = _eoa("s");
        assertEq(
            _key(_queueKind(ISafeFirewallGuard.ItemKind.SPENDER, abi.encode(t, s))),
            keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.SPENDER, t, s))
        );
        assertEq(
            _key(_queueKind(ISafeFirewallGuard.ItemKind.CAP, abi.encode(t, uint256(1)))),
            keccak256(abi.encode(ISafeFirewallGuard.KeyFamily.CAP, t))
        );
    }

    /// @dev One address `x` is a pending module, a pending entry target and a pending recipient.
    ///      Removing it as a recipient advances only the recipient key: the other two items stay live.
    function test_Keys_RecipientRemovalLeavesOtherFamilies() public {
        address x = _eoa("x");
        bytes32 moduleItem = _queueSelfCall(_enableModuleData(x));
        bytes32 entryItem =
            _queueKind(ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, _entryPayload(x, SEL, false, _noConstraints()));
        bytes32 recipientItem = _queueKind(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, abi.encode(x));
        assertTrue(
            _execSigned(
                address(guard),
                0,
                abi.encodeCall(
                    ISafeFirewallGuard.remove, (ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, abi.encode(_one(x)))
                ),
                Enum.Operation.Call
            )
        );
        assertEq(guard.keyEpoch(_key(recipientItem)), 1, "recipient key advanced");
        assertEq(guard.keyEpoch(_key(moduleItem)), 0, "module key untouched");
        assertEq(guard.keyEpoch(_key(entryItem)), 0, "entry key untouched");
        vm.warp(block.timestamp + ESCAPE_DELAY);
        guard.exposedRequireExecutable(moduleItem);
        guard.exposedRequireExecutable(entryItem);
        vm.expectRevert(
            abi.encodeWithSelector(ISafeFirewallGuard.ItemSuperseded.selector, recipientItem, uint64(0), uint64(1))
        );
        guard.exposedRequireExecutable(recipientItem);
    }
}

contract KeysUnitTest is KeysTest, LocalSafe {}

contract KeysForkTest is KeysTest, FeatureForkSafe {}
