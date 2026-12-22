// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Safe} from "safe-smart-account/contracts/Safe.sol";
import {SafeMigration} from "safe-smart-account/contracts/libraries/SafeMigration.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {GuardPolicy} from "../../src/GuardPolicy.sol";
import {FirewallTestBase} from "../base/FirewallTestBase.sol";
import {UpgradeTestBase} from "../base/UpgradeTestBase.sol";
import {LocalSafe} from "../base/LocalSafe.t.sol";
import {FeatureForkSafe} from "../base/ForkSafe.t.sol";
import {BatchEncoding} from "../helpers/BatchEncoding.sol";
import {MigrationAlsoClearsModuleGuard, ImplV2} from "../mocks/UpgradeMocks.sol";

/// @notice Phase 8: the timelocked singleton-migration item (P8.10, P8.11; ADR 0015 and its
///         amendments). The migration contract is the real `SafeMigration`
///         (lib/safe-smart-account/contracts/libraries/SafeMigration.sol), deployed with a fresh
///         singleton as its target.
abstract contract MigrationTest is UpgradeTestBase {
    address internal newSingleton;
    SafeMigration internal migration;

    function setUp() public virtual override {
        super.setUp();
        newSingleton = address(new Safe());
        migration = new SafeMigration(newSingleton, newSingleton, infra.fallbackHandler);
    }

    function _migrateData() internal pure returns (bytes memory) {
        return abi.encodeCall(SafeMigration.migrateSingleton, ());
    }

    /// @dev The MIGRATION-class payload (8.Q2).
    function _migrationPayload(address target, bytes memory data, bytes32 targetHash, address s, bytes32 sHash)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(target, Enum.Operation.DelegateCall, data, targetHash, s, sHash);
    }

    function _boundPayload() internal view returns (bytes memory) {
        return _migrationPayload(
            address(migration), _migrateData(), address(migration).codehash, newSingleton, newSingleton.codehash
        );
    }

    function _queueMigration() internal returns (bytes32) {
        return _queueKind(ISafeFirewallGuard.ItemKind.EXACT_CALL, _boundPayload());
    }

    function _execMigration(address target, bytes memory data) internal returns (bool) {
        return _execSigned(target, 0, data, Enum.Operation.DelegateCall);
    }

    function _execMigrationExpectRevert(address target, bytes memory data, bytes memory err) internal {
        _execSignedExpectRevert(target, 0, data, Enum.Operation.DelegateCall, err);
    }

    function _singleton() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(safe), bytes32(0)))));
    }

    // ================================================================ P8.11 the item

    function test_Migration_SucceedsAfter72hWithBoundSingleton() public {
        bytes32 id = _queueMigration();
        assertEq(guard.getItem(id).eta, block.timestamp + ESCAPE_DELAY, "escape class, 72h");
        vm.warp(block.timestamp + ESCAPE_DELAY);
        assertTrue(_execMigration(address(migration), _migrateData()), "migrated");
        assertEq(_singleton(), newSingleton, "slot 0 is the bound singleton");
        assertEq(guard.expectedSingleton(), newSingleton, "the guard expects it");
        assertEq(uint8(guard.getItem(id).status), uint8(ISafeFirewallGuard.ItemStatus.EXECUTED), "consumed");
        // The next transaction passes step 8 against the new singleton.
        bytes32 next = _queueAuthority(address(authority), 0);
        assertTrue(next != bytes32(0), "the Safe still transacts under the guard");
    }

    function test_Migration_BeforeDelayReverts() public {
        bytes32 id = _queueMigration();
        uint64 eta = guard.getItem(id).eta;
        vm.warp(eta - 1);
        _execMigrationExpectRevert(
            address(migration), _migrateData(), abi.encodeWithSelector(ISafeFirewallGuard.NotMatured.selector, id, eta)
        );
    }

    function test_Migration_UnboundMigrationContractReverts() public {
        _queueMigration();
        vm.warp(block.timestamp + ESCAPE_DELAY);
        SafeMigration other = new SafeMigration(newSingleton, newSingleton, infra.fallbackHandler);
        _execMigrationExpectRevert(
            address(other),
            _migrateData(),
            abi.encodeWithSelector(ISafeFirewallGuard.DelegateCallNotAllowed.selector, address(other))
        );
    }

    function test_Migration_MigrationContractCodehashChangedReverts() public {
        bytes32 bound = address(migration).codehash;
        _queueMigration();
        vm.warp(block.timestamp + ESCAPE_DELAY);
        address otherSingleton = address(new Safe());
        SafeMigration other = new SafeMigration(otherSingleton, otherSingleton, infra.fallbackHandler);
        vm.etch(address(migration), address(other).code); // other immutables, so another codehash
        _execMigrationExpectRevert(
            address(migration),
            _migrateData(),
            abi.encodeWithSelector(
                ISafeFirewallGuard.BoundCodeMismatch.selector, address(migration), bound, address(other).codehash
            )
        );
    }

    function test_Migration_CalldataMismatchReverts() public {
        _queueMigration();
        vm.warp(block.timestamp + ESCAPE_DELAY);
        _execMigrationExpectRevert(
            address(migration),
            abi.encodeCall(SafeMigration.migrateWithFallbackHandler, ()),
            abi.encodeWithSelector(ISafeFirewallGuard.DelegateCallNotAllowed.selector, address(migration))
        );
    }

    /// @dev The migration contract writes another singleton than the one bound in the item.
    function test_Migration_ResultingSingletonMismatchReverts() public {
        address bound = address(new Safe());
        _queueKind(
            ISafeFirewallGuard.ItemKind.EXACT_CALL,
            _migrationPayload(address(migration), _migrateData(), address(migration).codehash, bound, bound.codehash)
        );
        vm.warp(block.timestamp + ESCAPE_DELAY);
        _execMigrationExpectRevert(
            address(migration),
            _migrateData(),
            abi.encodeWithSelector(
                ISafeFirewallGuard.ProtectedStateChanged.selector,
                ISafeFirewallGuard.ProtectedField.SINGLETON,
                _b32(bound),
                _b32(newSingleton)
            )
        );
    }

    function test_Migration_SingletonCodehashChangedReverts() public {
        bytes32 bound = newSingleton.codehash;
        _queueMigration();
        vm.warp(block.timestamp + ESCAPE_DELAY);
        address v2 = address(new ImplV2());
        vm.etch(newSingleton, v2.code);
        _execMigrationExpectRevert(
            address(migration),
            _migrateData(),
            abi.encodeWithSelector(ISafeFirewallGuard.BoundCodeMismatch.selector, newSingleton, bound, v2.codehash)
        );
    }

    function test_Migration_RevertsIfGuardSlotsChanged() public {
        MigrationAlsoClearsModuleGuard bad = new MigrationAlsoClearsModuleGuard(newSingleton);
        _queueKind(
            ISafeFirewallGuard.ItemKind.EXACT_CALL,
            _migrationPayload(address(bad), _migrateData(), address(bad).codehash, newSingleton, newSingleton.codehash)
        );
        vm.warp(block.timestamp + ESCAPE_DELAY);
        _execMigrationExpectRevert(
            address(bad),
            _migrateData(),
            abi.encodeWithSelector(
                ISafeFirewallGuard.ProtectedStateChanged.selector,
                ISafeFirewallGuard.ProtectedField.MODULE_GUARD,
                _b32(address(guard)),
                bytes32(0)
            )
        );
    }

    /// @dev Both guard slots must point at this guard (ADR 0015). A Safe whose module guard isn't
    ///      this guard is simulated with `vm.store`.
    function test_Migration_RevertsIfModuleGuardNotThisGuard() public {
        _queueMigration();
        vm.warp(block.timestamp + ESCAPE_DELAY);
        vm.store(address(safe), MODULE_GUARD_STORAGE_SLOT, bytes32(0));
        _execMigrationExpectRevert(
            address(migration),
            _migrateData(),
            abi.encodeWithSelector(
                ISafeFirewallGuard.ProtectedStateChanged.selector,
                ISafeFirewallGuard.ProtectedField.MODULE_GUARD,
                _b32(address(guard)),
                bytes32(0)
            )
        );
    }

    function test_Migration_WithFallbackHandlerSelectorReverts() public {
        bytes memory data = abi.encodeCall(SafeMigration.migrateWithFallbackHandler, ());
        _queueKindExpectRevert(
            ISafeFirewallGuard.ItemKind.EXACT_CALL,
            _migrationPayload(
                address(migration), data, address(migration).codehash, newSingleton, newSingleton.codehash
            ),
            abi.encodeWithSelector(
                    ISafeFirewallGuard.CallNotTimelocked.selector,
                    address(migration),
                    uint8(Enum.Operation.DelegateCall),
                    SafeMigration.migrateWithFallbackHandler.selector
                )
        );
    }

    /// @dev MultiSendCallOnly runs only Calls, and the decoder rejects a DelegateCall entry first.
    function test_Migration_InsideBatchReverts() public {
        _queueMigration();
        vm.warp(block.timestamp + ESCAPE_DELAY);
        bytes memory entry =
            abi.encodePacked(uint8(1), address(migration), uint256(0), _migrateData().length, _migrateData());
        _execSignedExpectRevert(
            infra.multiSendCallOnly,
            0,
            BatchEncoding.wrap(entry),
            Enum.Operation.DelegateCall,
            abi.encodeWithSelector(ISafeFirewallGuard.InnerOperationNotAllowed.selector, 0, uint8(1))
        );
    }

    function test_Migration_ModulePathRejected() public {
        _queueMigration();
        vm.warp(block.timestamp + ESCAPE_DELAY);
        vm.expectRevert(
            abi.encodeWithSelector(ISafeFirewallGuard.ModuleDelegateCallNotAllowed.selector, address(migration))
        );
        module.exec(safe, address(migration), 0, _migrateData(), Enum.Operation.DelegateCall);
    }

    // ================================================================ P8.13 bound code at queue

    function test_Migration_QueueWithUndeployedContractRejected() public {
        address none = _eoa("no-migration");
        bytes32 h = keccak256("x");
        _queueKindExpectRevert(
            ISafeFirewallGuard.ItemKind.EXACT_CALL,
            _migrationPayload(none, _migrateData(), h, newSingleton, newSingleton.codehash),
            abi.encodeWithSelector(ISafeFirewallGuard.BoundCodeMismatch.selector, none, h, none.codehash)
        );
    }

    function test_Migration_QueueWithUndeployedSingletonRejected() public {
        address none = _eoa("no-singleton");
        bytes32 h = keccak256("x");
        _queueKindExpectRevert(
            ISafeFirewallGuard.ItemKind.EXACT_CALL,
            _migrationPayload(address(migration), _migrateData(), address(migration).codehash, none, h),
            abi.encodeWithSelector(ISafeFirewallGuard.BoundCodeMismatch.selector, none, h, none.codehash)
        );
    }

    // ================================================================ P8.9 canonical payload

    function testFuzz_MigrationPayload_NonCanonicalRejected(uint256 position, uint8 value) public view {
        bytes memory p = _boundPayload();
        position = bound(position, 0, p.length - 1);
        p[position] = bytes1(uint8(p[position]) ^ value);
        try policy.decodeExactCall(p, address(safe)) returns (
            GuardPolicy.ExactCallClass cls, bytes32, bytes4, bytes32[5] memory words
        ) {
            if (cls != GuardPolicy.ExactCallClass.MIGRATION) return;
            (address t, Enum.Operation op, bytes memory d, bytes32 h, address s, bytes32 sh) =
                abi.decode(p, (address, Enum.Operation, bytes, bytes32, address, bytes32));
            assertEq(keccak256(p), keccak256(abi.encode(t, op, d, h, s, sh)), "accepted payload is not canonical");
            assertEq(words[0], keccak256(abi.encode(t, op, d)), "call hash");
        } catch {}
    }

    // ================================================================ P8.10 _expectedSingleton

    /// @dev Config, self-call, upgrade, guardian and failed-migration paths leave the guard's
    ///      slot 0 (`_expectedSingleton`, `forge inspect`) unchanged; only the executed item writes it.
    function test_ExpectedSingleton_OnlyExecutedMigrationItemWrites() public {
        bytes32 before = vm.load(address(guard), bytes32(0));
        _register(address(authority), 0);
        bytes memory up = _upgradeToData(impl2);
        _queueUpgrade(up, impl2);
        bytes32 migrationId = _queueMigration();
        _queueAndMature(_changeThresholdData(1));
        assertTrue(_execSelf(_changeThresholdData(1)), "self-call");
        vm.warp(block.timestamp + UPGRADE_MIN_DELAY);
        assertTrue(_execUpgrade(up), "upgrade");
        assertTrue(_deregister(address(authority)), "remove");
        _execMigrationExpectRevert(
            address(migration),
            abi.encodeCall(SafeMigration.migrateWithFallbackHandler, ()),
            abi.encodeWithSelector(ISafeFirewallGuard.DelegateCallNotAllowed.selector, address(migration))
        );
        assertEq(vm.load(address(guard), bytes32(0)), before, "nothing else wrote it");
        assertTrue(_execMigration(address(migration), _migrateData()), "migrate");
        assertEq(vm.load(address(guard), bytes32(0)), _b32(newSingleton), "the executed item wrote it");
        assertEq(uint8(guard.getItem(migrationId).status), uint8(ISafeFirewallGuard.ItemStatus.EXECUTED));
    }
}

contract MigrationUnitTest is MigrationTest, LocalSafe {
    function setUp() public override(MigrationTest, FirewallTestBase) {
        MigrationTest.setUp();
    }
}

/// forge-config: default.fuzz.runs = 64
contract MigrationForkTest is MigrationTest, FeatureForkSafe {
    function setUp() public override(MigrationTest, FirewallTestBase) {
        MigrationTest.setUp();
    }
}
