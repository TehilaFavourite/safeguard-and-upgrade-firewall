// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ISafe} from "safe-smart-account/contracts/interfaces/ISafe.sol";
import {IModuleManager} from "safe-smart-account/contracts/interfaces/IModuleManager.sol";
import {IGuardManager} from "safe-smart-account/contracts/interfaces/IGuardManager.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";
import {SafeProxyFactory} from "safe-smart-account/contracts/proxies/SafeProxyFactory.sol";

import {ISafeFirewallGuard} from "../../src/interfaces/ISafeFirewallGuard.sol";
import {GuardPolicy} from "../../src/GuardPolicy.sol";
import {SafeFirewallGuardHarness} from "../harness/SafeFirewallGuardHarness.sol";
import {TestModule} from "../mocks/TestModule.sol";

/// @notice Shared setup for every feature test. Concrete Safe sources come from `_deploySafe()`,
///         implemented by `LocalSafe` (local 0.8.28 build) and `ForkSafe` (mainnet v1.5.0) (ADR 0013).
abstract contract FirewallTestBase is Test {
    // keccak256("guard_manager.guard.address"), lib/safe-smart-account/contracts/base/GuardManager.sol:66
    bytes32 internal constant GUARD_STORAGE_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    // keccak256("module_manager.module_guard.address"), lib/safe-smart-account/contracts/base/ModuleManager.sol:65
    bytes32 internal constant MODULE_GUARD_STORAGE_SLOT =
        0xb104e0b93118902c651344349b610029d694cfdec91c589c91ebafbcd0289947;

    uint256 internal constant OWNER_COUNT = 3;
    uint256 internal constant THRESHOLD = 2;
    uint256 internal constant SAFE_SALT_NONCE = 1;
    uint256 internal constant SAFE_STARTING_BALANCE = 10 ether;
    /// @dev Non-zero `safeTxGas` makes `execTransaction` return false instead of reverting when the
    ///      inner call fails (lib/safe-smart-account/contracts/Safe.sol:184).
    uint256 internal constant NON_ZERO_SAFE_TX_GAS = 100_000;

    // SENTINEL_MODULES, lib/safe-smart-account/contracts/base/ModuleManager.sol:62
    address internal constant SENTINEL_MODULES = address(0x1);
    /// @dev Page size large enough to read every module any test creates.
    uint256 internal constant MODULE_READ_PAGE = 64;
    uint256 internal constant ESCAPE_DELAY = 72 hours; // ADR 0011
    uint256 internal constant CONFIG_DELAY = 48 hours; // ADR 0011
    uint256 internal constant GUARDIAN_DELAY = 48 hours; // ADR 0011
    uint256 internal constant EXPIRY_WINDOW = 14 days; // ADR 0011

    struct SafeInfra {
        address singleton;
        address proxyFactory;
        address fallbackHandler;
        address multiSendCallOnly;
        address multiSend;
        address permit2;
    }

    /// @notice Every `execTransaction` parameter except signatures, for tests that set refund fields.
    struct SafeTx {
        address to;
        uint256 value;
        bytes data;
        Enum.Operation operation;
        uint256 safeTxGas;
        uint256 baseGas;
        uint256 gasPrice;
        address gasToken;
        address payable refundReceiver;
    }

    SafeInfra internal infra;
    ISafe internal safe;
    address[] internal owners;
    mapping(address owner => uint256 key) internal ownerKey;
    TestModule internal module;
    SafeFirewallGuardHarness internal guard;
    /// @dev The shared, stateless policy contract (ADR 0026). One per chain in production; one per
    ///      test here, deployed before any guard.
    GuardPolicy internal policy;
    /// @dev Cancel-only guardian (ADR 0008). Set before the guard is built, so `_config()` can stay `view`.
    address internal guardianAddr;

    /// @notice Supplies the Safe singleton, proxy factory and canonical addresses for this variant.
    ///         Returns a zero struct when the variant is skipped.
    function _deploySafe() internal virtual returns (SafeInfra memory);

    function setUp() public virtual {
        infra = _deploySafe();
        if (infra.singleton == address(0)) return; // variant skipped

        guardianAddr = _eoa("guardian");
        policy = new GuardPolicy();
        _createOwners();
        safe = _createSafe();
        vm.deal(address(safe), SAFE_STARTING_BALANCE);

        module = new TestModule();
        _execSigned(
            address(safe), 0, abi.encodeCall(IModuleManager.enableModule, (address(module))), Enum.Operation.Call
        );

        _beforeGuardInstall();
        guard = _newGuard(_config());
        _installGuard(address(guard));
    }

    /// @notice Which guard contract the test installs. Test-only subclasses that disable one seam
    ///         override this (ADR 0020).
    function _newGuard(ISafeFirewallGuard.FirewallConfig memory config)
        internal
        virtual
        returns (SafeFirewallGuardHarness)
    {
        return new SafeFirewallGuardHarness(config);
    }

    /// @notice Runs before the guard is installed, while Safe state can still change freely.
    function _beforeGuardInstall() internal virtual {}

    // ---------------------------------------------------------------- setup helpers

    function _config() internal view returns (ISafeFirewallGuard.FirewallConfig memory) {
        return ISafeFirewallGuard.FirewallConfig({
            safe: address(safe),
            singleton: infra.singleton,
            multiSendCallOnly: infra.multiSendCallOnly,
            permit2: infra.permit2,
            guardian: guardianAddr,
            policy: address(policy)
        });
    }

    function _createOwners() private {
        for (uint256 i = 0; i < OWNER_COUNT; i++) {
            (address owner, uint256 key) = makeAddrAndKey(string.concat("owner", vm.toString(i)));
            owners.push(owner);
            ownerKey[owner] = key;
        }
        // Safe requires signatures ordered by ascending owner address (Safe.sol:338).
        for (uint256 i = 1; i < owners.length; i++) {
            for (uint256 j = i; j > 0 && owners[j - 1] > owners[j]; j--) {
                (owners[j - 1], owners[j]) = (owners[j], owners[j - 1]);
            }
        }
    }

    function _createSafe() private returns (ISafe) {
        bytes memory initializer = abi.encodeCall(
            ISafe.setup, (owners, THRESHOLD, address(0), "", infra.fallbackHandler, address(0), 0, payable(address(0)))
        );
        return ISafe(
            payable(address(
                    SafeProxyFactory(infra.proxyFactory)
                        .createProxyWithNonce(infra.singleton, initializer, SAFE_SALT_NONCE)
                ))
        );
    }

    /// @dev Install order with no guard active yet: module guard first, then transaction guard, so
    ///      neither transaction is checked by the guard being installed.
    function _installGuard(address g) internal {
        _execSigned(address(safe), 0, abi.encodeCall(IModuleManager.setModuleGuard, (g)), Enum.Operation.Call);
        _execSigned(address(safe), 0, abi.encodeCall(IGuardManager.setGuard, (g)), Enum.Operation.Call);
    }

    // ---------------------------------------------------------------- signing and execution

    function _sign(bytes32 txHash) internal view returns (bytes memory signatures) {
        for (uint256 i = 0; i < THRESHOLD; i++) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerKey[owners[i]], txHash);
            signatures = abi.encodePacked(signatures, r, s, v);
        }
    }

    function _txHash(address to, uint256 value, bytes memory data, Enum.Operation op, uint256 safeTxGas, uint256 nonce)
        internal
        view
        returns (bytes32)
    {
        return safe.getTransactionHash(to, value, data, op, safeTxGas, 0, 0, address(0), address(0), nonce);
    }

    /// @notice Calldata for `safe.execTransaction`, signed for `nonce`. Used for nested or batched
    ///         execution from helper contracts.
    function _signedExecCalldata(
        address to,
        uint256 value,
        bytes memory data,
        Enum.Operation op,
        uint256 safeTxGas,
        uint256 nonce
    ) internal view returns (bytes memory) {
        bytes memory sigs = _sign(_txHash(to, value, data, op, safeTxGas, nonce));
        return abi.encodeCall(
            ISafe.execTransaction, (to, value, data, op, safeTxGas, 0, 0, address(0), payable(address(0)), sigs)
        );
    }

    function _execSigned(address to, uint256 value, bytes memory data, Enum.Operation op) internal returns (bool) {
        return _execSignedWithGas(to, value, data, op, 0);
    }

    function _execSignedWithGas(address to, uint256 value, bytes memory data, Enum.Operation op, uint256 safeTxGas)
        internal
        returns (bool)
    {
        bytes memory sigs = _sign(_txHash(to, value, data, op, safeTxGas, safe.nonce()));
        return safe.execTransaction(to, value, data, op, safeTxGas, 0, 0, address(0), payable(address(0)), sigs);
    }

    /// @dev Signs first, then arms `expectRevert`, so the expectation applies to `execTransaction`
    ///      itself and not to the `nonce()` / `getTransactionHash()` calls made while signing.
    function _execSignedExpectRevert(
        address to,
        uint256 value,
        bytes memory data,
        Enum.Operation op,
        bytes memory revertData
    ) internal {
        bytes memory sigs = _sign(_txHash(to, value, data, op, 0, safe.nonce()));
        vm.expectRevert(revertData);
        safe.execTransaction(to, value, data, op, 0, 0, 0, address(0), payable(address(0)), sigs);
    }

    function _safeTx(address to, uint256 value, bytes memory data, Enum.Operation op)
        internal
        pure
        returns (SafeTx memory t)
    {
        t.to = to;
        t.value = value;
        t.data = data;
        t.operation = op;
    }

    function _signTx(SafeTx memory t) internal view returns (bytes memory) {
        return _sign(
            safe.getTransactionHash(
                t.to,
                t.value,
                t.data,
                t.operation,
                t.safeTxGas,
                t.baseGas,
                t.gasPrice,
                t.gasToken,
                t.refundReceiver,
                safe.nonce()
            )
        );
    }

    function _execTx(SafeTx memory t) internal returns (bool) {
        bytes memory sigs = _signTx(t);
        return safe.execTransaction(
            t.to, t.value, t.data, t.operation, t.safeTxGas, t.baseGas, t.gasPrice, t.gasToken, t.refundReceiver, sigs
        );
    }

    /// @dev Same signing-before-expectRevert rule as `_execSignedExpectRevert`.
    function _execTxExpectRevert(SafeTx memory t, bytes memory revertData) internal {
        bytes memory sigs = _signTx(t);
        vm.expectRevert(revertData);
        safe.execTransaction(
            t.to, t.value, t.data, t.operation, t.safeTxGas, t.baseGas, t.gasPrice, t.gasToken, t.refundReceiver, sigs
        );
    }

    /// @dev Asserts the transaction reverts with EMPTY revert data. Checked explicitly instead of with
    ///      `vm.expectRevert("")`: forge 1.5.1 panics, rather than failing the test, when the actual
    ///      revert data is non-empty.
    function _execTxExpectEmptyRevert(SafeTx memory t, string memory reason) internal {
        bytes memory sigs = _signTx(t);
        (bool ok, bytes memory ret) = address(safe)
            .call(
                abi.encodeCall(
                    ISafe.execTransaction,
                    (
                        t.to,
                        t.value,
                        t.data,
                        t.operation,
                        t.safeTxGas,
                        t.baseGas,
                        t.gasPrice,
                        t.gasToken,
                        t.refundReceiver,
                        sigs
                    )
                )
            );
        assertFalse(ok, string.concat(reason, ": did not revert"));
        assertEq(ret, "", string.concat(reason, ": revert data not empty"));
    }

    /// @dev An address with no code, for EOA fixtures. Labels are namespaced, and code is checked
    ///      because well-known test addresses can have code on a mainnet fork. For example,
    ///      makeAddr("alice") carries an EIP-7702 delegation that forwards ETH, found in Phase 3.
    function _eoa(string memory label) internal returns (address a) {
        a = makeAddr(string.concat("safe-firewall.", label));
        require(a.code.length == 0, string.concat("fixture address has code: ", label));
    }

    function _readSlotAddress(bytes32 slot) internal view returns (address) {
        return abi.decode(safe.getStorageAt(uint256(slot), 1), (address));
    }

    // ---------------------------------------------------------------- timelock items (ADR 0023)

    /// @dev The id of the single `Queued` event in `logs`.
    function _queuedId(Vm.Log[] memory logs) internal view returns (bytes32 id) {
        uint256 found;
        for (uint256 i = 0; i < logs.length; i++) {
            if (
                logs[i].emitter == address(guard) && logs[i].topics.length > 0
                    && logs[i].topics[0] == ISafeFirewallGuard.Queued.selector
            ) {
                id = logs[i].topics[1];
                found++;
            }
        }
        require(found == 1, "expected exactly one Queued event");
    }

    // ---------------------------------------------------------------- allowlist config (ADR 0025)

    function _entryPayload(
        address target,
        bytes4 selector,
        bool allowValue,
        ISafeFirewallGuard.Constraint[] memory constraints
    ) internal pure returns (bytes memory) {
        return abi.encode(target, selector, allowValue, constraints);
    }

    function _noConstraints() internal pure returns (ISafeFirewallGuard.Constraint[] memory) {
        return new ISafeFirewallGuard.Constraint[](0);
    }

    /// @dev Queues every item through the real signed path, waits the 48h config delay once, then
    ///      executes each (I1.11 flip: fixtures go through the timelock, never a harness shortcut).
    function _applyConfig(ISafeFirewallGuard.ItemKind[] memory kinds, bytes[] memory payloads) internal {
        bytes32[] memory ids = new bytes32[](kinds.length);
        for (uint256 i = 0; i < kinds.length; i++) {
            vm.recordLogs();
            assertTrue(
                _execSigned(
                    address(guard),
                    0,
                    abi.encodeCall(ISafeFirewallGuard.queue, (kinds[i], payloads[i])),
                    Enum.Operation.Call
                ),
                "config queue failed"
            );
            ids[i] = _queuedId(vm.getRecordedLogs());
        }
        vm.warp(block.timestamp + CONFIG_DELAY);
        for (uint256 i = 0; i < ids.length; i++) {
            assertTrue(
                _execSigned(
                    address(guard), 0, abi.encodeCall(ISafeFirewallGuard.execute, (ids[i])), Enum.Operation.Call
                ),
                "config execute failed"
            );
        }
    }

    struct ConfigItem {
        ISafeFirewallGuard.ItemKind kind;
        bytes payload;
    }

    function _recipientItem(address target) internal pure returns (ConfigItem memory) {
        return ConfigItem(ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT, abi.encode(target));
    }

    function _entryItem(address target, bytes4 selector, bool allowValue) internal pure returns (ConfigItem memory) {
        return ConfigItem(
            ISafeFirewallGuard.ItemKind.ALLOW_ENTRY, _entryPayload(target, selector, allowValue, _noConstraints())
        );
    }

    /// @dev ADR 0012 amendment: `token == address(0)` is ETH.
    function _capItem(address token, uint256 cap) internal pure returns (ConfigItem memory) {
        return ConfigItem(ISafeFirewallGuard.ItemKind.CAP, abi.encode(token, cap));
    }

    function _spenderItem(address token, address spender) internal pure returns (ConfigItem memory) {
        return ConfigItem(ISafeFirewallGuard.ItemKind.SPENDER, abi.encode(token, spender));
    }

    /// @dev Sets one cap through the real timelock, then waits a full refill period: a first cap
    ///      starts with an empty bucket (ADR 0012 amendment).
    function _setCap(address token, uint256 cap) internal {
        ConfigItem[] memory items = new ConfigItem[](1);
        items[0] = _capItem(token, cap);
        _apply(items);
        vm.warp(block.timestamp + 1 days);
    }

    /// @dev An ETH cap well above any test transfer, through the real timelock (Phase 7 fixture).
    function _capEth() internal {
        _setCap(address(0), 100 ether);
    }

    /// @dev Applies `items` with one 48h wait (fixtures for suites that make ordinary calls).
    function _apply(ConfigItem[] memory items) internal {
        ISafeFirewallGuard.ItemKind[] memory kinds = new ISafeFirewallGuard.ItemKind[](items.length);
        bytes[] memory payloads = new bytes[](items.length);
        for (uint256 i = 0; i < items.length; i++) {
            kinds[i] = items[i].kind;
            payloads[i] = items[i].payload;
        }
        _applyConfig(kinds, payloads);
    }

    function _allowRecipient(address target) internal {
        _allowRecipients(_one(target));
    }

    function _allowRecipients(address[] memory targets) internal {
        ISafeFirewallGuard.ItemKind[] memory kinds = new ISafeFirewallGuard.ItemKind[](targets.length);
        bytes[] memory payloads = new bytes[](targets.length);
        for (uint256 i = 0; i < targets.length; i++) {
            kinds[i] = ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT;
            payloads[i] = abi.encode(targets[i]);
        }
        _applyConfig(kinds, payloads);
    }

    function _allowEntry(address target, bytes4 selector, bool allowValue) internal {
        _allowEntry(target, selector, allowValue, _noConstraints());
    }

    function _allowEntry(
        address target,
        bytes4 selector,
        bool allowValue,
        ISafeFirewallGuard.Constraint[] memory constraints
    ) internal {
        ISafeFirewallGuard.ItemKind[] memory kinds = new ISafeFirewallGuard.ItemKind[](1);
        bytes[] memory payloads = new bytes[](1);
        kinds[0] = ISafeFirewallGuard.ItemKind.ALLOW_ENTRY;
        payloads[0] = _entryPayload(target, selector, allowValue, constraints);
        _applyConfig(kinds, payloads);
    }

    function _two(ConfigItem memory a, ConfigItem memory b) internal pure returns (ConfigItem[] memory items) {
        items = new ConfigItem[](2);
        items[0] = a;
        items[1] = b;
    }

    function _one(address a) internal pure returns (address[] memory list) {
        list = new address[](1);
        list[0] = a;
    }

    // ---------------------------------------------------------------- exact-call items (ADR 0026, G.Q1)

    /// @dev The canonical EXACT_CALL payload for a Safe self-call: `abi.encode(SAFE, Call, data)`.
    function _selfCallPayload(bytes memory data) internal view returns (bytes memory) {
        return abi.encode(address(safe), Enum.Operation.Call, data);
    }

    /// @dev The call hash of a Safe self-call. It is also the item's payload hash.
    function _selfCallHash(bytes memory data) internal view returns (bytes32) {
        return keccak256(_selfCallPayload(data));
    }

    // ---------------------------------------------------------------- protected-state encodings (ADR 0020)

    function _b32(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    function _modules() internal view returns (address[] memory list) {
        (list,) = safe.getModulesPaginated(SENTINEL_MODULES, MODULE_READ_PAGE);
    }

    function _hashList(address[] memory list) internal pure returns (bytes32) {
        return keccak256(abi.encode(list));
    }

    function _changed(ISafeFirewallGuard.ProtectedField field, bytes32 beforeValue, bytes32 afterValue)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSelector(ISafeFirewallGuard.ProtectedStateChanged.selector, field, beforeValue, afterValue);
    }
}
