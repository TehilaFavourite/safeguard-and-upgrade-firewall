// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Enum} from "./interfaces/Enum.sol";
import {ISafe} from "./interfaces/ISafe.sol";
import {ISafeFirewallGuard} from "./interfaces/ISafeFirewallGuard.sol";
import {MultiSendDecoder} from "./libraries/MultiSendDecoder.sol";
import {MemoryReader} from "./libraries/MemoryReader.sol";
import {ItemKeys} from "./libraries/ItemKeys.sol";
import {ConfigWords} from "./libraries/ConfigWords.sol";
import {TokenSelectors} from "./libraries/TokenSelectors.sol";
import {UpgradeSelectors} from "./libraries/UpgradeSelectors.sol";

/// @title GuardPolicy
/// @notice Stateless computation for SafeFirewallGuard (ADR 0026). One shared deployment per chain.
/// @dev Every external function is `pure`. The opcode gate requires zero CALL, DELEGATECALL,
///      CALLCODE, STATICCALL, SLOAD, SSTORE, TLOAD, TSTORE, CREATE, CREATE2 and SELFDESTRUCT
///      (`script/check-guard-opcodes.sh`). The guard reaches it only by STATICCALL, at an address
///      whose codehash its constructor checks against `type(GuardPolicy).runtimeCode`. So this
///      contract must never have immutables or a constructor that changes its code. It never runs
///      on the R1 escape or R2 cancellation path. Reverts use the guard's own errors, which bubble
///      up through the guard unchanged.
contract GuardPolicy {
    /// @notice How the guard treats a call with a recognised token selector (ADR 0004 amendment).
    enum TokenAction {
        NONE, // not a token selector: the allowlist decides
        REVOCATION, // exact revocation: passes, not counted
        TRANSFER, // transfer / transferFrom: ALLOW_ENTRY, then counted
        APPROVAL, // approve / increaseAllowance: SPENDER item, then counted
        APPROVAL_ONE // approve(spender, 1): no SPENDER check, counts 1
    }

    /// @notice The class of an EXACT_CALL item (ADR 0006 and 0015 Phase 8 amendments, 8.Q2).
    enum ExactCallClass {
        SELF_CALL, // target == SAFE, Call: payload (target, op, data)
        UPGRADE, // a T selector on another target, Call: payload (target, op, data, implCodehash)
        MIGRATION // migrateSingleton(), DelegateCall: payload (target, op, data, migCodehash, singleton, singletonCodehash)
    }

    uint256 private constant SELECTOR_SIZE = 4;
    uint256 private constant ABI_WORD = 32;
    uint256 private constant ADDRESS_BITS = 160;
    /// @dev EXACT_CALL head: target, operation, data offset, data length.
    uint256 private constant HEAD_WORDS = 4;
    /// @dev EXACT_CALL head words before `data`, per class (8.Q2): target, operation, data offset,
    ///      then the bindings.
    uint256 private constant SELF_CALL_HEAD = 3;
    uint256 private constant UPGRADE_HEAD = 4;
    uint256 private constant MIGRATION_HEAD = 6;
    /// @dev `migrateSingleton()`, lib/safe-smart-account/contracts/libraries/SafeMigration.sol:71.
    bytes4 private constant MIGRATE_SINGLETON = 0xf6682ab0;
    /// @dev 8.Q5: a longer withdrawal period reverts `PeriodTooLarge`.
    uint256 private constant MAX_PERIOD = 365 days;
    /// @dev ALLOW_ENTRY head: target, selector, allowValue, array offset, array length.
    uint256 private constant ENTRY_HEAD_WORDS = 5;
    /// @dev A bytes4 word's value bits: shifting them out leaves the padding, which must be zero.
    uint256 private constant SELECTOR_BITS = 32;
    // SENTINEL_MODULES, lib/safe-smart-account/contracts/base/ModuleManager.sol:62
    address private constant SENTINEL_MODULES = address(0x1);

    /// @dev Selector + two ABI words; `transferFrom` has three.
    uint256 private constant TWO_ARG_CALLDATA = 68;
    uint256 private constant THREE_ARG_CALLDATA = 100;

    // ---------------------------------------------------------------- batches (ADR 0003)

    /// @notice Strict MultiSend decoding (`MultiSendDecoder.decode`). Entry offsets are relative
    ///         to `data`, so they stay valid against the caller's copy.
    function decodeBatch(bytes memory data, address safe) external pure returns (MultiSendDecoder.Entry[] memory) {
        return MultiSendDecoder.decode(data, safe);
    }

    // ---------------------------------------------------------------- self-calls (ADR 0024)

    /// @notice Execution-time classification of a self-call with at least 4 bytes of calldata.
    /// @return isDisable True for `disableModule`, whose canonical encoding (5.10) is checked here.
    /// @return mask For a timelocked selector, the fields it may change (5.2); zero for `disableModule`.
    /// @return prev For `disableModule`: the `prev` argument.
    /// @return module For `disableModule`: the module being removed.
    /// @dev Reverts `SelfCallNotAllowed(selector)` for every other selector (I5.8, I5.9).
    function classifySelfCall(bytes memory data)
        external
        pure
        returns (bool isDisable, uint256 mask, address prev, address module)
    {
        bytes4 selector = _selectorOf(data);
        if (selector == ISafe.disableModule.selector) {
            _requireCanonical(data, selector);
            return (true, 0, _addressWord(data, 0), _addressWord(data, 1));
        }
        mask = _maskOf(selector);
        if (mask == 0) revert ISafeFirewallGuard.SelfCallNotAllowed(selector);
    }

    // ---------------------------------------------------------------- queue payloads (ADR 0026, S.Q1)

    /// @notice GUARDIAN_CHANGE payload: exactly `abi.encode(address newGuardian)`, with a clean
    ///         address word. Reverts `PayloadNotCanonical(GUARDIAN_CHANGE, length)` otherwise.
    function decodeGuardianChange(bytes memory payload) external pure returns (address newGuardian) {
        return _addressPayload(ISafeFirewallGuard.ItemKind.GUARDIAN_CHANGE, payload);
    }

    /// @notice EXACT_CALL payloads, one canonical shape per class (G.Q1, 8.Q2):
    ///         - SELF_CALL: `abi.encode(SAFE, Call, data)` to one of the six timelocked Safe
    ///           functions, with canonical Safe calldata (I5.16). Unchanged since Phase 5.
    ///         - UPGRADE: `abi.encode(target, Call, data, bytes32 implCodehash)` with a T selector
    ///           on a target other than SAFE, canonical for its selector (`UpgradeSelectors.shape`).
    ///           `implCodehash` is 0 exactly when the selector has no implementation argument.
    ///         - MIGRATION: `abi.encode(target, DelegateCall, migrateSingleton(), bytes32
    ///           migrationCodehash, address singleton, bytes32 singletonCodehash)`.
    ///         Canonical for every class: a clean target word, `operation <= 1`, the `data` offset
    ///         is the head size for the class, the length matches `data` padded to a word, and the
    ///         padding is zero. Anything else with a valid head reverts `CallNotTimelocked`.
    /// @dev Pure: the guard checks registration, code and delays (8.Q6).
    /// @return cls The class.
    /// @return key The item key. SELF_CALL: `ItemKeys.module(m)` for `enableModule(m)`, else
    ///         `ItemKeys.exactCall(target, Call, data)`. UPGRADE: `ItemKeys.upgrade(target)`, so that
    ///         deregistration kills it (8.Q1). MIGRATION: `ItemKeys.exactCall(target, DelegateCall,
    ///         data)`.
    /// @return selector The selector of `data`.
    /// @return words What the guard stores for the item: `[callHash, bound account, bound codehash,
    ///         x, y]`. UPGRADE: x = target. MIGRATION: x = singleton, y = singleton codehash.
    ///         SELF_CALL: only the call hash, which equals `keccak256(payload)`.
    function decodeExactCall(bytes memory payload, address safe)
        external
        pure
        returns (ExactCallClass cls, bytes32 key, bytes4 selector, bytes32[5] memory words)
    {
        ISafeFirewallGuard.ItemKind kind = ISafeFirewallGuard.ItemKind.EXACT_CALL;
        uint256 n = payload.length;
        if (n < HEAD_WORDS * ABI_WORD) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
        uint256 offset = MemoryReader.readUint256(payload, 2 * ABI_WORD);
        if (
            (offset != SELF_CALL_HEAD * ABI_WORD
                    && offset != UPGRADE_HEAD * ABI_WORD
                    && offset != MIGRATION_HEAD * ABI_WORD) || n < offset + ABI_WORD
        ) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
        uint256 op = MemoryReader.readUint256(payload, ABI_WORD);
        uint256 dataLength = MemoryReader.readUint256(payload, offset);
        // After the length word: `data` padded to whole words, so the tail is a multiple of 32 and
        // the padding is shorter than a word. `||` short-circuits, so the subtractions can't underflow.
        uint256 tail = n - offset - ABI_WORD;
        if (
            !_cleanAddressWord(payload, 0) || op > 1 || dataLength > tail || tail % ABI_WORD != 0
                || tail - dataLength >= ABI_WORD
        ) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
        for (uint256 i = offset + ABI_WORD + dataLength; i < n; i++) {
            if (MemoryReader.readUint8(payload, i) != 0) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
        }
        (address target,, bytes memory data) = abi.decode(payload, (address, uint8, bytes));
        selector = _selectorOf(data);
        bool hasSelector = data.length >= SELECTOR_SIZE;
        words[0] = keccak256(abi.encode(target, op, data)); // the call hash (G.Q1)
        if (target == safe && op == 0 && hasSelector && _maskOf(selector) != 0) {
            if (offset != SELF_CALL_HEAD * ABI_WORD) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
            _requireCanonical(data, selector);
            key = selector == ISafe.enableModule.selector
                ? ItemKeys.module(_addressWord(data, 0))
                : ItemKeys.exactCall(target, Enum.Operation.Call, data);
            cls = ExactCallClass.SELF_CALL;
        } else if (target != safe && op == 0 && hasSelector && _isTableSelector(selector)) {
            if (offset != UPGRADE_HEAD * ABI_WORD) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
            (words[1], words[2]) = _upgradeBinding(payload, data, selector);
            key = ItemKeys.upgrade(target);
            cls = ExactCallClass.UPGRADE;
            words[3] = bytes32(uint256(uint160(target)));
        } else if (op == 1 && data.length == SELECTOR_SIZE && selector == MIGRATE_SINGLETON) {
            if (offset != MIGRATION_HEAD * ABI_WORD || !_cleanAddressWord(payload, 4 * ABI_WORD)) {
                revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
            }
            key = ItemKeys.exactCall(target, Enum.Operation.DelegateCall, data);
            cls = ExactCallClass.MIGRATION;
            words[1] = bytes32(uint256(uint160(target)));
            words[2] = bytes32(MemoryReader.readUint256(payload, 3 * ABI_WORD));
            words[3] = bytes32(MemoryReader.readUint256(payload, 4 * ABI_WORD));
            words[4] = bytes32(MemoryReader.readUint256(payload, 5 * ABI_WORD));
        } else {
            revert ISafeFirewallGuard.CallNotTimelocked(target, uint8(op), selector);
        }
    }

    function _isTableSelector(bytes4 selector) private pure returns (bool known) {
        (known,,,,) = UpgradeSelectors.shape(selector);
    }

    /// @dev UPGRADE: the implementation (or 0) and the bound codehash, which must be 0 exactly when
    ///      the selector has no implementation argument (8.Q2).
    function _upgradeBinding(bytes memory payload, bytes memory data, bytes4 selector)
        private
        pure
        returns (bytes32 impl, bytes32 binding)
    {
        (, uint256 headWords, uint256 addressMask, uint256 implWord, bool dynamic) = UpgradeSelectors.shape(selector);
        binding = bytes32(MemoryReader.readUint256(payload, 3 * ABI_WORD));
        if (implWord == 0 && binding != 0) {
            revert ISafeFirewallGuard.PayloadNotCanonical(ISafeFirewallGuard.ItemKind.EXACT_CALL, payload.length);
        }
        impl = bytes32(uint256(uint160(_upgradeImpl(data, selector, headWords, addressMask, implWord, dynamic))));
    }

    /// @dev The canonical check for upgrade calldata (8.Q2): the exact length for the selector's
    ///      head, clean address words, and for `*AndCall` a standard `bytes` tail (offset = head size,
    ///      exact length, zero padding). Returns the implementation, never zero, or 0 if the selector
    ///      has none.
    function _upgradeImpl(
        bytes memory data,
        bytes4 selector,
        uint256 headWords,
        uint256 addressMask,
        uint256 implWord,
        bool dynamic
    ) private pure returns (address impl) {
        uint256 n = data.length;
        uint256 headEnd = SELECTOR_SIZE + headWords * ABI_WORD;
        uint256 expected = headEnd;
        if (dynamic) {
            if (n < headEnd + ABI_WORD || MemoryReader.readUint256(data, headEnd - ABI_WORD) != headWords * ABI_WORD) {
                revert ISafeFirewallGuard.UpgradeCallNotCanonical(selector, n);
            }
            uint256 length = MemoryReader.readUint256(data, headEnd);
            // `length <= n` first, so the rounding below can't overflow.
            if (length > n) revert ISafeFirewallGuard.UpgradeCallNotCanonical(selector, n);
            expected = headEnd + ABI_WORD + (length + ABI_WORD - 1) / ABI_WORD * ABI_WORD;
            if (n == expected) {
                for (uint256 i = headEnd + ABI_WORD + length; i < n; i++) {
                    if (MemoryReader.readUint8(data, i) != 0) {
                        revert ISafeFirewallGuard.UpgradeCallNotCanonical(selector, n);
                    }
                }
            }
        }
        if (n != expected) revert ISafeFirewallGuard.UpgradeCallNotCanonical(selector, n);
        for (uint256 i = 0; i < headWords; i++) {
            if ((addressMask >> i) & 1 == 1 && !_cleanAddressWord(data, SELECTOR_SIZE + i * ABI_WORD)) {
                revert ISafeFirewallGuard.UpgradeCallNotCanonical(selector, n);
            }
        }
        if (implWord != 0) {
            impl = address(uint160(MemoryReader.readUint256(data, SELECTOR_SIZE + (implWord - 1) * ABI_WORD)));
            if (impl == address(0)) revert ISafeFirewallGuard.UpgradeCallNotCanonical(selector, n);
        }
    }

    // ---------------------------------------------------------------- config payloads (ADR 0025)

    /// @notice Config payloads: canonical decoding, the forbidden-target
    ///         check (ADR 0025 §3) and the packed storage words (`ConfigWords`).
    ///         - ALLOW_ENTRY: exactly `abi.encode(address target, bytes4 selector, bool allowValue,
    ///           (uint8 index, bytes32 value)[] constraints)`. That means a clean address word, a
    ///           clean bytes4 word, a bool word of 0 or 1, the array offset `0x80`, at most 4
    ///           constraints, the exact length, and clean uint8 index words.
    ///         - VALUE_RECIPIENT: exactly `abi.encode(address target)`, clean.
    ///         - SPENDER: exactly `abi.encode(address token, address spender)`, clean; both checked
    ///           against the forbidden list.
    ///         - CAP: exactly `abi.encode(address token, uint256 cap)`; `address(0)` is ETH.
    ///         An ALLOW_ENTRY for an approval selector reverts `SelectorReserved` (O16).
    /// @param forbidden SAFE, the guard, MULTISEND_CALL_ONLY and PERMIT2. `address(0)` is always
    ///        forbidden.
    /// @return key `ItemKeys.allowEntry(target, selector)` or `ItemKeys.valueRecipient(target)`.
    /// @return words The value the guard stores at `key` when the item executes.
    function decodeConfig(ISafeFirewallGuard.ItemKind kind, bytes memory payload, address[4] memory forbidden)
        external
        pure
        returns (bytes32 key, bytes32[5] memory words)
    {
        if (kind == ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT) {
            address recipient = _addressPayload(kind, payload);
            _requireAllowedTarget(recipient, forbidden);
            return (ItemKeys.valueRecipient(recipient), [bytes32(ConfigWords.EXISTS), 0, 0, 0, 0]);
        }
        if (kind == ISafeFirewallGuard.ItemKind.SPENDER) {
            (address token, address spender) = _addressPair(kind, payload);
            _requireAllowedTarget(token, forbidden);
            _requireAllowedTarget(spender, forbidden);
            return (ItemKeys.spender(token, spender), [bytes32(ConfigWords.EXISTS), 0, 0, 0, 0]);
        }
        if (kind == ISafeFirewallGuard.ItemKind.CAP) return _decodeCap(payload);
        if (kind == ISafeFirewallGuard.ItemKind.AUTHORITY) return _decodeAuthority(payload, forbidden);
        if (kind != ISafeFirewallGuard.ItemKind.ALLOW_ENTRY) revert ISafeFirewallGuard.KindNotQueueable(kind);

        uint256 n = payload.length;
        if (n < ENTRY_HEAD_WORDS * ABI_WORD) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
        uint256 allowValue = MemoryReader.readUint256(payload, 2 * ABI_WORD);
        uint256 count = MemoryReader.readUint256(payload, 4 * ABI_WORD);
        // `count` is checked before the length, so the product can't overflow.
        if (
            !_cleanAddressWord(payload, 0) || MemoryReader.readUint256(payload, ABI_WORD) << SELECTOR_BITS != 0
                || allowValue > 1
                || MemoryReader.readUint256(payload, 3 * ABI_WORD) != ENTRY_HEAD_WORDS * ABI_WORD - ABI_WORD
                || count > ConfigWords.MAX_CONSTRAINTS || n != (ENTRY_HEAD_WORDS + 2 * count) * ABI_WORD
        ) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);

        address target = address(uint160(MemoryReader.readUint256(payload, 0)));
        _requireAllowedTarget(target, forbidden);
        bytes4 selector = MemoryReader.readBytes4(payload, ABI_WORD);
        // O16: the approval rule decides these calls, and 8.Q5: table T decides upgrades, so an entry
        // for them would be dead config.
        bool isUpgradeSelector = _isTableSelector(selector);
        if (
            selector == TokenSelectors.APPROVE || selector == TokenSelectors.INCREASE_ALLOWANCE
                || selector == TokenSelectors.SET_APPROVAL_FOR_ALL || isUpgradeSelector
        ) {
            revert ISafeFirewallGuard.SelectorReserved(selector);
        }
        uint256 header = ConfigWords.EXISTS | (allowValue == 1 ? ConfigWords.ALLOW_VALUE : 0) | count;
        for (uint256 i = 0; i < count; i++) {
            uint256 index = MemoryReader.readUint256(payload, (ENTRY_HEAD_WORDS + 2 * i) * ABI_WORD);
            if (index > type(uint8).max) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
            header |= index << (ConfigWords.BYTE_BITS * (i + 1));
            words[i + 1] = bytes32(MemoryReader.readUint256(payload, (ENTRY_HEAD_WORDS + 2 * i + 1) * ABI_WORD));
        }
        words[0] = bytes32(header);
        key = ItemKeys.allowEntry(target, selector);
    }

    /// @notice The keys `remove` deletes and advances (ADR 0025 amendments, ADR 0023 D3 amendment).
    ///         Payloads are arrays of 1-32 items: ALLOW_ENTRY `abi.encode((address, bytes4)[])`,
    ///         VALUE_RECIPIENT `abi.encode(address[])`, SPENDER `abi.encode((address, address)[])`.
    ///         Canonical: offset `0x20`, the exact length for the count, clean words. A count of 0 or
    ///         above 32 reverts `ArrayLengthInvalid`. Every other kind reverts `KindNotRemovable`:
    ///         escapes are cancelled only by `cancelEscape`, and a cap is lowered with `lowerCaps`.
    function removalKeys(ISafeFirewallGuard.ItemKind kind, bytes memory payload)
        external
        pure
        returns (bytes32[] memory keys)
    {
        uint256 itemWords = 2; // ALLOW_ENTRY (target, selector) and SPENDER (token, spender)
        if (kind == ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT || kind == ISafeFirewallGuard.ItemKind.AUTHORITY) {
            itemWords = 1;
        } else if (kind != ISafeFirewallGuard.ItemKind.ALLOW_ENTRY && kind != ISafeFirewallGuard.ItemKind.SPENDER) {
            revert ISafeFirewallGuard.KindNotRemovable(kind);
        }
        uint256 n = payload.length;
        if (n < 2 * ABI_WORD || MemoryReader.readUint256(payload, 0) != ABI_WORD) {
            revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
        }
        uint256 count = MemoryReader.readUint256(payload, ABI_WORD);
        if (count == 0 || count > ConfigWords.MAX_ITEMS) revert ISafeFirewallGuard.ArrayLengthInvalid(count);
        // `count` is bounded first, so the product can't overflow.
        if (n != (2 + count * itemWords) * ABI_WORD) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
        keys = new bytes32[](count);
        for (uint256 i = 0; i < count; i++) {
            uint256 at = (2 + i * itemWords) * ABI_WORD;
            if (!_cleanAddressWord(payload, at)) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
            address first = address(uint160(MemoryReader.readUint256(payload, at)));
            if (itemWords == 1) {
                keys[i] = kind == ISafeFirewallGuard.ItemKind.VALUE_RECIPIENT
                    ? ItemKeys.valueRecipient(first)
                    : ItemKeys.authority(first);
                continue;
            }
            uint256 second = MemoryReader.readUint256(payload, at + ABI_WORD);
            if (kind == ISafeFirewallGuard.ItemKind.ALLOW_ENTRY) {
                if (second << SELECTOR_BITS != 0) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
                keys[i] = ItemKeys.allowEntry(first, bytes4(bytes32(second)));
            } else {
                if (second >> ADDRESS_BITS != 0) revert ISafeFirewallGuard.PayloadNotCanonical(kind, n);
                keys[i] = ItemKeys.spender(first, address(uint160(second)));
            }
        }
    }

    // ---------------------------------------------------------------- outflows (ADR 0004)

    /// @notice Classifies a `Call` whose selector is one of the five token selectors (ADR 0004
    ///         Phase 7 amendment). The guard passes the first three head words it could read
    ///         (zero beyond the calldata) and the exact length.
    ///         - Canonical shape first: 68 bytes (100 for `transferFrom`), clean address words, and a
    ///           `setApprovalForAll` bool of 0 or 1. Otherwise `OutflowNotCanonical`.
    ///         - `transfer`/`transferFrom`: TRANSFER, counting `amount` whatever `from` is (7.Q1).
    ///         - Approval selectors with `value != 0`: `ValueNotAllowed`. They are never revocations.
    ///         - `setApprovalForAll(_, false)` and `approve(_, 0)`: REVOCATION, any spender (7.Q4).
    ///         - `setApprovalForAll(_, true)`: `ApprovalForAllRejected`.
    ///         - `type(uint256).max`: `UnlimitedApproval`. PERMIT2 as spender: `Permit2ApprovalRejected`.
    ///         - `approve(_, 1)`: APPROVAL_ONE. Every other approval: APPROVAL.
    /// @return action What the guard does next.
    /// @return spender The spender, for APPROVAL.
    /// @return amount What counts against `token`'s bucket.
    function classifyTokenCall(
        address token,
        bytes4 selector,
        uint256 length,
        uint256[3] memory words,
        uint256 value,
        address permit2
    ) external pure returns (TokenAction action, address spender, uint256 amount) {
        bool isTransferFrom = selector == TokenSelectors.TRANSFER_FROM;
        if (
            length != (isTransferFrom ? THREE_ARG_CALLDATA : TWO_ARG_CALLDATA) || words[0] >> ADDRESS_BITS != 0
                || (isTransferFrom && words[1] >> ADDRESS_BITS != 0)
                || (selector == TokenSelectors.SET_APPROVAL_FOR_ALL && words[1] > 1)
        ) revert ISafeFirewallGuard.OutflowNotCanonical(token, selector, length);
        if (selector == TokenSelectors.TRANSFER) return (TokenAction.TRANSFER, address(0), words[1]);
        if (isTransferFrom) return (TokenAction.TRANSFER, address(0), words[2]);

        if (value != 0) revert ISafeFirewallGuard.ValueNotAllowed(token, selector, value);
        spender = address(uint160(words[0]));
        amount = words[1];
        if (selector == TokenSelectors.SET_APPROVAL_FOR_ALL) {
            if (amount == 1) revert ISafeFirewallGuard.ApprovalForAllRejected(token, spender);
            return (TokenAction.REVOCATION, spender, 0);
        }
        bool isApprove = selector == TokenSelectors.APPROVE;
        if (isApprove && amount == 0) return (TokenAction.REVOCATION, spender, 0);
        if (amount == type(uint256).max) revert ISafeFirewallGuard.UnlimitedApproval(token, spender);
        if (spender == permit2) revert ISafeFirewallGuard.Permit2ApprovalRejected(token, amount);
        action = isApprove && amount == 1 ? TokenAction.APPROVAL_ONE : TokenAction.APPROVAL;
    }

    // ---------------------------------------------------------------- module lists (ADR 0024)

    /// @notice ADR 0024 5.10: `list` with `module` reinserted after `prev` (at the head when `prev`
    ///         is the sentinel), hashed as the guard hashes a module list.
    /// @return inserted False if `prev` isn't in `list` (and isn't the sentinel).
    /// @return hash `keccak256(abi.encode(restored))`.
    function restoredModulesHash(address[] memory list, address prev, address module)
        external
        pure
        returns (bool inserted, bytes32 hash)
    {
        address[] memory restored = new address[](list.length + 1);
        uint256 j = 0;
        if (prev == SENTINEL_MODULES) {
            restored[j++] = module;
            inserted = true;
        }
        for (uint256 i = 0; i < list.length; i++) {
            restored[j++] = list[i];
            if (!inserted && list[i] == prev) {
                restored[j++] = module;
                inserted = true;
            }
        }
        hash = keccak256(abi.encode(restored));
    }

    // ---------------------------------------------------------------- internal

    /// @dev CAP payload: exactly `abi.encode(address token, uint256 cap)`, clean, `cap` within 192
    ///      bits. Words: header, cap, token (ADR 0012 amendment).
    function _decodeCap(bytes memory payload) private pure returns (bytes32, bytes32[5] memory words) {
        ISafeFirewallGuard.ItemKind kind = ISafeFirewallGuard.ItemKind.CAP;
        if (payload.length != 2 * ABI_WORD || !_cleanAddressWord(payload, 0)) {
            revert ISafeFirewallGuard.PayloadNotCanonical(kind, payload.length);
        }
        address token = address(uint160(MemoryReader.readUint256(payload, 0)));
        uint256 cap = MemoryReader.readUint256(payload, ABI_WORD);
        if (cap > type(uint192).max) revert ISafeFirewallGuard.CapTooLarge(token, cap);
        words[0] = bytes32(ConfigWords.EXISTS);
        words[1] = bytes32(cap);
        words[2] = bytes32(uint256(uint160(token)));
        return (ItemKeys.cap(token), words);
    }

    /// @dev AUTHORITY: exactly `abi.encode(address authority, uint256 withdrawalPeriod)`, clean, not a
    ///      forbidden target, period at most 365 days (8.Q5). Words: header, period, authority.
    function _decodeAuthority(bytes memory payload, address[4] memory forbidden)
        private
        pure
        returns (bytes32, bytes32[5] memory words)
    {
        ISafeFirewallGuard.ItemKind kind = ISafeFirewallGuard.ItemKind.AUTHORITY;
        if (payload.length != 2 * ABI_WORD || !_cleanAddressWord(payload, 0)) {
            revert ISafeFirewallGuard.PayloadNotCanonical(kind, payload.length);
        }
        address authority = address(uint160(MemoryReader.readUint256(payload, 0)));
        uint256 period = MemoryReader.readUint256(payload, ABI_WORD);
        if (period > MAX_PERIOD) revert ISafeFirewallGuard.PeriodTooLarge(period);
        _requireAllowedTarget(authority, forbidden);
        words[0] = bytes32(ConfigWords.EXISTS);
        words[1] = bytes32(period);
        words[2] = bytes32(uint256(uint160(authority)));
        return (ItemKeys.authority(authority), words);
    }

    /// @dev A payload that is exactly two clean address words.
    function _addressPair(ISafeFirewallGuard.ItemKind kind, bytes memory payload)
        private
        pure
        returns (address, address)
    {
        if (payload.length != 2 * ABI_WORD || !_cleanAddressWord(payload, 0) || !_cleanAddressWord(payload, ABI_WORD)) {
            revert ISafeFirewallGuard.PayloadNotCanonical(kind, payload.length);
        }
        return (
            address(uint160(MemoryReader.readUint256(payload, 0))),
            address(uint160(MemoryReader.readUint256(payload, ABI_WORD)))
        );
    }

    /// @dev The fields each timelocked function may change (ADR 0024 5.2), as bits `uint8(field)`;
    ///      zero for any other selector.
    function _maskOf(bytes4 selector) private pure returns (uint256) {
        if (selector == ISafe.enableModule.selector) return _bit(ISafeFirewallGuard.ProtectedField.MODULES);
        if (selector == ISafe.setFallbackHandler.selector) {
            return _bit(ISafeFirewallGuard.ProtectedField.FALLBACK_HANDLER);
        }
        if (selector == ISafe.changeThreshold.selector) return _bit(ISafeFirewallGuard.ProtectedField.THRESHOLD);
        if (selector == ISafe.swapOwner.selector) return _bit(ISafeFirewallGuard.ProtectedField.OWNERS);
        if (selector == ISafe.addOwnerWithThreshold.selector || selector == ISafe.removeOwner.selector) {
            return _bit(ISafeFirewallGuard.ProtectedField.OWNERS) | _bit(ISafeFirewallGuard.ProtectedField.THRESHOLD);
        }
        return 0;
    }

    /// @dev I5.16 and ADR 0024 5.10: exact ABI length, and clean high bits in every address word. In
    ///      all seven functions the address arguments are the leading ones.
    function _requireCanonical(bytes memory data, bytes4 selector) private pure {
        (uint256 words, uint256 addressWords) = _argShape(selector);
        if (data.length != SELECTOR_SIZE + words * ABI_WORD) revert ISafeFirewallGuard.SelfCallNotCanonical(selector);
        for (uint256 i = 0; i < addressWords; i++) {
            if (MemoryReader.readUint256(data, SELECTOR_SIZE + i * ABI_WORD) >> ADDRESS_BITS != 0) {
                revert ISafeFirewallGuard.SelfCallNotCanonical(selector);
            }
        }
    }

    /// @dev (ABI words, leading address words) per function, from the Safe's signatures (ISafe.sol).
    function _argShape(bytes4 selector) private pure returns (uint256 words, uint256 addressWords) {
        if (selector == ISafe.enableModule.selector || selector == ISafe.setFallbackHandler.selector) return (1, 1);
        if (selector == ISafe.changeThreshold.selector) return (1, 0);
        if (selector == ISafe.addOwnerWithThreshold.selector) return (2, 1);
        if (selector == ISafe.disableModule.selector) return (2, 2);
        if (selector == ISafe.removeOwner.selector) return (3, 2);
        return (3, 3); // swapOwner
    }

    /// @dev Address argument `index`. Callers have checked the encoding is canonical.
    function _addressWord(bytes memory data, uint256 index) private pure returns (address) {
        return address(uint160(MemoryReader.readUint256(data, SELECTOR_SIZE + index * ABI_WORD)));
    }

    /// @dev The first 4 bytes, zero-padded when `data` is shorter.
    function _selectorOf(bytes memory data) private pure returns (bytes4) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return bytes4(data); // intended: first 4 bytes = selector, zero-padded
    }

    function _bit(ISafeFirewallGuard.ProtectedField field) private pure returns (uint256) {
        return uint256(1) << uint8(field);
    }

    /// @dev A payload that is exactly one clean address word.
    function _addressPayload(ISafeFirewallGuard.ItemKind kind, bytes memory payload) private pure returns (address) {
        if (payload.length != ABI_WORD || !_cleanAddressWord(payload, 0)) {
            revert ISafeFirewallGuard.PayloadNotCanonical(kind, payload.length);
        }
        return address(uint160(MemoryReader.readUint256(payload, 0)));
    }

    function _cleanAddressWord(bytes memory payload, uint256 offset) private pure returns (bool) {
        return MemoryReader.readUint256(payload, offset) >> ADDRESS_BITS == 0;
    }

    /// @dev ADR 0025 §3: never an entry target or a value recipient.
    function _requireAllowedTarget(address target, address[4] memory forbidden) private pure {
        bool isForbidden = target == address(0);
        for (uint256 i = 0; i < forbidden.length; i++) {
            if (target == forbidden[i]) isForbidden = true;
        }
        if (isForbidden) revert ISafeFirewallGuard.TargetForbidden(target);
    }
}
