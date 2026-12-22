// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Enum} from "./interfaces/Enum.sol";
import {IERC165} from "./interfaces/IERC165.sol";
import {ISafe} from "./interfaces/ISafe.sol";
import {ITransactionGuard, IModuleGuard} from "./interfaces/ISafeGuards.sol";
import {ISafeFirewallGuard} from "./interfaces/ISafeFirewallGuard.sol";
import {SafeSlots} from "./libraries/SafeSlots.sol";
import {MultiSendDecoder} from "./libraries/MultiSendDecoder.sol";
import {GuardPolicy} from "./GuardPolicy.sol";
import {MemoryReader} from "./libraries/MemoryReader.sol";
import {CallViewReader} from "./libraries/CallViewReader.sol";
import {ItemKeys} from "./libraries/ItemKeys.sol";
import {ConfigWords} from "./libraries/ConfigWords.sol";
import {OutflowMap} from "./libraries/OutflowMap.sol";
import {BucketMath} from "./libraries/BucketMath.sol";
import {TokenSelectors} from "./libraries/TokenSelectors.sol";
import {UpgradeSelectors} from "./libraries/UpgradeSelectors.sol";

/// @title SafeFirewallGuard
/// @notice Transaction guard and module guard bound to a single Safe v1.5.0 (ADR 0001, ADR 0007).
/// @dev Phase 7 scope: the hook prefix, the refund ban, R1 escape, R2 cancellation, calls to the
///      guard, the expected-singleton check, the delegatecall policy, strict batch decoding, the
///      protected-state snapshot/compare, the timelock queue, the self-call policy (ADR 0016,
///      ADR 0024), the allowlist (ADR 0025) and outflow caps (ADR 0004, ADR 0012).
///      ⚠️ Not deployable before Phase 10: proxy upgrades and the install flow are not yet in place
///      (docs/build-plan.md).
///      Not upgradeable. Replacement happens only through the escape path (ADR 0014).
contract SafeFirewallGuard is ISafeFirewallGuard {
    /// @inheritdoc ISafeFirewallGuard
    address public immutable override SAFE;
    // Lever 2 (ADR 0026 budget rule, 2026-12-22): no getters for the values below. They are fixed
    // at construction (`FirewallConfig`, which the CREATE2 address commits to) or by ADR 0011, and
    // config changes are visible from events. `SAFE()` stays: I4.20 reads it from replacement guards.
    /// @dev The only permitted delegatecall target on the signed path (ADR 0003).
    address internal immutable _multiSendCallOnly;
    /// @dev Never an allowed spender or entry target (ADR 0004, ADR 0025 §3).
    address internal immutable _permit2;
    /// @dev The shared, stateless policy (ADR 0026), reached only by STATICCALL (its functions are
    ///      `pure`). Never called on the R1 escape or R2 cancellation path, nor by plain transfers.
    GuardPolicy internal immutable _policy;

    uint256 internal constant ESCAPE_DELAY = 72 hours; // ADR 0011
    uint256 internal constant CONFIG_DELAY = 48 hours; // ADR 0011
    uint256 internal constant GUARDIAN_DELAY = 48 hours; // ADR 0011
    uint256 internal constant EXPIRY_WINDOW = 14 days; // ADR 0011

    /// @dev ADR 0019 rejects using a module transaction hash.
    bytes32 private constant NO_MODULE_TX_HASH = bytes32(0);
    /// @dev `setGuard(address)` / `setModuleGuard(address)` calldata: selector + one ABI word.
    uint256 private constant ONE_ARG_CALLDATA = 36;
    /// @dev `queueEscape(address,bytes32)` calldata: selector + two ABI words.
    uint256 private constant TWO_ARG_CALLDATA = 68;
    uint256 private constant SELECTOR_SIZE = 4;
    uint256 private constant ADDRESS_BITS = 160;
    uint256 private constant ABI_WORD = 32;
    /// @dev Head words GuardPolicy needs to classify a token call (`transferFrom` has three).
    uint256 private constant TOKEN_HEAD_WORDS = 3;
    /// @dev ETH's bucket (ADR 0012 amendment).
    address private constant ETH = address(0);
    /// @dev upgradeDelay(wp) = max(UPGRADE_MIN_DELAY, wp + EXIT_MARGIN) (ADR 0011).
    uint256 private constant UPGRADE_MIN_DELAY = 7 days;
    uint256 private constant EXIT_MARGIN = 24 hours;
    /// @dev An EIP-7702 delegation designator: `0xef0100 ‖ address`, 23 bytes (8.Q4).
    uint256 private constant DELEGATION_LENGTH = 23;
    bytes3 private constant DELEGATION_PREFIX = 0xef0100;

    /// @dev What the pre-check authorized for the post-check (ADR 0024, 5.2).
    enum SelfCallMode {
        NONE,
        ITEM, // a matured timelocked item: field mask, consumed on success
        DISABLE_MODULE, // immediate: exact after-value, epoch advanced on success
        MIGRATION // a matured migration item: slot 0 may become the bound singleton (ADR 0015)
    }

    /// @dev Which fast path the pre-check took; the post-hook skips the comparison for both.
    enum FastPath {
        NONE,
        CANCELLATION, // R2 (threat model; ADR 0020 D2)
        ESCAPE // R1 (ADR 0014)
    }

    struct EscapeTarget {
        address target;
        bytes32 codehash;
    }

    /// @dev The singleton the Safe must run on (I2.23). Storage: a timelocked migration item
    ///      (ADR 0015, Phase 8) is the only thing that will update it.
    address internal _expectedSingleton;
    /// @dev The cancel-only guardian (ADR 0008, ADR 0023 D5).
    address internal _guardian;
    /// @dev Makes item ids unique, so the same action can be queued again (ADR 0023, D1).
    uint256 private _queueNonce;

    mapping(bytes32 id => Item) private _items;
    mapping(bytes32 key => uint64) internal _keyEpochs;
    mapping(bytes32 id => EscapeTarget) private _escapes;
    /// @dev The queued escape item per target. Internal only so the test harness can read it
    ///      (ADR 0026, S.Q1: the per-kind views are gone).
    mapping(address target => bytes32 id) internal _pendingEscapes;
    mapping(bytes32 id => address) private _guardianChanges;
    /// @dev The queued exact-call item per call hash `keccak256(abi.encode(target, operation, data))`
    ///      (ADR 0024 5.1, ADR 0026 G.Q1). QUEUED items only. Internal for the test harness.
    mapping(bytes32 callHash => bytes32 id) internal _pendingCalls;
    /// @dev Live config values per key, in the `ConfigWords` layout (ADR 0025, ADR 0026 S.Q2). A zero
    ///      header means "not set".
    mapping(bytes32 key => bytes32[5]) internal _config;
    /// @dev What a queued config item writes to `_config[item.key]` when it executes.
    mapping(bytes32 id => bytes32[5]) private _pendingWords;

    /// @dev Per-token outflow bucket (ADR 0012 amendment). `address(0)` is ETH.
    struct Bucket {
        uint192 level;
        uint64 updatedAt;
        uint192 cap;
    }

    /// @dev Internal only so the test harness can read it (lever 2: no production view).
    mapping(address token => Bucket) internal _buckets;

    /// @dev The execution currently being guarded. `NONE` means no execution is active, so this
    ///      one variable is both the reentrancy flag and the path record (ADR 0005, ADR 0007).
    ExecutionPath private transient _path;
    /// @dev Set by R1 or R2; makes the post-hook skip the comparison. Lives only for one execution.
    FastPath private transient _fastPath;
    /// @dev The escape item a matched `setGuard(x)` will consume if the execution succeeds (D7).
    bytes32 private transient _escapeToConsume;

    // Pre-check snapshot of the protected fields (ADR 0020). The singleton needs no snapshot: the
    // pre-hook has already required it to equal `_expectedSingleton`.
    bytes32 private transient _snapGuard;
    bytes32 private transient _snapModuleGuard;
    bytes32 private transient _snapFallbackHandler;
    bytes32 private transient _snapModulesHash;
    bytes32 private transient _snapOwnersHash;
    uint256 private transient _snapThreshold;
    uint256 private transient _snapModuleCount;

    // Self-call authorization, set in the pre-check and used in the post-hook (ADR 0024).
    SelfCallMode private transient _selfCallMode;
    bytes32 private transient _selfCallItem;
    /// @dev Bit `uint8(field)` set: that field may change on success.
    uint256 private transient _selfCallMask;
    address private transient _disablePrev;
    address private transient _disableTarget;
    /// @dev True while `_checkCall` runs for a batch entry: every self-call there is rejected (I5.7).
    bool private transient _inBatchEntry;

    /// @param config Full configuration. All of it is passed here (there is no initializer), so the
    ///        CREATE2 address commits to the config (ADR 0007).
    constructor(FirewallConfig memory config) {
        if (config.safe == address(0)) revert ZeroAddress("safe");
        if (config.singleton == address(0)) revert ZeroAddress("singleton");
        if (config.multiSendCallOnly == address(0)) revert ZeroAddress("multiSendCallOnly");
        if (config.permit2 == address(0)) revert ZeroAddress("permit2");
        _requireValidGuardian(config.guardian);
        // ADR 0026, P.Q2: the reviewed code, so the policy can't hold state or call back. Computed
        // here, so the policy's code is in this contract's init code only.
        bytes32 expectedPolicy = keccak256(type(GuardPolicy).runtimeCode);
        bytes32 actualPolicy = config.policy.codehash;
        if (actualPolicy != expectedPolicy) revert PolicyCodehashMismatch(config.policy, actualPolicy, expectedPolicy);
        _policy = GuardPolicy(config.policy);
        SAFE = config.safe;
        _multiSendCallOnly = config.multiSendCallOnly;
        _permit2 = config.permit2;
        _expectedSingleton = config.singleton;
        _guardian = config.guardian;
    }

    // ------------------------------------------------------------------------- transaction guard

    /// @notice Pre-check for `Safe.execTransaction`, called after signature verification
    ///         (lib/safe-smart-account/contracts/Safe.sol:147-152).
    /// @dev Order follows ADR 0014 (amended by ADR 0020):
    ///      (1) caller check → (2) reentrancy → (3) path → (4) refund fields → (5) R1 escape →
    ///      (6) R2 cancellation → (7) reject other calls to GUARD → (8) expected singleton →
    ///      (9) protected-state snapshot → (10) policy pipeline.
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        Enum.Operation operation,
        uint256,
        uint256,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory,
        address
    ) external override {
        _enter(ExecutionPath.SIGNED); // steps 1-3
        _requireNoRefund(gasPrice, gasToken, refundReceiver); // step 4 (ADR 0010)
        if (_isEscape(to, value, data, operation)) {
            _fastPath = FastPath.ESCAPE; // step 5, R1 (ADR 0014)
            return;
        }
        if (_isCancellation(to, value, data, operation)) {
            _fastPath = FastPath.CANCELLATION; // step 6, R2 (ADR 0020 D2)
            return;
        }
        _rejectCallToGuard(to, value, data, operation, ExecutionPath.SIGNED); // step 7 (ADR 0018)
        _requireExpectedSingleton(); // step 8 (ADR 0020, I2.23)
        _snapshotProtectedState(); // step 9 (ADR 0020)
        _checkCall(to, value, _wholeView(data), operation, ExecutionPath.SIGNED); // step 10 (ADR 0003)
        _checkBatch(to, value, data, operation); // step 10, each inner call of a batch (ADR 0003)
    }

    /// @notice Post-check for `Safe.execTransaction`, called on the guard address cached before
    ///         execution (Safe.sol:149, 203-204; ADR 0001).
    /// @dev Pairing first (ADR 0018). A fast path skips the comparison; an R1 `setGuard` consumes its
    ///      item only if the execution succeeded (ADR 0023, D7). Otherwise the protected-state
    ///      comparison runs, whether or not the inner call succeeded (I2.14).
    function checkAfterExecution(bytes32, bool success) external override {
        _exit(ExecutionPath.SIGNED);
        FastPath fastPath = _fastPath;
        if (fastPath != FastPath.NONE) {
            _fastPath = FastPath.NONE; // the marker lives only for this execution
            bytes32 consume = _escapeToConsume;
            if (consume != bytes32(0)) {
                _escapeToConsume = bytes32(0);
                if (success) _consumeEscape(consume);
            }
            return;
        }
        // ADR 0024 5.9: a failed execution gets the full comparison; masks and exact after-values apply
        // only on success.
        if (!success) _selfCallMode = SelfCallMode.NONE;
        _compareProtectedState();
        if (success) {
            _settleSelfCall();
            _debitOutflows();
        }
        OutflowMap.clear(); // O18: a failed execution debits nothing, and leaves nothing behind
        _clearSnapshot();
    }

    // ------------------------------------------------------------------------------ module guard

    /// @notice Pre-check for `execTransactionFromModule*`, called before execution
    ///         (lib/safe-smart-account/contracts/base/ModuleManager.sol:106-108).
    /// @dev Module-path order: (1-3) prefix → (7) reject every call to GUARD → (8) expected singleton
    ///      → (9) snapshot → (10) pipeline. There are no fast paths on the module path: escape and
    ///      config calls are rejected at step 7, and a matched `setGuard` gets the post-check
    ///      (ADR 0014). The returned hash is unused (ADR 0019).
    /// @return `NO_MODULE_TX_HASH`.
    function checkModuleTransaction(address to, uint256 value, bytes memory data, Enum.Operation operation, address)
        external
        override
        returns (bytes32)
    {
        _enter(ExecutionPath.MODULE); // steps 1-3
        _rejectCallToGuard(to, value, data, operation, ExecutionPath.MODULE); // step 7 (ADR 0018)
        _requireExpectedSingleton(); // step 8 (ADR 0020, I2.23)
        _snapshotProtectedState(); // step 9 (ADR 0020)
        _checkCall(to, value, _wholeView(data), operation, ExecutionPath.MODULE); // step 10 (threat model §3.3)
        return NO_MODULE_TX_HASH;
    }

    /// @notice Post-check for `execTransactionFromModule*` (ModuleManager.sol:118-124).
    /// @dev Pairing first (ADR 0018), then the protected-state comparison (ADR 0001, I2.16), then the
    ///      outflow debit on success only (ADR 0005, O18).
    function checkAfterModuleExecution(bytes32, bool success) external override {
        _exit(ExecutionPath.MODULE);
        _compareProtectedState();
        if (success) _debitOutflows();
        OutflowMap.clear();
        _clearSnapshot();
    }

    // ------------------------------------------------------------------------------- escape (R1)

    /// @inheritdoc ISafeFirewallGuard
    /// @dev Reached through R1 (ADR 0014). For `target != 0`, the target must have `codehash` and be
    ///      a guard bound to this Safe (I4.20, ADR 0023). One pending escape item per target.
    function queueEscape(address target, bytes32 codehash) external override returns (bytes32 id) {
        _requireSignedPath();
        if (target != address(0)) {
            _requireEscapeTarget(target, codehash);
        } else if (codehash != bytes32(0)) {
            revert EscapeCodehashMismatch(target, codehash, bytes32(0));
        }
        bytes32 pending = _pendingEscapes[target];
        if (pending != bytes32(0) && _isLive(pending)) revert EscapeAlreadyPending(target, pending);

        id = _queue(ItemKind.ESCAPE, ItemKeys.escape(), abi.encode(target, codehash));
        _escapes[id] = EscapeTarget({target: target, codehash: codehash});
        _pendingEscapes[target] = id;
    }

    /// @inheritdoc ISafeFirewallGuard
    /// @dev Reached through R1 (ADR 0014), so signers can cancel even when policy is broken.
    function cancelEscape(bytes32 id) external override {
        _requireSignedPath();
        Item storage item = _requireQueued(id);
        if (item.kind != ItemKind.ESCAPE) revert WrongItemKind(id, ItemKind.ESCAPE, item.kind);
        _clearPendingEscape(id);
        _cancel(id, item, SAFE);
    }

    // ------------------------------------------------------------- queue / execute / cancel (ADR 0026)

    /// @inheritdoc ISafeFirewallGuard
    /// @dev GuardPolicy checks the payload is canonical (S.Q1). EXACT_CALL (ADR 0024 5.1): only a
    ///      timelocked Safe self-call has a delay class before Phase 8; `enableModule` must fit under
    ///      MAX_MODULES now (5.5); one pending item per exact call. The key is the call hash, except
    ///      `enableModule(m)`, keyed by module `m` so that `disableModule(m)` supersedes it (5.7,
    ///      5.11). The payload is canonical, so `keccak256(payload)` is the call hash.
    function queue(ItemKind kind, bytes calldata payload) external override returns (bytes32 id) {
        _requireSignedPath();
        bytes memory p = payload;
        if (kind == ItemKind.GUARDIAN_CHANGE) {
            address newGuardian = _policy.decodeGuardianChange(p);
            _requireValidGuardian(newGuardian);
            id = _queue(kind, ItemKeys.guardian(), p);
            _guardianChanges[id] = newGuardian;
        } else if (kind == ItemKind.EXACT_CALL) {
            (GuardPolicy.ExactCallClass cls, bytes32 key, bytes4 selector, bytes32[5] memory words) =
                _policy.decodeExactCall(p, SAFE);
            uint256 delay = ESCAPE_DELAY;
            if (cls == GuardPolicy.ExactCallClass.SELF_CALL) {
                if (
                    selector == ISafe.enableModule.selector
                        && SafeSlots.modules(SAFE).length + 1 > SafeSlots.MAX_MODULES
                ) revert TooManyModules(SafeSlots.MAX_MODULES);
            } else if (cls == GuardPolicy.ExactCallClass.UPGRADE) {
                // P8.4: the target must be registered; the delay comes from its current period.
                delay = _upgradeDelay(_registeredPeriod(_addressOf(words[3]), selector));
            } else {
                // MIGRATION (ADR 0015): the bound singleton must exist too, as the code under review.
                _requireBoundCode(_addressOf(words[3]), words[4]);
            }
            // P8.13: an implementation or migration contract must already exist with the bound code.
            if (words[1] != bytes32(0)) _requireBoundCode(_addressOf(words[1]), words[2]);
            bytes32 callHash = words[0];
            bytes32 pending = _pendingCalls[callHash];
            if (pending != bytes32(0) && _isLive(pending)) revert CallAlreadyPending(callHash, pending);
            id = _queueAt(kind, key, p, delay);
            _pendingCalls[callHash] = id;
            _pendingWords[id] = words;
        } else {
            // Config kinds (ADR 0025). GuardPolicy rejects every other kind with KindNotQueueable,
            // so escapes are queued only through queueEscape (R1).
            (bytes32 key, bytes32[5] memory words) =
                _policy.decodeConfig(kind, p, [SAFE, address(this), _multiSendCallOnly, _permit2]);
            uint256 delay = CONFIG_DELAY;
            // ADR 0011: lowering a period (registered or kept after deregistration, 8.Q1) waits the
            // upgrade delay of the stored period.
            if (kind == ItemKind.AUTHORITY) {
                uint256 stored = uint256(_config[key][1]);
                if (uint256(words[1]) < stored) delay = _upgradeDelay(stored);
            }
            id = _queueAt(kind, key, p, delay);
            _pendingWords[id] = words;
        }
    }

    /// @inheritdoc ISafeFirewallGuard
    /// @dev ESCAPE runs as the `setGuard` transaction and EXACT_CALL as the exact call itself (D2).
    ///      A config item writes its words at its key. A removal since queueing has superseded it
    ///      (ADR 0025 §2), so `_requireExecutable` reverts `ItemSuperseded`.
    function execute(bytes32 id) external override {
        _requireSignedPath();
        Item storage item = _requireQueued(id);
        ItemKind kind = item.kind;
        if (kind == ItemKind.ESCAPE || kind == ItemKind.EXACT_CALL) revert KindNotExecutable(id, kind);
        _requireExecutable(id);

        item.status = ItemStatus.EXECUTED;
        if (kind == ItemKind.GUARDIAN_CHANGE) {
            address previous = _guardian;
            address current = _guardianChanges[id];
            _guardian = current;
            emit Executed(id, kind);
            emit GuardianChanged(previous, current);
        } else if (kind == ItemKind.CAP) {
            // Words: header, cap, token (GuardPolicy._decodeCap). Settles and clamps (ADR 0012).
            bytes32[5] storage words = _pendingWords[id];
            emit Executed(id, kind);
            _setCap(address(uint160(uint256(words[2]))), uint256(words[1]));
        } else {
            bytes32 key = item.key;
            bytes32[5] storage words = _pendingWords[id];
            // ADR 0011: a raise (or an equal or higher re-registration) cancels pending lowerings.
            bool raise = kind == ItemKind.AUTHORITY && uint256(words[1]) >= uint256(_config[key][1]);
            _config[key] = words;
            emit Executed(id, kind);
            if (raise) _advanceKeyEpoch(key);
        }
    }

    /// @inheritdoc ISafeFirewallGuard
    /// @dev Immediate, because it only reduces power (P1). GuardPolicy derives the key and rejects
    ///      non-removable kinds. Deleting a missing entry changes nothing, but the epoch still advances,
    ///      which supersedes any pending add for the key (ADR 0025 amendment).
    function remove(ItemKind kind, bytes calldata payload) external override {
        _requireSignedPath();
        bytes32[] memory keys = _policy.removalKeys(kind, payload);
        for (uint256 i = 0; i < keys.length; i++) {
            bytes32[5] storage words = _config[keys[i]];
            if (kind == ItemKind.AUTHORITY) {
                // 8.Q1: clear the flag, keep the period, and kill pending upgrades for good.
                words[0] = bytes32(0);
                _advanceKeyEpoch(ItemKeys.upgrade(_addressOf(words[2])));
            } else {
                delete _config[keys[i]];
            }
            _advanceKeyEpoch(keys[i]);
        }
    }

    /// @inheritdoc ISafeFirewallGuard
    /// @dev Immediate, because it only reduces power (P1); one call for many tokens (ADR 0023 D3
    ///      amendment). Advancing the CAP epoch supersedes every pending CAP item for the token,
    ///      so a queued raise can't undo an incident-time lowering (ADR 0012).
    function lowerCaps(address[] calldata tokens, uint256[] calldata caps) external override {
        _requireSignedPath();
        uint256 n = tokens.length;
        if (n == 0 || n > ConfigWords.MAX_ITEMS) revert ArrayLengthInvalid(n);
        if (caps.length != n) revert ArrayLengthMismatch(n, caps.length);
        for (uint256 i = 0; i < n; i++) {
            address token = tokens[i];
            uint256 current = _buckets[token].cap;
            if (caps[i] > current) revert CapNotLower(token, current, caps[i]);
            _setCap(token, caps[i]);
            _advanceKeyEpoch(ItemKeys.cap(token));
        }
    }

    /// @inheritdoc ISafeFirewallGuard
    /// @dev The Safe is checked first, so a guardian that is the Safe has only the Safe's powers.
    ///      Cancelling only reduces power (P1). The guardian can't cancel escape items or guardian
    ///      changes, so a rogue guardian can't keep the Safe frozen or block its own removal (ADR 0008).
    function cancel(bytes32 id) external override {
        address by = msg.sender;
        bool bySafe = by == SAFE;
        if (bySafe) _requireSignedPath();
        else if (by != _guardian) revert NotGuardian(by);
        Item storage item = _requireQueued(id);
        ItemKind kind = item.kind;
        if (bySafe) {
            if (kind == ItemKind.ESCAPE) revert EscapeRequiresCancelEscape(id);
        } else if (kind == ItemKind.ESCAPE || kind == ItemKind.GUARDIAN_CHANGE) {
            revert GuardianCannotCancel(id, kind);
        }
        _clearPendingCall(id, item);
        _cancel(id, item, by);
    }

    /// @inheritdoc ISafeFirewallGuard
    /// @dev Anyone. Only reduces power. A no-op on an already-expired item (ADR 0023, D4).
    function markExpired(bytes32 id) external override {
        Item storage item = _items[id];
        if (item.status == ItemStatus.EXPIRED) return;
        if (item.status != ItemStatus.QUEUED) revert ItemNotQueued(id, item.status);
        if (block.timestamp < item.expiresAt) revert NotExpiredYet(id, item.expiresAt);
        item.status = ItemStatus.EXPIRED;
        if (item.kind == ItemKind.ESCAPE) _clearPendingEscape(id);
        _clearPendingCall(id, item);
        emit Expired(id, item.kind);
    }

    // ------------------------------------------------------------------------------------- views

    /// @inheritdoc ISafeFirewallGuard
    function getItem(bytes32 id) external view override returns (Item memory) {
        return _items[id];
    }

    /// @notice True for `ITransactionGuard`, `IModuleGuard` and `IERC165`. The Safe checks the
    ///         first two in `setGuard` / `setModuleGuard` (GuardManager.sol:72, ModuleManager.sol:259).
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(ITransactionGuard).interfaceId || interfaceId == type(IModuleGuard).interfaceId
            || interfaceId == type(IERC165).interfaceId;
    }

    // ------------------------------------------------------------------------- seams (ADR 0020 D1)

    /// @dev Policy step 10 (ADR 0024 5.6), for a top-level call and for each batch entry:
    ///      - the delegatecall rule: on the signed path a DelegateCall may only target
    ///        MULTISEND_CALL_ONLY (ADR 0003); on the module path it is never allowed (threat model
    ///        §3.3). So allowlist entries authorise only `Call` (A14);
    ///      - the self-call rule for every Call to SAFE (ADR 0016, ADR 0024);
    ///      - the outflow rules and the allowlist for every other Call (`_checkOrdinaryCall`), except a
    ///        top-level call to the guard that step 7 already admitted (ADR 0018).
    ///      `data` is a view of the call's calldata: the whole calldata for a top-level call, the
    ///      entry's slice of the MultiSend buffer for a batch entry (ADR 0020 amendment).
    ///      `internal virtual` only so test subclasses can disable it. Nothing in `src/` may override
    ///      it (script/check-seam-overrides.sh).
    function _checkCall(
        address to,
        uint256 value,
        CallViewReader.CallView memory data,
        Enum.Operation operation,
        ExecutionPath path
    ) internal virtual {
        if (operation == Enum.Operation.DelegateCall) {
            if (path == ExecutionPath.MODULE) revert ModuleDelegateCallNotAllowed(to);
            if (to != _multiSendCallOnly) _checkMigration(to, data);
            return;
        }
        if (to == SAFE) _checkSelfCall(value, data, path);
        else if (to != address(this)) _checkOrdinaryCall(to, value, data, path);
    }

    /// @dev Step 10 for a Call to any other target, in the order of ADR 0004's Phase 7 amendment:
    ///      1. an exact revocation passes, uncounted, with no entry (7.Q4, P1);
    ///      2. `approve`/`increaseAllowance` need a SPENDER item, except `approve(_, 1)` (O17);
    ///      3. everything else, `transfer`/`transferFrom` included, needs the allowlist (ADR 0025).
    ///      Recognised token calls then count their amount against the target's bucket, and any
    ///      `value` counts against ETH's. GuardPolicy does the token decoding (ADR 0026, lever 1); the
    ///      selector pre-filter keeps that STATICCALL off plain transfers and other calls (P.Q1). Totals go to the transient
    ///      map and are debited in the post-check, on success only (ADR 0005, ADR 0012).
    function _checkOrdinaryCall(address to, uint256 value, CallViewReader.CallView memory data, ExecutionPath path)
        private
    {
        // An ordinary call is NONE with no spender and nothing counted, unless classified below.
        GuardPolicy.TokenAction action = GuardPolicy.TokenAction.NONE;
        address spender = address(0);
        uint256 amount = 0;
        if (data.length >= SELECTOR_SIZE) {
            bytes4 selector = CallViewReader.selectorOf(data);
            // Table T decides upgrades before anything else, never an entry (G.Q2, P8.1-P8.2).
            if (UpgradeSelectors.isUpgradeClass(selector)) return _checkUpgradeCall(to, value, data, path, selector);
            if (TokenSelectors.isRecognised(selector)) {
                (action, spender, amount) =
                    _policy.classifyTokenCall(to, selector, data.length, _tokenHeadWords(data), value, _permit2);
            }
        }
        if (action == GuardPolicy.TokenAction.REVOCATION) return;
        if (action == GuardPolicy.TokenAction.APPROVAL) {
            if (_config[ItemKeys.spender(to, spender)][0] == 0) revert SpenderNotAllowed(to, spender);
        } else if (action != GuardPolicy.TokenAction.APPROVAL_ONE) {
            _checkAllowed(to, value, data);
        }
        if (action != GuardPolicy.TokenAction.NONE) OutflowMap.add(to, amount);
        if (value != 0) OutflowMap.add(ETH, value);
    }

    /// @dev A T selector (ADR 0006 Phase 8 amendment): the target must be registered, and the call
    ///      must be a top-level signed Call with `value == 0` matching a matured UPGRADE item. It
    ///      executes once `now >= max(eta, queuedAt + upgradeDelay(current period))` (G.Q4), and the
    ///      bound implementation's code is re-checked (8.Q4). The item is consumed on success, and
    ///      no protected Safe state may change (mask 0).
    function _checkUpgradeCall(
        address to,
        uint256 value,
        CallViewReader.CallView memory data,
        ExecutionPath path,
        bytes4 selector
    ) private {
        uint256 period = _registeredPeriod(to, selector);
        if (path != ExecutionPath.SIGNED || _inBatchEntry || value != 0) revert UpgradeCallNotAllowed(to, selector);
        // Top-level only, so the view is the whole calldata (as for self-calls).
        bytes32 callHash = keccak256(abi.encode(to, Enum.Operation.Call, data.buf));
        bytes32 id = _pendingCalls[callHash];
        if (id == bytes32(0)) revert CallNotQueued(callHash);
        _requireExecutable(id);
        uint256 readyAt = _items[id].queuedAt + _upgradeDelay(period);
        if (block.timestamp < readyAt) revert NotMatured(id, uint64(readyAt));
        bytes32[5] storage words = _pendingWords[id];
        if (words[1] != bytes32(0)) _requireBoundCode(_addressOf(words[1]), words[2]);
        _selfCallMode = SelfCallMode.ITEM;
        _selfCallItem = id;
        _selfCallMask = 0;
    }

    /// @dev A top-level signed DelegateCall to anything but MultiSendCallOnly runs only as a matured
    ///      MIGRATION item for the exact `(to, DelegateCall, data)` (ADR 0015, G.Q1). Batch entries
    ///      can't be DelegateCalls (MultiSendDecoder), so the view is the whole calldata.
    function _checkMigration(address to, CallViewReader.CallView memory data) private {
        bytes32 id = _pendingCalls[keccak256(abi.encode(to, Enum.Operation.DelegateCall, data.buf))];
        if (id == bytes32(0)) revert DelegateCallNotAllowed(to);
        _requireExecutable(id);
        _requireBoundCode(to, _pendingWords[id][2]);
        _selfCallMode = SelfCallMode.MIGRATION;
        _selfCallItem = id;
        _selfCallMask = 0;
    }

    /// @dev The stored period of a registered authority; reverts if it isn't registered (G.Q2).
    function _registeredPeriod(address target, bytes4 selector) private view returns (uint256) {
        bytes32[5] storage words = _config[ItemKeys.authority(target)];
        if (words[0] == bytes32(0)) revert UpgradeTargetNotRegistered(target, selector);
        return uint256(words[1]);
    }

    /// @dev ADR 0011: `max(7 days, period + 24 hours)`. The period is at most 365 days (8.Q5).
    function _upgradeDelay(uint256 period) private pure returns (uint256) {
        uint256 withMargin = period + EXIT_MARGIN;
        return withMargin > UPGRADE_MIN_DELAY ? withMargin : UPGRADE_MIN_DELAY;
    }

    /// @dev 8.Q4: non-empty code with exactly the bound hash, and not an EIP-7702 designator.
    function _requireBoundCode(address account, bytes32 expected) private view {
        bytes32 actual = account.codehash;
        if (account.code.length == 0 || actual != expected) revert BoundCodeMismatch(account, expected, actual);
        if (account.code.length == DELEGATION_LENGTH && bytes3(account.code) == DELEGATION_PREFIX) {
            revert BoundCodeIsDelegation(account);
        }
    }

    function _addressOf(bytes32 word) private pure returns (address) {
        return address(uint160(uint256(word)));
    }

    /// @dev The first TOKEN_HEAD_WORDS head words the view holds, zero past its end. GuardPolicy
    ///      checks the exact length, so a zero filler is never taken for an argument.
    function _tokenHeadWords(CallViewReader.CallView memory data) private pure returns (uint256[3] memory words) {
        for (uint256 i = 0; i < TOKEN_HEAD_WORDS; i++) {
            uint256 offset = SELECTOR_SIZE + i * ABI_WORD;
            if (data.length < offset + ABI_WORD) break;
            words[i] = uint256(CallViewReader.word(data, offset));
        }
    }

    /// @dev Step 5 of the spec pipeline (ADR 0017, ADR 0025). Deny by default. It reads only storage
    ///      and the call's own bytes, never the target's code, so EIP-7702 delegation changes
    ///      nothing (A13).
    function _checkAllowed(address to, uint256 value, CallViewReader.CallView memory data) private view {
        uint256 n = data.length;
        if (n == 0) {
            if (_config[ItemKeys.valueRecipient(to)][0] == 0) revert RecipientNotAllowed(to, value);
            return;
        }
        if (n < SELECTOR_SIZE) revert CalldataTooShort(to, n);
        bytes4 selector = CallViewReader.selectorOf(data);
        bytes32[5] storage entry = _config[ItemKeys.allowEntry(to, selector)];
        uint256 header = uint256(entry[0]);
        if (header == 0) revert CallNotAllowed(to, selector);
        if (value != 0 && header & ConfigWords.ALLOW_VALUE == 0) revert ValueNotAllowed(to, selector, value);
        uint256 count = header & ConfigWords.COUNT_MASK;
        for (uint256 i = 0; i < count; i++) {
            uint8 index = uint8(header >> (ConfigWords.BYTE_BITS * (i + 1)));
            uint256 offset = SELECTOR_SIZE + uint256(index) * ABI_WORD;
            if (n < offset + ABI_WORD) revert ConstraintOutOfRange(to, selector, index, n);
            bytes32 actual = CallViewReader.word(data, offset);
            bytes32 expected = entry[i + 1];
            if (actual != expected) revert ConstraintViolated(to, selector, index, actual, expected);
        }
    }

    /// @dev Post-check comparison (ADR 0020). The singleton is read first, through the proxy's own
    ///      `masterCopy()`. The other fields are read through the Safe's getters only after that,
    ///      because before it the code answering them may be an attacker's.
    ///      `internal virtual` only so test subclasses can disable it. Nothing in `src/` may override
    ///      it (script/check-seam-overrides.sh).
    ///      Every field is read exactly once. With a matured item (ADR 0024 5.2), the fields in its
    ///      mask may differ; with `disableModule`, the module list must be exactly the pre-check list
    ///      minus that module (5.10). The post-hook clears both before a failed execution (5.9).
    function _compareProtectedState() internal view virtual {
        SelfCallMode mode = _selfCallMode;
        bytes32 expectedSingleton = _word(_expectedSingleton);
        if (mode == SelfCallMode.MIGRATION) {
            // ADR 0015: slot 0 may become only the bound singleton, whose code is re-checked, and only
            // with the module guard still this guard. The guard slot is compared below with mask 0,
            // and it held this guard at the pre-check, because the Safe called this guard.
            bytes32[5] storage words = _pendingWords[_selfCallItem];
            expectedSingleton = words[3];
            _requireBoundCode(_addressOf(words[3]), words[4]);
            bytes32 self = _word(address(this));
            bytes32 moduleGuard = SafeSlots.word(SAFE, SafeSlots.MODULE_GUARD_SLOT);
            if (moduleGuard != self) revert ProtectedStateChanged(ProtectedField.MODULE_GUARD, self, moduleGuard);
        }
        _requireUnchanged(ProtectedField.SINGLETON, expectedSingleton, _word(SafeSlots.masterCopy(SAFE)));
        uint256 mask = mode == SelfCallMode.ITEM ? _selfCallMask : 0;
        _compareField(mask, ProtectedField.GUARD, _snapGuard, SafeSlots.word(SAFE, SafeSlots.GUARD_SLOT));
        _compareField(
            mask, ProtectedField.MODULE_GUARD, _snapModuleGuard, SafeSlots.word(SAFE, SafeSlots.MODULE_GUARD_SLOT)
        );
        _compareField(
            mask,
            ProtectedField.FALLBACK_HANDLER,
            _snapFallbackHandler,
            SafeSlots.word(SAFE, SafeSlots.FALLBACK_HANDLER_SLOT)
        );
        address[] memory moduleList = SafeSlots.modules(SAFE);
        bytes32 modulesHash = keccak256(abi.encode(moduleList));
        if (mode == SelfCallMode.DISABLE_MODULE) {
            _requireExactRemoval(moduleList, modulesHash);
        } else {
            _compareField(mask, ProtectedField.MODULES, _snapModulesHash, modulesHash);
        }
        _compareField(mask, ProtectedField.OWNERS, _snapOwnersHash, SafeSlots.ownersHash(SAFE));
        _compareField(mask, ProtectedField.THRESHOLD, bytes32(_snapThreshold), bytes32(SafeSlots.threshold(SAFE)));
    }

    // ------------------------------------------------------------------------- queue (internal)

    /// @dev Queues an item: ETA = now + class delay; expires EXPIRY_WINDOW after the ETA; records the
    ///      key's current epoch (ADR 0023, D1 and D6).
    function _queue(ItemKind kind, bytes32 key, bytes memory payload) internal returns (bytes32 id) {
        id = _queueAt(kind, key, payload, _delay(kind));
    }

    /// @dev As `_queue`, with the delay given: upgrade and AUTHORITY items compute theirs (ADR 0011).
    function _queueAt(ItemKind kind, bytes32 key, bytes memory payload, uint256 delay) private returns (bytes32 id) {
        id = keccak256(abi.encode(kind, key, payload, _queueNonce++));
        uint64 eta = uint64(block.timestamp + delay);
        uint64 expiresAt = uint64(eta + EXPIRY_WINDOW);
        _items[id] = Item({
            kind: kind,
            status: ItemStatus.QUEUED,
            key: key,
            eta: eta,
            expiresAt: expiresAt,
            keyEpoch: _keyEpochs[key],
            queuedAt: uint64(block.timestamp),
            payloadHash: keccak256(payload)
        });
        emit Queued(id, kind, key, eta, expiresAt, payload);
    }

    /// @dev Advances `key`'s epoch, superseding every pending item queued for it before now (ADR 0023,
    ///      D6). Called by power-reducing changes from Phases 7 and 8.
    function _advanceKeyEpoch(bytes32 key) internal {
        uint64 epoch = ++_keyEpochs[key];
        emit KeyEpochAdvanced(key, epoch);
    }

    /// @dev Reverts unless the item is queued, matured, not expired and on its key's current epoch.
    function _requireExecutable(bytes32 id) internal view {
        Item storage item = _requireQueued(id);
        if (block.timestamp < item.eta) revert NotMatured(id, item.eta);
        if (block.timestamp >= item.expiresAt) revert ItemExpired(id, item.expiresAt);
        uint64 current = _keyEpochs[item.key];
        if (item.keyEpoch != current) revert ItemSuperseded(id, item.keyEpoch, current);
    }

    // ---------------------------------------------------------------------------------- internal

    /// @dev Hook prefix (ADR 0014, steps 1-3): caller check, then reentrancy, then path.
    function _enter(ExecutionPath path) private {
        if (msg.sender != SAFE) revert NotSafe(msg.sender);
        ExecutionPath active = _path;
        if (active != ExecutionPath.NONE) revert Reentrancy(active);
        _path = path;
    }

    /// @dev Post-hook prefix: caller check, then pairing with the matching pre-hook, then clear.
    function _exit(ExecutionPath path) private {
        if (msg.sender != SAFE) revert NotSafe(msg.sender);
        ExecutionPath active = _path;
        if (active != path) revert NoActiveExecution(path, active);
        _path = ExecutionPath.NONE;
    }

    /// @dev Config functions: callable only by the Safe, inside a signed-path execution (ADR 0007,
    ///      ADR 0023). Step 7 already rejects module-path and batch calls to the guard; this is the
    ///      check at the function itself.
    function _requireSignedPath() private view {
        if (msg.sender != SAFE) revert NotSafe(msg.sender);
        ExecutionPath active = _path;
        if (active != ExecutionPath.SIGNED) revert NotSignedPath(active);
    }

    /// @dev Step 4 (ADR 0010): all three refund fields must be zero. `handlePayment` runs only when
    ///      gasPrice > 0 (Safe.sol:196); gasToken and refundReceiver are banned as well, so the rule
    ///      reads simply.
    function _requireNoRefund(uint256 gasPrice, address gasToken, address refundReceiver) private pure {
        if (gasPrice != 0 || gasToken != address(0) || refundReceiver != address(0)) {
            revert RefundNotAllowed(gasPrice, gasToken, refundReceiver);
        }
    }

    /// @dev Step 5, R1 recognition (ADR 0014; I4.6). An escape-path transaction is exactly one
    ///      top-level `Call` with value 0 (refund fields were checked at step 4), and one of:
    ///        a. GUARD.queueEscape(target, codehash) or GUARD.cancelEscape(id), exact calldata length.
    ///           The function itself does the remaining checks.
    ///        b. SAFE.setModuleGuard(x) or SAFE.setGuard(x), clean ABI argument, where x has a pending
    ///           escape item. That item must be executable (matured, unexpired, current epoch) and x
    ///           must still pass the I4.20 target checks; `setGuard(x)` additionally requires the
    ///           module guard slot to already equal x (enforced order). Each failure reverts with its
    ///           own error. A matched `setGuard(x)` marks its item to be consumed in the post-hook,
    ///           only if the execution succeeds (D7).
    ///      Anything else, including a `setGuard`/`setModuleGuard` with no pending item, returns false
    ///      and takes the normal pipeline, where the post-check catches any guard-slot change. R1
    ///      never runs the batch decoder, the expected-singleton check, the snapshot or the policy
    ///      seams.
    function _isEscape(address to, uint256 value, bytes memory data, Enum.Operation operation) private returns (bool) {
        if (operation != Enum.Operation.Call || value != 0 || data.length < SELECTOR_SIZE) return false;
        bytes4 selector = MemoryReader.readBytes4(data, 0);

        if (to == address(this)) {
            return (selector == this.queueEscape.selector && data.length == TWO_ARG_CALLDATA)
                || (selector == this.cancelEscape.selector && data.length == ONE_ARG_CALLDATA);
        }
        if (to != SAFE || data.length != ONE_ARG_CALLDATA) return false;
        bool isSetGuard = selector == ISafe.setGuard.selector;
        if (!isSetGuard && selector != ISafe.setModuleGuard.selector) return false;

        uint256 word = MemoryReader.readUint256(data, SELECTOR_SIZE);
        if (word >> ADDRESS_BITS != 0) return false; // dirty address encoding: not an escape shape
        address target = address(uint160(word));
        bytes32 id = _pendingEscapes[target];
        if (id == bytes32(0)) return false;

        _requireExecutable(id);
        if (target != address(0)) _requireEscapeTarget(target, _escapes[id].codehash);
        if (isSetGuard) {
            address moduleGuard = address(uint160(uint256(SafeSlots.word(SAFE, SafeSlots.MODULE_GUARD_SLOT))));
            if (moduleGuard != target) revert EscapeOrderViolation(target, moduleGuard);
            _escapeToConsume = id;
        }
        return true;
    }

    /// @dev I4.20 (ADR 0023): the escape target must have the bound code and be a guard bound to this
    ///      Safe, or installing it would freeze the Safe permanently (every hook would revert NotSafe).
    ///      All three reads are STATICCALLs. Any failure (the call fails, return data shorter than 32
    ///      bytes, or a value that isn't a clean address or bool) reports `EscapeTargetNotBound`. A hostile
    ///      target can waste gas, for example with oversized return data. That is accepted: only signers
    ///      choose the target, and a failure fails closed (the item can't be queued or executed).
    function _requireEscapeTarget(address target, bytes32 codehash) private view {
        bytes32 actual = target.codehash;
        if (actual != codehash) revert EscapeCodehashMismatch(target, codehash, actual);

        (bool ok, uint256 reported) = _staticWord(target, abi.encodeCall(ISafeFirewallGuard.SAFE, ()));
        address reportedSafe = ok && reported >> ADDRESS_BITS == 0 ? address(uint160(reported)) : address(0);
        if (reportedSafe != SAFE) revert EscapeTargetNotBound(target, reportedSafe);
        if (
            !_supports(target, type(ITransactionGuard).interfaceId)
                || !_supports(target, type(IModuleGuard).interfaceId)
        ) {
            revert EscapeTargetNotBound(target, reportedSafe);
        }
    }

    function _supports(address target, bytes4 interfaceId) private view returns (bool) {
        (bool ok, uint256 result) = _staticWord(target, abi.encodeCall(IERC165.supportsInterface, (interfaceId)));
        return ok && result == 1;
    }

    /// @dev STATICCALL: success, then at least one ABI word of return data, then decode.
    function _staticWord(address target, bytes memory callData) private view returns (bool ok, uint256 word) {
        bytes memory ret;
        (ok, ret) = target.staticcall(callData);
        if (!ok || ret.length < ABI_WORD) return (false, 0);
        word = abi.decode(ret, (uint256));
    }

    /// @dev Step 6 (threat model R2): exactly a Call to the Safe itself, value 0 and empty data. The
    ///      refund fields were already required to be zero at step 4.
    function _isCancellation(address to, uint256 value, bytes memory data, Enum.Operation operation)
        private
        view
        returns (bool)
    {
        return to == SAFE && value == 0 && data.length == 0 && operation == Enum.Operation.Call;
    }

    /// @dev Step 7 (ADR 0018, I4.19): a call to the guard is rejected unless it is a single top-level
    ///      signed-path `Call` with value 0 to one of the closed list of Safe-callable guard functions.
    ///      On the module path every call to the guard is rejected (ADR 0014). Calldata shorter than 4
    ///      bytes reports a zero-padded selector.
    function _rejectCallToGuard(
        address to,
        uint256 value,
        bytes memory data,
        Enum.Operation operation,
        ExecutionPath path
    ) private view {
        if (to != address(this)) return;
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes4 selector = bytes4(data); // intended: first 4 bytes = selector
        if (path == ExecutionPath.SIGNED && operation == Enum.Operation.Call && value == 0 && _isSafeCallable(selector))
        {
            return;
        }
        revert GuardCallRejected(selector);
    }

    /// @dev The closed list of guard functions the Safe may call (I4.19). Hooks are never on it.
    function _isSafeCallable(bytes4 selector) private pure returns (bool) {
        return selector == ISafeFirewallGuard.queueEscape.selector
            || selector == ISafeFirewallGuard.cancelEscape.selector || selector == ISafeFirewallGuard.queue.selector
            || selector == ISafeFirewallGuard.execute.selector || selector == ISafeFirewallGuard.cancel.selector
            || selector == ISafeFirewallGuard.remove.selector || selector == ISafeFirewallGuard.lowerCaps.selector;
    }

    /// @dev Step 8 (ADR 0020, I2.23): catches a Safe that was already compromised before this
    ///      transaction. The comparison only catches changes made during it.
    function _requireExpectedSingleton() private view {
        address actual = SafeSlots.masterCopy(SAFE);
        address expected = _expectedSingleton;
        if (actual != expected) revert UnexpectedSingleton(actual, expected);
    }

    /// @dev Step 10 for batches (ADR 0003). Applies only to a DelegateCall to _multiSendCallOnly, the
    ///      only delegatecall `_checkCall` lets through on the signed path:
    ///      - the outer value must be zero (D2);
    ///      - the batch is decoded strictly;
    ///      - each inner call goes through the same per-call policy as a top-level Call. Inner calls to
    ///        the guard are always rejected, so config and escape calls are top-level only (ADR 0023 D3).
    ///      There are no fast paths for entries: R1 and R2 apply only to top-level transactions, so a
    ///      batch always gets the post-check.
    function _checkBatch(address to, uint256 value, bytes memory data, Enum.Operation operation) private {
        if (operation != Enum.Operation.DelegateCall || to != _multiSendCallOnly) return;
        if (value != 0) revert DelegateCallValueNotZero(value);

        MultiSendDecoder.Entry[] memory entries = _policy.decodeBatch(data, SAFE);
        _inBatchEntry = true;
        for (uint256 i = 0; i < entries.length; i++) {
            MultiSendDecoder.Entry memory entry = entries[i];
            if (entry.to == address(this)) revert GuardCallRejected(MultiSendDecoder.selectorOf(data, entry));
            if (entry.to == _multiSendCallOnly) revert NestedBatchNotAllowed(i);
            _checkCall(
                entry.to,
                entry.value,
                CallViewReader.CallView({buf: data, offset: entry.dataOffset, length: entry.dataLength}),
                Enum.Operation.Call,
                ExecutionPath.SIGNED
            );
        }
        _inBatchEntry = false;
    }

    /// @dev A top-level call's view: its whole calldata.
    function _wholeView(bytes memory data) private pure returns (CallViewReader.CallView memory) {
        return CallViewReader.CallView({buf: data, offset: 0, length: data.length});
    }

    // ------------------------------------------------------------------------- self-calls (internal)

    /// @dev The self-call rule (ADR 0016, ADR 0024). Called for every Call to SAFE that reached the
    ///      pipeline, so R1 shapes and the R2 cancellation have already been taken.
    ///      - Module path, batch entry, any value, or calldata shorter than 4 bytes: rejected (5.3, 5.13,
    ///        I5.7, I5.9).
    ///      - `disableModule`: immediate, canonical encoding (5.4, 5.10).
    ///      - A timelocked selector: a matured item for the exact calldata (5.1).
    ///      - Anything else, including setGuard/setModuleGuard without a pending escape: rejected (I5.8).
    ///      The selector classification and the canonical check run in GuardPolicy (ADR 0026).
    function _checkSelfCall(uint256 value, CallViewReader.CallView memory view_, ExecutionPath path) private {
        bytes4 selector = CallViewReader.paddedSelector(view_);
        if (path != ExecutionPath.SIGNED || _inBatchEntry || value != 0 || view_.length < SELECTOR_SIZE) {
            revert SelfCallNotAllowed(selector);
        }
        // Only a top-level signed call gets here, and its view is its whole calldata. If a batch entry
        // ever did, `buf` would be the whole MultiSend buffer: its hash matches no item and its
        // selector isn't a Safe function, so this fails closed.
        bytes memory data = view_.buf;
        (bool isDisable, uint256 mask, address prev, address module) = _policy.classifySelfCall(data);
        if (isDisable) {
            _selfCallMode = SelfCallMode.DISABLE_MODULE;
            _disablePrev = prev;
            _disableTarget = module;
            return;
        }

        bytes32 callHash = keccak256(abi.encode(SAFE, Enum.Operation.Call, data));
        bytes32 id = _pendingCalls[callHash];
        if (id == bytes32(0)) revert CallNotQueued(callHash);
        _requireExecutable(id);
        if (selector == ISafe.enableModule.selector && _snapModuleCount + 1 > SafeSlots.MAX_MODULES) {
            revert TooManyModules(SafeSlots.MAX_MODULES);
        }
        _selfCallMode = SelfCallMode.ITEM;
        _selfCallItem = id;
        _selfCallMask = mask;
    }

    /// @dev Post-hook, success only (ADR 0024 5.1, 5.8): consume the item, or advance the disabled
    ///      module's key epoch.
    function _settleSelfCall() private {
        SelfCallMode mode = _selfCallMode;
        if (mode == SelfCallMode.ITEM || mode == SelfCallMode.MIGRATION) {
            bytes32 id = _selfCallItem;
            Item storage item = _items[id];
            item.status = ItemStatus.EXECUTED;
            _clearPendingCall(id, item);
            // P8.10: the only write to `_expectedSingleton` after construction.
            if (mode == SelfCallMode.MIGRATION) _expectedSingleton = _addressOf(_pendingWords[id][3]);
            emit Executed(id, ItemKind.EXACT_CALL);
        } else if (mode == SelfCallMode.DISABLE_MODULE) {
            _advanceKeyEpoch(ItemKeys.module(_disableTarget));
        }
    }

    /// @dev ADR 0024 5.10: inserting the disabled module after `prev` must give back the pre-check list
    ///      (rebuilt in GuardPolicy, ADR 0026).
    ///      `success == true` means `prev` pointed at it, so this holds exactly when the new list is the
    ///      old one minus that module.
    function _requireExactRemoval(address[] memory list, bytes32 modulesHash) private view {
        (bool inserted, bytes32 restored) = _policy.restoredModulesHash(list, _disablePrev, _disableTarget);
        if (!inserted || restored != _snapModulesHash) {
            revert ProtectedStateChanged(ProtectedField.MODULES, _snapModulesHash, modulesHash);
        }
    }

    /// @dev An EXACT_CALL item's call hash is the first word GuardPolicy returned (G.Q1, 8.Q2).
    function _clearPendingCall(bytes32 id, Item storage item) private {
        if (item.kind != ItemKind.EXACT_CALL) return;
        bytes32 callHash = _pendingWords[id][0];
        if (_pendingCalls[callHash] == id) delete _pendingCalls[callHash];
    }

    function _bit(ProtectedField field) private pure returns (uint256) {
        return uint256(1) << uint8(field);
    }

    function _compareField(uint256 mask, ProtectedField field, bytes32 beforeValue, bytes32 afterValue) private pure {
        if (mask & _bit(field) == 0) _requireUnchanged(field, beforeValue, afterValue);
    }

    /// @dev Step 9 (ADR 0020). Safe to read through the Safe's getters: step 8 has just confirmed the
    ///      singleton.
    function _snapshotProtectedState() private {
        _snapGuard = SafeSlots.word(SAFE, SafeSlots.GUARD_SLOT);
        _snapModuleGuard = SafeSlots.word(SAFE, SafeSlots.MODULE_GUARD_SLOT);
        _snapFallbackHandler = SafeSlots.word(SAFE, SafeSlots.FALLBACK_HANDLER_SLOT);
        (_snapModulesHash, _snapModuleCount) = SafeSlots.modulesHashAndCount(SAFE);
        _snapOwnersHash = SafeSlots.ownersHash(SAFE);
        _snapThreshold = SafeSlots.threshold(SAFE);
    }

    /// @dev Post-hook step 4 (build plan): clear transient state once it has been compared.
    function _clearSnapshot() private {
        _snapGuard = bytes32(0);
        _snapModuleGuard = bytes32(0);
        _snapFallbackHandler = bytes32(0);
        _snapModulesHash = bytes32(0);
        _snapOwnersHash = bytes32(0);
        _snapThreshold = 0;
        _snapModuleCount = 0;
        _selfCallMode = SelfCallMode.NONE;
        _selfCallItem = bytes32(0);
        _selfCallMask = 0;
        _disablePrev = address(0);
        _disableTarget = address(0);
    }

    // ----------------------------------------------------------------------- outflows (internal)

    /// @dev Settle at the old rate, clamp, store (ADR 0012 amendment). `cap` fits 192 bits: a CAP
    ///      payload is checked at queue time, and `lowerCaps` never exceeds the stored cap.
    function _setCap(address token, uint256 cap) private {
        Bucket storage b = _buckets[token];
        (uint256 level, uint256 updatedAt) = BucketMath.settle(b.cap, b.level, b.updatedAt, block.timestamp, cap);
        // forge-lint: disable-next-line(unsafe-typecast)
        b.cap = uint192(cap); // intended: within 192 bits, see above
        // forge-lint: disable-next-line(unsafe-typecast)
        b.level = uint192(level); // intended: level <= cap
        b.updatedAt = uint64(updatedAt);
        emit CapSet(token, cap, level);
    }

    /// @dev Post-check, success only (ADR 0005, ADR 0012): one debit per token for the whole
    ///      execution, a batch included. BucketMath reverts for an uncapped token or a total above
    ///      the settled level, which reverts the whole execution. No policy call (ADR 0026 P.Q1).
    function _debitOutflows() private {
        uint256 n = OutflowMap.count();
        for (uint256 i = 0; i < n; i++) {
            (address token, uint256 amount) = OutflowMap.at(i);
            Bucket storage b = _buckets[token];
            (uint256 level, uint256 updatedAt) =
                BucketMath.debit(token, b.cap, b.level, b.updatedAt, block.timestamp, amount);
            // forge-lint: disable-next-line(unsafe-typecast)
            b.level = uint192(level); // intended: level <= cap
            b.updatedAt = uint64(updatedAt);
            emit OutflowDebited(token, amount, level);
        }
    }

    function _consumeEscape(bytes32 id) private {
        _items[id].status = ItemStatus.EXECUTED;
        _clearPendingEscape(id);
        emit Executed(id, ItemKind.ESCAPE);
    }

    function _cancel(bytes32 id, Item storage item, address by) private {
        item.status = ItemStatus.CANCELLED;
        emit Cancelled(id, item.kind, by);
    }

    function _clearPendingEscape(bytes32 id) private {
        address target = _escapes[id].target;
        if (_pendingEscapes[target] == id) delete _pendingEscapes[target];
    }

    function _requireQueued(bytes32 id) private view returns (Item storage item) {
        item = _items[id];
        if (item.status != ItemStatus.QUEUED) revert ItemNotQueued(id, item.status);
    }

    /// @dev Queued and not yet expired: still able to execute (one pending escape per target).
    function _isLive(bytes32 id) private view returns (bool) {
        Item storage item = _items[id];
        return item.status == ItemStatus.QUEUED && block.timestamp < item.expiresAt;
    }

    /// @dev Only queueEscape and the guardian change reach here (the harness also queues config
    /// kinds); exact calls and config items pass their delay to _queueAt.
    function _delay(ItemKind kind) private pure returns (uint256) {
        if (kind == ItemKind.ESCAPE) return ESCAPE_DELAY;
        if (kind == ItemKind.GUARDIAN_CHANGE) return GUARDIAN_DELAY;
        return CONFIG_DELAY;
    }

    /// @dev ADR 0023, D5: the guardian is non-zero and never the guard itself.
    function _requireValidGuardian(address candidate) private view {
        if (candidate == address(0) || candidate == address(this)) revert InvalidGuardian(candidate);
    }

    function _requireUnchanged(ProtectedField field, bytes32 beforeValue, bytes32 afterValue) private pure {
        if (beforeValue != afterValue) revert ProtectedStateChanged(field, beforeValue, afterValue);
    }

    function _word(address a) private pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    /// @dev Exposed only through the test harness (invariant I1.8). No production getter.
    function _activePath() internal view returns (ExecutionPath) {
        return _path;
    }
}
