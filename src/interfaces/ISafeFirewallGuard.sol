// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ITransactionGuard, IModuleGuard} from "./ISafeGuards.sol";

/// @title ISafeFirewallGuard
/// @notice Transaction guard and module guard for a single Safe v1.5.0 (ADR 0001, ADR 0007).
interface ISafeFirewallGuard is ITransactionGuard, IModuleGuard {
    /// @notice Full guard configuration. Passed to the constructor only; there is no initializer,
    ///         so the CREATE2 address commits to every field (ADR 0007).
    /// @dev Fields are added phase by phase. Phase 1 holds only the bound Safe and the canonical
    ///      addresses (ADR 0013).
    struct FirewallConfig {
        address safe;
        /// @dev The singleton the Safe must run on (ADR 0020, I2.23). It changes only when a
        ///      timelocked migration item executes (ADR 0015).
        address singleton;
        address multiSendCallOnly;
        address permit2;
        /// @dev Cancel-only guardian (ADR 0008). Required, never removable, != the guard (ADR 0023, D5).
        address guardian;
        /// @dev The shared, stateless GuardPolicy (ADR 0026). Its codehash must equal
        ///      `keccak256(type(GuardPolicy).runtimeCode)`.
        address policy;
    }

    /// @notice Kinds of timelocked items (ADR 0023). Later phases append kinds.
    enum ItemKind {
        ESCAPE, // guard removal or replacement (ADR 0014), 72h
        GUARDIAN_CHANGE, // guardian replacement (ADR 0008), 48h
        ALLOW_ENTRY, // allowlist entry: add or whole-entry replacement (ADR 0025), 48h
        EXACT_CALL, // timelocked exact call; a self-call is target == SAFE (ADR 0024, ADR 0026), 72h
        VALUE_RECIPIENT, // value recipient for empty-calldata transfers (ADR 0017, ADR 0025), 48h
        SPENDER, // approval spender for one token (ADR 0004 amendment), 48h
        CAP, // outflow cap for one token; address(0) is ETH (ADR 0012 amendment), 48h
        AUTHORITY // upgrade authority and its withdrawal period (ADR 0025 Phase 8 amendment); 48h, or
        // upgradeDelay(stored period) for a lowering (ADR 0011 amendment)
    }

    /// @notice Key families (ADR 0023 D6 amendment). Every timelock key is
    ///         `keccak256(abi.encode(family, fields...))`, so keys of different families never
    ///         collide. Separate from `ItemKind`: `MODULE` is a family but not a kind.
    enum KeyFamily {
        ESCAPE, // no fields
        GUARDIAN, // no fields
        MODULE, // (module)
        EXACT_CALL, // (target, operation, data)
        ALLOW_ENTRY, // (target, selector)
        VALUE_RECIPIENT, // (target)
        SPENDER, // (token, spender)
        CAP, // (token)
        AUTHORITY, // (authority): registry items, advanced by raises and deregistration (8.Q1)
        UPGRADE // (target): every upgrade item for the target, advanced by deregistration (8.Q1)
    }

    /// @notice One allowlist constraint: head word `index` (calldata offset `4 + 32 * index`) must
    ///         equal `value` exactly, compared as a raw word (ADR 0025 §1).
    struct Constraint {
        uint8 index;
        bytes32 value;
    }

    enum ItemStatus {
        NONE,
        QUEUED,
        EXECUTED,
        CANCELLED,
        EXPIRED
    }

    /// @notice A timelocked item. Executable while `eta <= now < expiresAt` and its key epoch is current.
    struct Item {
        ItemKind kind;
        ItemStatus status;
        bytes32 key;
        uint64 eta;
        uint64 expiresAt;
        uint64 keyEpoch;
        uint64 queuedAt; // G.Q4: upgrades re-check queuedAt + upgradeDelay(current period)
        bytes32 payloadHash;
    }

    /// @notice Which execution path is currently being guarded (ADR 0007).
    enum ExecutionPath {
        NONE,
        SIGNED,
        MODULE
    }

    /// @notice Protected Safe fields compared by the post-check, in comparison order (ADR 0020).
    enum ProtectedField {
        SINGLETON,
        GUARD,
        MODULE_GUARD,
        FALLBACK_HANDLER,
        MODULES,
        OWNERS,
        THRESHOLD
    }

    // ---- timelock events (ADR 0023): enough for the alert bot to work from events alone ----

    event Queued(
        bytes32 indexed id, ItemKind indexed kind, bytes32 indexed key, uint64 eta, uint64 expiresAt, bytes payload
    );
    event Executed(bytes32 indexed id, ItemKind indexed kind);
    event Cancelled(bytes32 indexed id, ItemKind indexed kind, address indexed by);
    event Expired(bytes32 indexed id, ItemKind indexed kind);
    event KeyEpochAdvanced(bytes32 indexed key, uint64 epoch);
    event GuardianChanged(address indexed previous, address indexed current);

    // ---- outflows (ADR 0004, ADR 0012) ----

    /// @notice A successful execution debited `amount` of `token` (`address(0)` is ETH).
    event OutflowDebited(address indexed token, uint256 amount, uint256 levelAfter);
    /// @notice A cap was stored, by an executed CAP item or by `lowerCaps`, with the settled level.
    event CapSet(address indexed token, uint256 cap, uint256 level);

    /// @notice A hook was called by an address other than the bound Safe (ADR 0007).
    error NotSafe(address caller);

    // ---- timelock errors (ADR 0023) ----

    /// @notice A config function was called outside a signed-path execution (ADR 0007, ADR 0023).
    error NotSignedPath(ExecutionPath active);
    error NotGuardian(address caller);
    /// @notice A guardian must be non-zero and not the guard itself (ADR 0023, D5).
    error InvalidGuardian(address guardian);
    error ItemNotQueued(bytes32 id, ItemStatus status);
    error WrongItemKind(bytes32 id, ItemKind expected, ItemKind actual);
    /// @notice Escape items are cancelled with `cancelEscape` (R1), not `cancel`.
    error EscapeRequiresCancelEscape(bytes32 id);
    error NotMatured(bytes32 id, uint64 eta);
    error ItemExpired(bytes32 id, uint64 expiresAt);
    error NotExpiredYet(bytes32 id, uint64 expiresAt);
    /// @notice The item's key epoch is older than the key's current epoch (ADR 0023, D6).
    error ItemSuperseded(bytes32 id, uint64 itemEpoch, uint64 currentEpoch);
    error GuardianCannotCancel(bytes32 id, ItemKind kind);
    error EscapeAlreadyPending(address target, bytes32 id);
    /// @notice I4.20: the escape target isn't a guard bound to this Safe (ADR 0023).
    error EscapeTargetNotBound(address target, address reportedSafe);
    error EscapeCodehashMismatch(address target, bytes32 expected, bytes32 actual);
    /// @notice setGuard(x) before the module guard slot equals x (ADR 0014).
    error EscapeOrderViolation(address target, address moduleGuard);

    // ---- self-calls (ADR 0016, ADR 0024) ----

    /// @notice A call to the Safe itself that no rule permits (I5.7-I5.9, I5.11-I5.13). Calldata shorter
    ///         than 4 bytes reports a zero-padded selector.
    error SelfCallNotAllowed(bytes4 selector);
    /// @notice A timelocked call with no queued item for this exact call (I5.1).
    ///         `callHash = keccak256(abi.encode(target, operation, data))` (ADR 0026, G.Q1).
    error CallNotQueued(bytes32 callHash);
    /// @notice An item for this exact call is already queued (I5.3).
    error CallAlreadyPending(bytes32 callHash, bytes32 id);
    /// @notice An EXACT_CALL payload whose call has no delay class: before Phase 8, anything but a
    ///         Safe self-call (`Call`) to one of the six timelocked functions (I5.16, ADR 0024).
    error CallNotTimelocked(address target, uint8 operation, bytes4 selector);
    /// @notice Self-call calldata with the wrong ABI length or a dirty address word (I5.16).
    error SelfCallNotCanonical(bytes4 selector);

    // ---- generic queue / execute (ADR 0026, S.Q1) ----

    /// @notice `queue` with a kind that has no `queue` path (ESCAPE uses `queueEscape`, R1).
    error KindNotQueueable(ItemKind kind);
    /// @notice `execute` on a kind that isn't executed through `execute`: ESCAPE runs as the
    ///         `setGuard` transaction and EXACT_CALL as the exact call itself (ADR 0023, D2).
    error KindNotExecutable(bytes32 id, ItemKind kind);
    /// @notice A `queue` or `remove` payload that isn't the one canonical ABI encoding for its kind.
    error PayloadNotCanonical(ItemKind kind, uint256 length);
    /// @notice `remove` with a kind that has no immediate removal (escapes: `cancelEscape` only).
    error KindNotRemovable(ItemKind kind);

    // ---- allowlist (ADR 0017, ADR 0025) ----

    /// @notice A call with at least 4 bytes of calldata and no entry for (target, selector) (A1).
    error CallNotAllowed(address target, bytes4 selector);
    /// @notice An empty-calldata call to a target that isn't a value recipient (A4).
    error RecipientNotAllowed(address target, uint256 value);
    /// @notice `value > 0` on an entry without `allowValue` (A4).
    error ValueNotAllowed(address target, bytes4 selector, uint256 value);
    /// @notice Calldata of 1-3 bytes (A5).
    error CalldataTooShort(address target, uint256 length);
    /// @notice Calldata too short to hold the constrained head word `index` (A2).
    error ConstraintOutOfRange(address target, bytes4 selector, uint8 index, uint256 length);
    /// @notice Head word `index` differs from the entry's required value (A2).
    error ConstraintViolated(address target, bytes4 selector, uint8 index, bytes32 actual, bytes32 expected);
    /// @notice A forbidden entry target or value recipient, rejected at queue time (A7, ADR 0025 §3).
    error TargetForbidden(address target);

    // ---- outflows (ADR 0004, ADR 0005, ADR 0012, Phase 7 amendments) ----

    /// @notice A recognised token call without its canonical length (68 bytes, 100 for
    ///         `transferFrom`), with a dirty address word, or with a `setApprovalForAll` bool other
    ///         than 0 or 1.
    error OutflowNotCanonical(address target, bytes4 selector, uint256 length);
    /// @notice An approval of `type(uint256).max` (ADR 0004).
    error UnlimitedApproval(address token, address spender);
    /// @notice Any non-zero approval to PERMIT2 (ADR 0004, V7).
    error Permit2ApprovalRejected(address token, uint256 amount);
    /// @notice `setApprovalForAll(operator, true)`: a hard reject in v1 (ADR 0004).
    error ApprovalForAllRejected(address token, address operator);
    /// @notice An approval to a spender with no SPENDER item for this token (ADR 0004 amendment).
    error SpenderNotAllowed(address token, address spender);
    /// @notice An ALLOW_ENTRY for an approval selector, which the approval rule decides (O16).
    error SelectorReserved(bytes4 selector);
    /// @notice A counted call on a token whose cap is 0 (P2, O1).
    error TokenNotCapped(address token);
    /// @notice A transaction's total for `token` is above the settled bucket level (ADR 0012).
    error OutflowExceedsCap(address token, uint256 amount, uint256 level);
    /// @notice A transaction touched more than `max` distinct tokens, ETH included (ADR 0005).
    error TooManyTokens(uint256 max);
    /// @notice A single counted amount above `type(uint192).max`, which no cap can allow. Rejected
    ///         before summing, so a total of at most 32 entries can't overflow (7.Q5 fix).
    error AmountTooLarge(address token, uint256 amount);
    /// @notice A CAP item above `type(uint192).max`.
    error CapTooLarge(address token, uint256 cap);
    /// @notice `lowerCaps` with a cap above the current one.
    error CapNotLower(address token, uint256 current, uint256 requested);
    /// @notice An array argument or payload with 0 or more than 32 items (ADR 0023 D3 amendment).
    error ArrayLengthInvalid(uint256 length);
    /// @notice `lowerCaps` with arrays of different lengths.
    error ArrayLengthMismatch(uint256 tokens, uint256 caps);

    // ---- Phase 8: upgrades and migration (ADR 0006, 0011, 0015 amendments) ----

    /// @notice A T selector on a target that isn't a registered authority (G.Q2, fail closed), or
    ///         an upgrade queued for one.
    error UpgradeTargetNotRegistered(address target, bytes4 selector);
    /// @notice A T selector on a registered authority outside a top-level signed call with
    ///         `value == 0` (P8.1).
    error UpgradeCallNotAllowed(address target, bytes4 selector);
    /// @notice Upgrade calldata that isn't the canonical encoding for its selector (8.Q2).
    error UpgradeCallNotCanonical(bytes4 selector, uint256 length);
    /// @notice Bound code is missing or has another `extcodehash` (8.Q4).
    error BoundCodeMismatch(address account, bytes32 expected, bytes32 actual);
    /// @notice Bound code is an EIP-7702 delegation designator (8.Q4).
    error BoundCodeIsDelegation(address account);
    /// @notice A withdrawal period over 365 days (8.Q5).
    error PeriodTooLarge(uint256 period);

    /// @notice A signed transaction set a gas refund field (ADR 0010).
    error RefundNotAllowed(uint256 gasPrice, address gasToken, address refundReceiver);

    /// @notice A signed transaction delegatecalled something other than `MULTISEND_CALL_ONLY` (ADR 0003).
    error DelegateCallNotAllowed(address to);

    /// @notice A module transaction used `DelegateCall`, which is never allowed on the module path.
    error ModuleDelegateCallNotAllowed(address to);

    /// @notice A protected Safe field differs between pre-check and post-check (ADR 0020).
    ///         Encodings:
    ///         - the singleton: `bytes32(uint256(uint160(a)))`, as read from `masterCopy()`;
    ///         - slot-backed fields (guard, module guard, fallback handler): the raw 32-byte slot
    ///           word, which for a clean address equals that same encoding;
    ///         - the module and owner lists: `keccak256(abi.encode(list))`;
    ///         - the threshold: `bytes32(threshold)`.
    error ProtectedStateChanged(ProtectedField field, bytes32 beforeValue, bytes32 afterValue);

    /// @notice The Safe has more than `max` modules, or the module list contains a cycle. The read is
    ///         bounded at `max + 1` entries either way (ADR 0020).
    error TooManyModules(uint256 max);

    /// @notice The module list ended without reaching the sentinel. `next` is where the read stopped (ADR 0020).
    error ModuleListNotTerminated(address next);

    /// @notice The Safe's singleton, read from the proxy's `masterCopy()`, is not the expected one. This
    ///         catches a Safe that was already compromised before this transaction (ADR 0020, I2.23).
    error UnexpectedSingleton(address actual, address expected);

    // ---- MultiSendCallOnly batch decoding (ADR 0003): one accepted encoding per batch ----

    /// @notice The delegatecall to MULTISEND_CALL_ONLY doesn't call `multiSend(bytes)`.
    error MultiSendBadSelector(bytes4 selector);

    /// @notice The `multiSend(bytes)` ABI wrapper isn't canonical: the offset word isn't 0x20, or
    ///         `data.length != 4 + 32 + 32 + ceil32(declaredLength)`.
    error MultiSendNotCanonical(uint256 offsetWord, uint256 declaredLength, uint256 dataLength);

    /// @notice A byte of the ABI padding after the packed transactions isn't zero (ADR 0003, D3).
    error MultiSendPaddingNotZero(uint256 position);

    /// @notice The batch contains no transactions.
    error EmptyBatch();

    /// @notice The entry at `entryOffset` (relative to the packed transactions) doesn't fit: the
    ///         85-byte header or its data runs past the end, so entries don't tile the buffer exactly.
    error MultiSendMalformed(uint256 entryOffset);

    /// @notice Inner entry `index` has an operation byte other than 0 (Call). Byte 1 (DelegateCall) is
    ///         rejected by the guard itself (ADR 0003).
    error InnerOperationNotAllowed(uint256 index, uint8 operation);

    /// @notice The batch has more than `max` inner calls (ADR 0003, D1).
    error TooManyBatchCalls(uint256 max);

    /// @notice Inner entry `index` calls MULTISEND_CALL_ONLY itself (ADR 0003, D4).
    error NestedBatchNotAllowed(uint256 index);

    /// @notice A delegatecall carried a non-zero `value`, which Executor ignores (ADR 0003, D2).
    error DelegateCallValueNotZero(uint256 value);

    /// @notice A constructor argument that must be non-zero was zero.
    error ZeroAddress(string field);

    /// @notice `config.policy` doesn't hold the reviewed GuardPolicy code (ADR 0026).
    error PolicyCodehashMismatch(address policy, bytes32 actual, bytes32 expected);

    /// @notice A pre-hook was entered while another guarded execution was active (ADR 0005).
    error Reentrancy(ExecutionPath active);

    /// @notice A post-hook ran without a matching pre-hook on the same path. Defence in depth only;
    ///         the real control is the `to == GUARD` rule (ADR 0018).
    error NoActiveExecution(ExecutionPath expected, ExecutionPath active);

    /// @notice A Safe call targeted the guard with a selector that is not a permitted config or
    ///         escape function (ADR 0018).
    error GuardCallRejected(bytes4 selector);

    /// @notice The Safe this guard is bound to.
    function SAFE() external view returns (address);

    // ---- timelock (ADR 0002, 0008, 0011, 0014, 0023) ----

    /// @notice Queue guard removal (`target == 0`) or replacement. Signed path, R1 (ADR 0014).
    function queueEscape(address target, bytes32 codehash) external returns (bytes32 id);

    /// @notice Cancel an escape item. Signed path, R1 (ADR 0008, 0014).
    function cancelEscape(bytes32 id) external;

    /// @notice Queue a timelocked item. Signed path. `payload` is the canonical ABI encoding for
    ///         `kind` (ADR 0026, S.Q1):
    ///         - GUARDIAN_CHANGE (48h): `abi.encode(address newGuardian)`. The guardian can't cancel it.
    ///         - EXACT_CALL (72h): `abi.encode(address target, Enum.Operation operation, bytes data)`.
    ///           The signers later sign exactly that call (ADR 0024, 5.1).
    ///         - ALLOW_ENTRY (48h): `abi.encode(address target, bytes4 selector, bool allowValue,
    ///           Constraint[] constraints)`, at most 4 constraints (ADR 0025).
    ///         - VALUE_RECIPIENT (48h): `abi.encode(address target)`.
    ///         - SPENDER (48h): `abi.encode(address token, address spender)`.
    ///         - CAP (48h): `abi.encode(address token, uint256 cap)`, `address(0)` for ETH, cap at most
    ///           `type(uint192).max`. Executing it settles the bucket at the old rate and clamps.
    ///         Entry targets, value recipients, spenders and their tokens may not be SAFE, the guard,
    ///         address(0), MULTISEND_CALL_ONLY or PERMIT2 (ADR 0025 §3). An ALLOW_ENTRY may not use
    ///         an approval selector (O16).
    function queue(ItemKind kind, bytes calldata payload) external returns (bytes32 id);

    /// @notice Execute a matured GUARDIAN_CHANGE or config item. Signed path only (ADR 0023, D2).
    function execute(bytes32 id) external;

    /// @notice Immediately remove 1-32 items of one kind. Payloads: ALLOW_ENTRY
    ///         `abi.encode((address target, bytes4 selector)[])`, VALUE_RECIPIENT
    ///         `abi.encode(address[])`, SPENDER `abi.encode((address token, address spender)[])`.
    ///         Signed path only. Advances each key's epoch and emits `KeyEpochAdvanced` even if
    ///         nothing was stored (ADR 0025 amendments, ADR 0023 D3 amendment).
    function remove(ItemKind kind, bytes calldata payload) external;

    /// @notice Immediately lower the caps of 1-32 tokens. Each new cap must be <= the current one.
    ///         Settles at the old rate, clamps the level, and advances the token's CAP epoch, which
    ///         supersedes pending CAP items (ADR 0012 amendment). Signed path only.
    function lowerCaps(address[] calldata tokens, uint256[] calldata caps) external;

    /// @notice Cancel an item. The Safe (signed path) may cancel any non-escape item. The guardian,
    ///         calling directly, may cancel any item except escapes and guardian changes (ADR 0008).
    function cancel(bytes32 id) external;

    /// @notice Mark an item expired. Anyone; only after expiry; a no-op if already expired (ADR 0023, D4).
    function markExpired(bytes32 id) external;

    /// @notice The only view besides `SAFE()` (lever 2, ADR 0026 budget rule): an item's full state.
    function getItem(bytes32 id) external view returns (Item memory);
}
