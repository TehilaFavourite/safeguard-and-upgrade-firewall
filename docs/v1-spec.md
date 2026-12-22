# v1 Spec: Safe Upgrade Firewall

**Target:** Safe v1.5.0, Ethereum mainnet, ETH and ERC-20. One guard per Safe, deployed by a factory,
with the Safe address immutable (ADR 0001, 0007, 0009).

**Principles:** P1 means an action is fast only if it reduces power and cannot reduce the signers'
ability to reach the threshold; everything else is timelocked (ADR 0016). P2 means deny by
default.

## Hooks (both paths, same pipeline)
| Rule | Where |
|---|---|
| Revert unless `msg.sender == safe` | all four hooks |
| Transient reentrancy flag: checked on entry, set in the pre-check, cleared in the post-check. Records which path is active (signed or module). | all four hooks (ADR 0005, 0007) |
| Refund fields zero, **before** R1 and R2 | signed pre-check (ADR 0010, 0014) |
| Escape path: exactly one top-level call (ADR 0014). Fast return before any policy runs on the signed path; **rejected** on the module path. | both pre- and post-check (R1) |
| Cancellation (Call to the Safe itself, value 0, empty data, no refund fields) always passes | pre-check (R2) |
| Config calls on the module path are rejected | module pre-check (ADR 0014) |

**Pre-hook order** (ADR 0014):
1. caller check;
2. reentrancy;
3. path flag;
4. refund fields zero;
5. R1 escape;
6. R2 cancellation;
7. reject other calls to `GUARD` (ADR 0018);
8. expected singleton (ADR 0020);
9. protected-state snapshot;
10. policy pipeline.

**Post-hook order:**
1. R1 fast return (driven by a transient marker);
2. compare slots against the snapshot;
3. if `success`, settle and debit the token buckets;
4. clear transient state.

**Transient state:** value types use typed `transient` variables. Per-token totals use the single
assembly library (keyed map plus bounded list, at most 8 tokens per transaction, `TooManyTokens`
above that) (ADR 0005).

## Pre-check policy pipeline (every call, including each inner batch call)
1. **Refunds:** `gasPrice == 0`, `gasToken == 0`, `refundReceiver == 0` (ADR 0010). This runs in
   the hook prefix, before R1 (ADR 0014), and applies to every signed transaction.
2. **Delegatecall:** only the pinned v1.5.0 `MultiSendCallOnly`. Plain `MultiSend` is rejected.
   Modules may never delegatecall.
3. **Batch decoding:** canonical ABI wrapper, strict tiling, every `dataLength` in bounds, no
   trailing bytes, operation byte must be `0`. Normalize `to = 0` to the Safe. Empty batches are
   rejected (ADR 0003).
4. **Self-calls** (ADR 0016, ADR 0024), in the `_checkCall` seam:
   - `disableModule` is immediate on the signed path only: top-level (so one per Safe transaction),
     canonical calldata (exactly 68 bytes, clean `prev` and `m` words). It is rejected on the module
     path. On success it advances the key epoch for that module in the post-hook, superseding any
     pending `enableModule` of it (I5.17, ADR 0024 5.7, 5.8, 5.10);
   - `enableModule`, `setFallbackHandler`, `changeThreshold`, `addOwnerWithThreshold`,
     `removeOwner` and `swapOwner` are allowed only as matured exact-call items (ADR 0024, ADR 0026),
     queued with `queue(EXACT_CALL, abi.encode(SAFE, Call, data))`. The signers sign the exact
     calldata, which is matched by `keccak256(abi.encode(SAFE, Call, data))`. Top-level only,
     consumed on success;
   - `setGuard` and `setModuleGuard` are allowed only through the escape path (ADR 0014):
     `setModuleGuard(x)` first, and `setGuard(x)` only once the module guard slot equals `x`.
     Otherwise they are rejected at the pre-check;
   - **every other self-call is rejected** (`SelfCallNotAllowed`): other selectors, views
     included; 1-3 byte calldata; and any `value > 0` to `SAFE`, whatever the calldata (I5.9).
     `SAFE` is never an allowlist target;
   - **every self-call inside a batch is rejected.** An entry with `to == 0` is normalized to
     `SAFE` and counts as a self-call (I5.7);
   - **on the module path every call to `SAFE` is rejected**, before any item lookup (ADR 0024 5.13).
5. **Allowlist** (ADR 0017, 0018, 0025):
   - selector entries are (target, selector, allowValue), deny by default, and apply only when
     calldata is at least 4 bytes;
   - empty-calldata value transfers use `valueRecipient[target]`;
   - calldata of 1–3 bytes is rejected;
   - `value > 0` requires `allowValue`;
   - entries constrain free parameters such as the recipient: at most 4 constraints, each
     (word index, required 32-byte value), compared as raw head words; calldata shorter than
     `4 + 32*(max index + 1)` is rejected; a parameter inside dynamic data can't be constrained,
     so such a selector is not allowlisted (ADR 0025);
   - adding or changing an entry is a timelocked whole-entry replacement: `queue(ALLOW_ENTRY,
     payload)` or `queue(VALUE_RECIPIENT, payload)`, 48h, then `execute(id)`;
   - `remove(kind, payload)` is immediate for the removable kinds (`KindNotRemovable` otherwise; never
     for escapes). It advances the key's epoch and emits `KeyEpochAdvanced`, even when nothing was
     stored (ADR 0025 amendment);
   - keys are `keccak256(abi.encode(family, fields...))` for every key family, so families never
     collide (ADR 0023 D6 amendment);
   - entries authorise only `Call` (A14). No decision depends on the target's code, so EIP-7702
     delegation changes nothing (A13);
   - `SAFE`, `GUARD`, `address(0)`, `MULTISEND_CALL_ONLY` and `PERMIT2` are never targets or value
     recipients, rejected at queue time (ADR 0025);
   - policy reads calldata through a `CallView` (ADR 0020 amendment): batch entries are not copied;
   - **`to == GUARD`** is rejected unless the selector is a guard config or escape function. Hook
     selectors are always rejected, and `GUARD` is never an allowlisted target (ADR 0018).
6. **Upgrade-class calls** (upgrades, beacon upgrades, admin transfers, role grants) are allowed
   only as matured items. The item binds the implementation address, its `extcodehash` and the
   hash of the initializer calldata, all re-checked. Delay ≥ the proxy's withdrawal period
   (ADR 0006).
7. **Outflow caps:** per token, no oracle. Token bucket: capacity = cap, refilling linearly at
   cap per 24h (ADR 0012). Unconfigured tokens have cap 0. ETH
   `value` counts. Approvals count in full at approval time. Unlimited approvals are rejected.
   Spenders must be allowlisted, except that `approve(_, 0)` and `approve(_, 1)` skip the spender
   allowlist (1 still counts against the bucket). Permit2 is never allowlisted: `approve(Permit2, 0)`
   passes, and any non-zero approval to Permit2 is rejected. `setApprovalForAll(op, true)` is a
   hard reject. Exact-match revocations pass and
   are not counted. The running total accumulates across a batch (ADR 0004).
   - Order per call (ADR 0004 Phase 7 amendment): exact revocation (passes) → approval rule
     (`approve`/`increaseAllowance`: SPENDER item, except `approve(_, 1)`) → otherwise the
     allowlist. `transfer`/`transferFrom` need an entry and are counted; `value > 0` counts
     against the ETH bucket (`address(0)`).
   - Counted calls need their canonical length and clean address words (`OutflowNotCanonical`).

## Post-check
- Invariants unchanged unless a matured item authorized the change: singleton, guard, module guard,
  fallback handler, module list, owners, threshold.
- **Read order (ADR 0020):** the singleton is read via the proxy's `masterCopy()` and compared
  first. The other fields are read through the Safe's getters only after that.
- **Module list:** at most `MAX_MODULES = 16`; above that, `TooManyModules`.
- **Authorized self-calls (ADR 0024):** when `success == true`, a matured timelocked item may change
  only its function's fields (field mask), and `disableModule` must produce exactly the pre-check
  module list minus that module. When `success == false`, every protected field must be unchanged
  (5.9). Item keys: `keccak256(abi.encode(target, operation, data))`, except `enableModule(m)`, keyed by module `m` (5.11; ADR 0026).
- **R2 cancellation:** skips the comparison.
- **Outflow:** if `success == true`, check the per-token totals (passed from the pre-check through
  transient storage) against the bucket level, then debit. Revert if a total exceeds the level
  (ADR 0005, 0012).
- **Bound:** at most cap per transaction (a batch counts as one), and at most 2× cap in any 24h
  period.

## Config and timelock
- Config changes are queued, then executed after the delay. Cancellation is possible. Enforced
  inside the guard's own functions (ADR 0002).
- Queuing and executing require the signed path. Modules cannot do either.
- **Cancel rights (ADR 0008).**
  - The guardian can cancel anything except escape-path items and guardian removal or replacement.
  - Signers (signed path) can cancel everything; signer-cancel sits in the R1 minimal path.
- **The alert bot** has two sources:
  - guard events (`Queued` with countdown, executions, cancellations, expiry, guardian actions,
    cap near-exhaustion);
  - failed transactions to the Safe. Each one is re-run with `eth_call` at the parent block to get
    the revert data, which is decoded against the guard's custom errors. A blocked transaction
    reverts, so it cannot emit an event (open item 7, resolved).
- **Delays (ADR 0011), immutable in v1:**

  | Item class | Delay |
  |---|---|
  | Config | 48h |
  | Escape path | 72h, which is the worst-case freeze |
  | Proxy upgrade | `max(7d, withdrawal period + 24h)` |
  | Guardian change | 48h |

- **Expiry:** queued items expire 14 days after their ETA.
- **Proxy withdrawal period:** raising it is a 48h config change. Lowering it takes effect only
  after the proxy's current upgrade delay (ADR 0011).
- **Cap changes:** settle the bucket at the old rate first. Raising keeps the level and is
  timelocked (48h). Lowering clamps the level and is immediate through the signed path (ADR 0012).
  Raises are `CAP` items. Lowering is `lowerCaps(tokens[], caps[])`, 1 to 32 tokens, each new cap
  ≤ current, advancing each token's `CAP` epoch (ADR 0012 amendment).
- **Opposite pending changes:** a power-reducing change to a key (a token's cap, a proxy's
  withdrawal period, a module) cancels every pending power-adding change to that same key (ADR 0011,
  0012). `disableModule(m)` supersedes a pending `enableModule(m)` (I5.17, ADR 0024 5.7).

- **Singleton migration** (ADR 0015): one top-level `DelegateCall`, timelocked at the escape-class
  delay (72h).
  - Bound per item: the migration contract address and its `extcodehash`, the calldata hash
    (only `migrateSingleton()`), and the resulting singleton address and its `extcodehash`.
  - The post-check accepts a slot 0 change only to that singleton, and only while both guard slots
    point at this guard.
- **Timelocked self-calls** (owners, threshold, `enableModule`, fallback handler) use the 72h
  escape class (ADR 0016). They are queued with `queue(EXACT_CALL, abi.encode(SAFE, Call, data))`
  (ADR 0026), which reverts unless the payload is canonical, the selector is one of the six, the
  length is exact, and every address word is clean (I5.16, ADR 0024). One pending item per exact
  call (`keccak256(abi.encode(target, operation, data))`). `enableModule` requires `count + 1 <= 16` at
  queue and at execute. Signers and the guardian can cancel. A stale `prev` pointer makes an item
  fail and stay unused; the signers queue a fresh one.
- **Canonical addresses** (`MultiSendCallOnly`, `Permit2`) are constructor immutables. The deploy
  script verifies their `extcodehash` against mainnet (ADR 0013).

## Install (one atomic `MultiSendCallOnly` batch; migration is a separate transaction before it)
0. `GuardFactory.deploy(config, initCode)`, as a CALL from the Safe (`initCode` checked against `GUARD_INITCODE_HASH`). The factory is permissionless and
   idempotent: an existing deployment at the predicted address is returned, not re-deployed. All
   config is in constructor arguments, and the address is predicted from
   (safe, version, constructor args) (ADR 0007).
1. Checker contract: the module list must match the expected hash (full list, `next == SENTINEL`).
2. Revoke every pair on the reviewed (token, spender) list from the `Approval` event scan,
   including Permit2 on every held token. Revocations are dry-run on a fork first; tokens that
   revert on `approve(_, 0)` get `approve(_, 1)` (ADR 0004).
3. `setGuard(guard)`
4. `setModuleGuard(guard)`

## Testing (ADR 0013)
One suite, two Safe sources. An abstract base with a `_deploySafe()` hook has two variants:
- **unit:** local 0.8.28 build;
- **fork:** the real mainnet v1.5.0 singleton at a pinned block.

Every feature test runs against both.

## Deliverables
Guard + factory, install checker, alert bot, Bybit fork demo, runbook.

---

## Open v1 items (decide before writing tests)

**Open (Phase 9, 2026-12-22), sent to the owner:**
- **9.Q1 Initial configuration (gap).** ADR 0002 says "the initial configuration at deployment is
  the only other immediate change", but `FirewallConfig` carries no items, and `queue` can't be
  called inside the install batch: `_path` isn't SIGNED there, because the cached guard was 0
  (`Safe.sol:149`), so `queue` reverts `NotSignedPath`. As built, a fresh install allows only
  self-call items, the escape path and cancellation until 48h config items mature.
- **9.Q2 Module-list hash convention** for `InstallChecker`.
- **9.Q3 What else the checker asserts** (singleton and guard slots, fallback handler).
- **9.Q4 Checker shape**: one shared stateless contract reading `msg.sender`, or a per-Safe
  parameter.
- **9.Q5 Tooling** for the approval scan and the revocation dry run.

Resolved 2026-12-22 (Phase 6, ADR 0025 amendment, ADR 0018, ADR 0023 D6): 6.Q5, one
`remove(kind, payload)` for removable kinds only; 6.Q6, `ALLOW_ENTRY` replaces `CONFIG` at index 2
and `VALUE_RECIPIENT` is appended; 6.Q7, family-tagged keys for every family; A1-A14 approved,
including a removal of a missing entry that doesn't revert and still emits `KeyEpochAdvanced`.

Resolved 2026-12-22 (Phase 7; ADR 0004, 0005, 0012, 0018, 0023 and 0025 amendments):
- 7.Q1 A: count `transfer`, every `transferFrom` whatever `from` is, `approve` (new amount) and
  `increaseAllowance` (increment). Over-counting only costs liveness. A counted selector on an
  uncapped target is rejected. Transfers need an ALLOW_ENTRY and the cap.
- 7.Q2 A: a SPENDER kind keyed by `(token, spender)`. ALLOW_ENTRY for approval selectors is
  rejected at queue time.
- 7.Q3 A: `lowerCaps(address[], uint256[])` (closed list of 7) and array payloads for `remove`,
  each 1 to 32 items.
- 7.Q4 A: exact revocations are checked before the allowlist lookup, per call. `approve(_, 1)`
  skips the SPENDER check, counts 1, and is rejected for PERMIT2.
- O1-O18 approved.

Resolved 2026-12-22 (7.Q5 A, ADR 0026, ADR 0012): bucket arithmetic stays in the guard
(`BucketMath`, internal), and token classification stays in GuardPolicy. P.Q1, GP2 and GP3 hold
unchanged: a plain signed or module transfer, ETH included, never calls the policy. "Bucket
arithmetic" was removed from lever 1 (inlined it is 96 B smaller). Also resolved with it:
- **`AmountTooLarge(token, amount)`:** any single counted amount above `type(uint192).max` reverts
  before summing. With at most 32 batch entries the totals can't overflow, so a large batch fails
  with a named error, never a Panic (ADR 0005).
- **Lever 2 applied (budget rule):** the views `MULTISEND_CALL_ONLY`, `PERMIT2`, `POLICY`,
  `expectedSingleton`, `guardian`, `keyEpoch`, `ESCAPE_DELAY`, `CONFIG_DELAY`, `GUARDIAN_DELAY`
  and `EXPIRY_WINDOW` are removed. `SAFE()` (I4.20 reads it from replacement guards), `getItem`
  and `supportsInterface` stay. The test harness re-exposes the removed getters under the same
  names, so no assertion changed. Saving: 357 B.
- **Counted calls need exact canonical calldata** (O15, README): a wallet that appends bytes to
  calldata must not do so for `transfer`, `transferFrom`, `approve`, `increaseAllowance` or
  `setApprovalForAll`.

Resolved 2026-12-22 (B.Q1, owner): build Phase 8 for real and measure, with lever 1 applied to
decoding the implementation address. If the guard is at most 23,500 B, finish Phase 8. If it is over,
move the singleton-migration item (ADR 0015) to the v2 backlog and remove its code. v1 migration
then means: remove the guard through the 72h escape, migrate, reinstall. That reopens an unguarded
window and is recorded as an accepted limitation (ADR 0015, threat model, `docs/runbook.md`).
Re-measure. If still over, stop; the second-contract option is not started.

Resolved 2026-12-22 (Phase 8, owner): 8.Q1-8.Q5.
- 8.Q1 A: deregistering keeps the period, and re-registering lower is a lowering (it waits the old
  upgrade delay). A per-target UPGRADE epoch kills pending upgrades permanently. T selectors on a
  deregistered target are rejected (ADR 0011 amendment; `docs/findings.md` #5).
- 8.Q2 A: payload shapes per class, with Phase 5 self-call payloads unchanged. The exact data in
  the call hash binds the initializer. Canonical `*AndCall` data (ADR 0006 amendment, ADR 0015
  amendment).
- 8.Q3: table T = `upgradeTo`, `upgradeToAndCall`, `upgrade`, `upgradeAndCall`, `changeAdmin`,
  `changeProxyAdmin`, `transferOwnership`, `grantRole`, `beginDefaultAdminTransfer`,
  `renounceOwnership`, `renounceRole`, each checked with `cast sig` (ADR 0006 amendment).
- 8.Q4 A: the implementation's code must exist with the bound hash, and must not be a 7702
  designator, at queue time and at execute. A13 covers allowlist target decisions only.
- 8.Q5 A: `AUTHORITY = 7`, payload `(authority, withdrawalPeriod)`, a period over 365 days reverts
  `PeriodTooLarge`, and an ALLOW_ENTRY for a T selector reverts `SelectorReserved` (ADR 0025
  amendment).

Resolved 2026-12-22 (8.Q6 A, ADR 0026): T is a constant pre-filter in the guard, from one library
shared with GuardPolicy. The policy does the canonical check and decodes the implementation
address, only for T selectors. The delay is computed inline in the guard. Lever 1 now means moving
code to the policy only where measurement shows it saves bytes.

Resolved 2026-12-22 (S.Q2, ADR 0026): consolidated generic design (variant C). Config payloads are
decoded by GuardPolicy into `(bytes32 key, bytes32[5] words)`. The 22,000 B continue threshold is
replaced by re-measuring at each phase against the 24,000 B gate, under the budget rule (top end
over 23,500 B: move pure computation to the policy, then trim views, then stop).

Resolved 2026-12-22 (ADR 0026): S.Q1, consolidate into `queue(kind, payload)`, `execute(id)` and
(if smaller) one `cancel(id)`, with `queueEscape` and `cancelEscape` kept for R1; G.Q1, exact-call
key `keccak256(abi.encode(target, operation, data))`, DelegateCall only for migration; G.Q2/G.Q3,
upgrade class from the authority registry plus a fixed table, fail closed on unregistered targets,
every `grantRole` on a registered authority upgrade-class; G.Q4, execute requires
`now >= max(eta, queuedAt + currentDelay)` and a still-registered target; G.Q5, one generic ABI
(ADR 0024 amendment table).

Resolved 2026-12-22 (ADR 0026): P.Q1, all three pure groups move to `GuardPolicy`; P.Q2,
`FirewallConfig.policy` names one shared, codehash-checked GuardPolicy per chain.

Resolved 2026-12-22 (5.Q6, ADR 0024 5.9): the failure rule applies to every path that records a
snapshot; the escape and cancellation fast paths are exempt by design (ADR 0014, I4.9); a reverted
inner call is rolled back by the EVM.

Resolved 2026-12-22 (Phase 6 design, ADR 0025 and the ADR 0020 amendment): 6.Q1 constraints are at
most 4 raw head-word equalities, with short calldata rejected; 6.Q2 `_checkCall` takes a `CallView`
read through one bounds-checked helper; 6.Q3 only `removeEntry` and `removeValueRecipient` are
immediate, each advancing its key's epoch; 6.Q4 `SAFE`, `GUARD`, `address(0)`,
`MULTISEND_CALL_ONLY` and `PERMIT2` are never targets or value recipients.

Resolved 2026-12-22 (Phase 5 implementation questions, ADR 0024 5.8-5.13): the epoch advances in the
post-hook on success only; failed executions get the full comparison (self-call items and
`disableModule`); `disableModule` calldata is canonical; item keys are `keccak256(data)` except
`enableModule(m)`; no per-transaction counter; every module-path call to `SAFE` is rejected.

Resolved 2026-12-22 (Phase 5 invariants, ADR 0024): I5.1-I5.17 approved and listed in ADR 0024;
six timelocked selectors, not seven; I5.7 covers `to == 0` batch entries; I5.9 covers any
`value > 0` to `SAFE`; new I5.17 (decision 5.7).

Resolved 2026-10-22 (Phase 5, ADR 0024):
- **5.1** The signers sign the exact self-call, matched by `keccak256(data)`; one pending item per
  calldata; top-level only; consumed on success. Stale `prev` pointers are accepted (the item fails
  and stays unused). New **I5.16**: canonical encoding at queue (selector in the table, exact ABI
  length, clean address words).
- **5.2** Timelocked items: field mask. `disableModule`: exact after-values.
- **5.3** Every other self-call is rejected (`SelfCallNotAllowed`), views and `value > 0` included.
  `SAFE` is never an allowlist target.
- **5.4** `disableModule`: rejected on the module path (a parity exception); signed path immediate,
  top-level only, one per transaction.
- **5.5** `count + 1 <= 16` at queue and at execute; pending items are not counted.
- **5.6** The seam widens to `_checkCall(to, value, data, operation, path)`.

Resolved 2026-10-14 (fifth round, on-chain verification):
- Bybit's Safe was v1.1.1 (3 of 6, nonce 71) at the pre-hack block 21,895,237; slot 0 changed in
  block 21,895,238 (ADR 0013);
- BNB reverts on `approve(_, 0)` (deployment notes);
- two pinned fork blocks; the Phase 11 demo deploys v1.5.0 itself (ADR 0013).

Resolved 2026-10-14 (fourth round):
- the factory is permissionless and idempotent, and escape items bind the new guard's address and
  `extcodehash` (ADR 0007, 0014);
- Permit2 is excluded from the `approve(_, 1)` exception (ADR 0004).

Resolved 2026-10-14 (third round):
- factory and constructor-only config (ADR 0007);
- calls to the guard (ADR 0018);
- 72h class for timelocked self-calls (ADR 0016);
- `valueRecipient` mapping replacing the `bytes4(0)` sentinel (ADR 0017);
- `approve(_, 0/1)` skipping the spender allowlist (ADR 0004).

Resolved 2026-10-14 (second round):
- migration binding per item (ADR 0015, accepted);
- enforced replacement order (ADR 0014);
- self-call classification and the refined P1 (ADR 0016);
- empty batches rejected (ADR 0003);
- allowlist entry shape (ADR 0017);
- revocation fallback for tokens that revert on zero (ADR 0004).

Resolved 2026-10-14 (first round):
- hook order and refund check before R1, module-path rejection, escape transaction shape
  (ADR 0014);
- transient per-token map (ADR 0005);
- bot sources;
- `setApprovalForAll` hard reject (ADR 0004);
- migration as a separate transaction;
- ADR 0002 amendment;
- canonical addresses as immutables (ADR 0013).

Resolved earlier: ADRs 0004, 0008, 0011, 0012, 0013.

## v2 backlog
NFTs and `setApprovalForAll` operators, a restrictive fallback handler (EIP-1271), L2s, a shared
guard, oracle-based caps, relayer refunds, bot simulation of pending Safe Transaction Service
transactions.

- **Half-executed escape** (owner, 2026-10-15). Between `setModuleGuard(x)` and `setGuard(x)` the
  Safe runs with module guard `x` and transaction guard = this guard. If the item is cancelled or
  expires in between, that mixed state persists. It fails closed (ordinary transactions still pass,
  and `x` was approved by the signers), and v1 handles it operationally (`docs/runbook.md`;
  threat model §8). v2 candidate: one item covering both steps that can't be cancelled once step 1
  has executed, or a guard-side check that refuses step 1 unless step 2 can follow.
