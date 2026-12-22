# ADR 0024: How timelocked Safe self-calls are queued, executed and checked

- Status: Accepted
- Date: 2026-10-22
- Builds on: ADR 0016 (classification and the 72h class), ADR 0014 (escape path), ADR 0018 (calls
  to the guard), ADR 0020 (protected-state check), ADR 0023 (queue mechanics)
- Amends: ADR 0018 (permitted guard selectors), ADR 0020 D1 (seam signature)

## Context

ADR 0016 says which Safe self-calls are immediate, timelocked or escape-only. It doesn't say how a
matured item reaches the Safe, how the post-check accepts the change, or what happens to every
other self-call. Phase 5 needs all of that fixed before tests are written. The guard can't execute
the call itself: it may not contain CALL (`script/check-guard-opcodes.sh`), and ADR 0023 D2 says
non-escape items run only as the Safe's own signed transaction.

## Options and decisions (owner, 2026-10-22)

### 5.1 Execution shape

Options: the signers sign the exact self-call and the guard matches it (A), or the guard executes
the item (B, which needs CALL and an ADR to allow it).

**Decision: A.**
- The signers sign the exact self-call as a normal Safe transaction to `SAFE`. The pre-check finds
  the item by `keccak256(data)`.
- **One pending item per exact calldata.**
- **Top-level only,** never inside a batch (as ADR 0023 D3).
- **Consumed in the post-hook, only on success** (as ADR 0023 D7).
- **Stale `prev` pointers are accepted.** `removeOwner`, `swapOwner` and `disableModule` take a
  positional `prev` (`OwnerManager.sol:73,90`; `ModuleManager.sol:142`). If the list changes during
  the 72h wait, the item fails at execution (GS205 / GS103) and stays unused. With `safeTxGas > 0`
  it stays QUEUED; with `safeTxGas == 0` the whole transaction reverts. The signers then queue a
  fresh item. The runbook says to avoid owner or module list changes while a list-changing item is
  pending.
- **Queue function:** `queueSelfCall(bytes data)`, signed path only. It is added to the closed
  ADR 0018 list of permitted guard selectors. Items are cancellable by the signers (`cancel`) and by
  the guardian (`guardianCancel`, ADR 0016), and they use the 72h class (ADR 0016).

**I5.16: canonical encoding at queue time.** `queueSelfCall(data)` reverts unless:
- the selector is one of the six timelocked functions in ADR 0016's table (corrected from "seven"
  on 2026-12-22: the table has six selectors; test-plan I5.1 has two `changeThreshold` test cases);
- `data` has exactly the ABI length for that selector;
- every address word has clean high bits.

Reason: the mainnet Safe v1.5.0 (solc 0.7.6, ABI coder v1) truncates dirty address arguments
(ADR 0013, headline example). A dirty item would show reviewers one value during the 72h window and
execute with another.

### 5.2 Post-check for an authorized self-call

Options: (a) a field mask, where only the fields the function can change may change and the rest
are compared; (b) exact after-values computed in the pre-check.

**Decision: split by whether a human reviewed it.**
- **Timelocked items use (a), the field mask.** The calldata is bound, humans had 72h to review
  it, and step 8 has verified the singleton, so the Safe function that runs is the reviewed one.
- **`disableModule` uses (b), exact after-values.** It is immediate, so nobody reviewed it. The
  post-check requires the module list to equal the pre-check list minus exactly that module
  (ADR 0016 consequence).
- **Owner's rationale:** reviewed changes get a mask; unreviewed changes get exact verification.

Masks, from the Safe source:

| Function | May change | Source |
|---|---|---|
| `enableModule` | MODULES | `ModuleManager.sol:129-137` |
| `setFallbackHandler` | FALLBACK_HANDLER | `FallbackManager.sol:46-49` |
| `changeThreshold` | THRESHOLD | `OwnerManager.sol:108-114` |
| `addOwnerWithThreshold` | OWNERS, THRESHOLD | `OwnerManager.sol:57-67` |
| `removeOwner` | OWNERS, THRESHOLD | `OwnerManager.sol:73-85` |
| `swapOwner` | OWNERS | `OwnerManager.sol:90-103` |

### 5.3 Every other self-call

**Decision: rejected,** with `SelfCallNotAllowed(selector)`. That covers:
- `setup`, `simulateAndRevert`, `approveHash`, `execTransaction`;
- views, and selectors routed to the fallback handler;
- calldata of 1-3 bytes;
- **any `value > 0` to `SAFE`.**

The empty-calldata, value-0 call to `SAFE` stays R2 (cancellation). **`SAFE` can never be a Phase 6
allowlist target.**

### 5.4 `disableModule`

**Decision:**
- **Signed path:** immediate, top-level only, one per transaction.
- **Module path: rejected.** This is a documented exception to module-path parity (I5.11).
  Disabling a module reduces power, but a malicious module could use it to remove a recovery module
  instantly.
- **Accepted on the signed path:** the signers approve it, and it's the fast response to a
  malicious module. Disabling a recovery module reduces recovery options, which the threat model
  records.

### 5.5 `MAX_MODULES` for `enableModule`

**Decision:** `count + 1 <= MAX_MODULES` (16), checked at queue **and** at execute. Pending items
are not counted. A second item that would exceed the limit fails closed at execute, and
`disableModule` stays available.

### 5.6 Where the self-call rule sits

**Decision:** widen the seam `_checkOperation(to, operation, path)` into
`_checkCall(to, value, data, operation, path)`. It covers the delegatecall rule and the self-call
rule, and it runs for top-level calls and for each batch entry. `PostCheckOnlyGuard` overrides it,
so post-check tests still isolate the post-check. `script/check-seam-overrides.sh` is updated to
the new name.

### 5.7 `disableModule` supersedes a pending `enableModule` of the same module (owner, 2026-12-22)

**Decision:** an immediate `disableModule(m)` advances the key epoch for module `m` (ADR 0023 D6),
so every pending `enableModule(m)` item becomes unexecutable (`ItemSuperseded`). This is the P1
rule that a power-reducing change cancels pending power-adding changes to the same key. Each
`enableModule(m)` item is queued under module `m`'s key for this reason.

### 5.8 When `disableModule(m)` advances the epoch (owner, 2026-12-22, was 5.Q1)

**Decision:** in the post-hook, only when `success == true`. A failed `disableModule` (for example a
wrong `prev`, GS103, with `safeTxGas > 0`) advances nothing and emits no `KeyEpochAdvanced`.
**Owner's rationale:** events must match on-chain state; the alert bot must never report a module as
removed while it is still enabled.

### 5.9 Failed executions get the full comparison (owner, 2026-12-22, was 5.Q2)

**Decision, a rule for every item class:** when `success == false`, every protected field must be
unchanged (the full comparison). Field masks (5.2) and exact after-values (`disableModule`) apply
only when `success == true`. Nothing ran, so nothing may have changed.
- **Scope (owner, 2026-12-22, was 5.Q6):** applies to every path that records a snapshot; the
  escape and cancellation fast paths are exempt by design (ADR 0014, I4.9); a reverted inner call
  is rolled back by the EVM.

### 5.10 `disableModule` calldata is canonical (owner, 2026-12-22, was 5.Q3)

**Decision:** at the pre-check, `disableModule` calldata must be exactly 68 bytes, and both address
words (`prev` and `m`) must have clean high bits; otherwise `SelfCallNotCanonical(selector)`. The
same rule as I5.16, because `disableModule` is immediate and unreviewed, and the mainnet singleton
truncates dirty words.

**How the exact after-value is checked:** the pre-check records only the module-list hash. On
success, the post-check inserts `m` after `prev` into the list it reads and requires the result to
hash to the pre-check value. Because `success == true` means `prev` pointed at `m`, this holds exactly
when the new list is the old list minus `m`, and it needs one list read per hook. A mismatch reports
`ProtectedStateChanged(MODULES, preCheckHash, postCheckHash)`, like any other field.

### 5.11 Item keys (owner, 2026-12-22, was 5.Q4)

**Decision:** every self-call item's key is `keccak256(data)`, except `enableModule(m)`, whose key is
module `m` (needed for 5.7). **Considered and deferred:** one key per protected field (OWNERS,
THRESHOLD, FALLBACK_HANDLER). Any future rule that a reduction supersedes pending raises for owners,
threshold or the fallback handler must change these keys at the same time.

### 5.12 One `disableModule` per transaction (owner, 2026-12-22, was 5.Q5)

**Decision:** "top-level only" already means one per Safe transaction. There is no transient counter
across several `execTransaction` calls in one Ethereum transaction.

### 5.13 The module path and the Safe (owner, 2026-12-22)

**Rule:** on the module path, every call to `SAFE` is rejected with `SelfCallNotAllowed(selector)`,
before any item lookup. Derived from ADR 0023 D2 (items run only as the Safe's own signed
transaction), 5.3 (every other self-call), 5.4 (`disableModule` rejected on the module path) and
ADR 0014 (no escape on the module path).

## Invariants (owner-approved 2026-12-22)

Tests and the trace to the decisions above are in `docs/test-plan.md` (Phase 5).

| ID | Invariant | Trace |
|---|---|---|
| I5.1 | A timelocked self-call (one of the six selectors) passes the pre-check only if a matured, unexpired, current-epoch item matches `keccak256(data)` exactly | 5.1; S1 |
| I5.2 | A matching item runs only as one top-level signed `Call` to `SAFE` with value 0. It is consumed in the post-hook only on success; on failure (for example a stale `prev`) it stays QUEUED | 5.1; S1 |
| I5.3 | `queueSelfCall(data)` is signed-path only and on the ADR 0018 permitted list; one pending item per exact calldata | 5.1 |
| I5.4 | Self-call items use the 72h class; signers (`cancel`) and the guardian (`guardianCancel`) can cancel them | 5.1; S2b |
| I5.5 | Field mask: on success, a matured timelocked item may change only its function's fields; on failure, the full comparison | 5.2, 5.9; S3 |
| I5.6 | `disableModule` is immediate on the signed path, top-level only, with canonical calldata; on success the post-check requires exactly the pre-check module list minus that module, and on failure the full comparison | 5.2, 5.4, 5.9, 5.10; S2 |
| I5.7 | Every self-call inside a batch is rejected at the pre-check. An entry with `to == 0` is normalized to `SAFE` and counts as a self-call, so it gets the same rejection | 5.1 (top-level only), 5.6 |
| I5.8 | `setGuard` / `setModuleGuard` with no matching pending escape are rejected at the pre-check | Consequences; ADR 0014 |
| I5.9 | Every other self-call is rejected with `SelfCallNotAllowed(selector)`: other selectors (views and fallback-routed included) and 1-3 byte calldata. Any `value > 0` to `SAFE` is rejected, whatever the calldata. The empty-calldata, value-0 top-level call stays R2 | 5.3 |
| I5.10 | `enableModule` requires `count + 1 <= 16` at queue and at execute; pending items are not counted | 5.5 |
| I5.11 | Module-path parity: the module path runs the same pipeline as the signed path. Documented exception: `disableModule` is rejected on the module path | 5.4; S4 |
| I5.12 | Modules can't queue, cancel or execute self-call items; every module-path call to `SAFE` is rejected before any item lookup | 5.1, 5.13; ADR 0023 D2 |
| I5.13 | A module can't clear the module guard | S5; ADR 0001 |
| I5.14 | The threshold-raise freeze is prevented: a raise (including to N-of-N) is timelocked and the guardian can cancel it | S2c; threat model §3.5 |
| I5.15 | The `_checkCall` seam carries the delegatecall and self-call rules, runs for top-level calls and every batch entry, and is overridden only by test guards (`PostCheckOnlyGuard`); the seam gate checks the new name | 5.6 |
| I5.16 | Canonical encoding at queue: the selector is one of the six, `data` has the exact ABI length, every address word is clean | 5.1 |
| I5.17 | A successful `disableModule(m)` advances module `m`'s key epoch in the post-hook, superseding any pending `enableModule(m)`; a failed one advances nothing | 5.7, 5.8; ADR 0023 D6 |

## Consequences

- The R1 escape path (ADR 0014) is unchanged. `setGuard`/`setModuleGuard` with no matching pending
  escape are rejected at the pre-check (I5.8), not only at the post-check.
- Several Phase 2-4 tests that used a self-call to provoke the post-check now fail at the
  pre-check. Each one either flips its expectation or moves to `PostCheckOnlyGuard`. The Phase 5
  red-check lists them.
- The interim test `test_Delegatecall_InterimBatchInnerCallCaughtOnlyByPostCheck` flips to a
  pre-check rejection (I5.7).
- The v1 spec's pipeline step 4, post-check and config sections are updated (`docs/v1-spec.md`).

## Amendment (owner, 2026-12-22; ADR 0026 G.Q5, S.Q1): generic exact-call ABI

Self-call items become the `target == SAFE` case of exact-call items. Behaviour and I5.1-I5.17 are
unchanged. What changes:

| Before (Phase 5) | After |
|---|---|
| `queueSelfCall(data)` | `queue(EXACT_CALL, abi.encode(SAFE, Call, data))` |
| `ItemKind.SELF_CALL` | `ItemKind.EXACT_CALL` (same position) |
| Key and pending hash `keccak256(data)` | `keccak256(abi.encode(target, operation, data))`; `enableModule(m)` is still keyed by module `m` (5.11) |
| `SelfCallNotQueued(dataHash)` | `CallNotQueued(callHash)` |
| `SelfCallAlreadyPending(dataHash, id)` | `CallAlreadyPending(callHash, id)` |
| `SelfCallNotTimelocked(selector)` | `CallNotTimelocked(target, operation, selector)` |
| `pendingSelfCall(dataHash)` view | removed (`getItem(id)` and events; tests read the map through the harness) |

`SelfCallNotAllowed` and `SelfCallNotCanonical` are unchanged: they describe the Safe self-call rule
and the Safe functions' encoding. Until Phase 8 adds the registry, only `target == SAFE` with
`operation == Call` has a delay class. Any other exact call is rejected at queue time with
`CallNotTimelocked`.
