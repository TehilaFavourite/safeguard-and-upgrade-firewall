# ADR 0026: Move pure policy computation into a fixed, codehash-pinned GuardPolicy contract

- Status: **Accepted** (owner, 2026-12-22). P.Q1 and P.Q2 resolved below. The exact-call
  generalisation (below) is decided in principle; its conflicts with earlier ADRs are open
  (G.Q1-G.Q5, `docs/v1-spec.md`).
- Revises: the engineering standard's "no external pluggable policy calls" rule
  (`docs/engineering-principles.md`, Structure)
- Related: ADR 0022 (size is the binding constraint), ADR 0014 (escape path), ADR 0020 (seams),
  `docs/factory-size-plan.md`

## Context

Since the factory-size change, the guard is the binding contract under EIP-170. Its gate is 24,000 B.
At Phase 5 it is 16,801 B. The projection for the end of Phase 8 is about 26.3-30.3 KB (Phase 6
+2.5-3.5 KB, Phase 7 +4-6 KB, Phase 8 +3-4 KB, scaled from Phase 5's +3,516 B). Optimizer runs
don't help: 50 and 1 save 145 B and 166 B (ADR 0022). An external library isn't an option,
because the guard's opcode gate forbids DELEGATECALL.

## Decision (owner, in principle)

- A separate **`GuardPolicy`** contract holds only **stateless computation**: MultiSend decoding,
  calldata classification, matching constraints against values the guard passes in, and
  token-bucket arithmetic.
  - No storage, no external calls, every external function `pure`.
  - **Opcode gate:** zero CALL, DELEGATECALL, CALLCODE, SSTORE, SLOAD and TSTORE.
- The guard calls it **only through STATICCALL**, at an **immutable address**. The guard's
  constructor checks the address's `extcodehash` against the reviewed GuardPolicy code, and so does
  the deploy script.
- **R1 escape and R2 cancellation never call GuardPolicy.** A test shows both work when GuardPolicy
  always reverts.
- Storage, accounting, the timelock and the hooks stay in the guard.

### Why this doesn't reopen what "no pluggable policy" forbade

The rule forbade **pluggable** policy: a contract the configuration could point at, which could be
swapped, hold state or call back. GuardPolicy is fixed at construction and codehash-pinned, so it
can't be swapped. It is pure under the opcode gate, so it can't hold state or call back. It is still
one reviewed artifact, now deployed as two contracts.

## Measurements (2026-12-22, forge 1.8.5, runs = 200, unit variant; scratch prototype)

The prototype moved three groups, cumulatively. For measurement, each guard deployed its own policy.

| Step | Moved | Guard runtime | Saved |
|---|---|---|---|
| Base | (none) | 16,801 B | — |
| 1 | MultiSend decoding (`MultiSendDecoder.decode`, as `decodeBatch`) | 15,871 B | 930 B |
| 2 | Self-call classification (`_maskOf`, `_requireCanonical`, `_argShape`, `_addressWord`) | 15,544 B | 327 B |
| 3 | `disableModule` exact-removal reconstruction (`_requireExactRemoval`'s list rebuild) | 15,321 B | 223 B |

GuardPolicy runtime with all three groups: **4,633 B**. That is more than the 1,480 B the guard
saves, because the policy has its own dispatch and ABI decoding and encoding.

Gas per transaction (whole test). The delta is the cost of the extra calls: 2,600 for a cold
account access on the first call, plus ABI encoding and decoding.

| Transaction | Base | Split | Δ |
|---|---|---|---|
| Signed ETH transfer (`test_Skeleton_AllowsOrdinaryCall`) | 228,007 | 228,007 | 0 |
| Module tx (`test_Path_ModulePathRecorded`) | 163,235 | 163,235 | 0 |
| Batch, 3 ETH transfers (`test_Batch_WellFormedTransfersPass`) | 298,451 | 307,895 | +9,444 |
| Batch, 32 transfer-shaped entries (probe) | 631,444 | 685,136 | +53,692 |
| `disableModule` (`test_SelfCall_DisableModuleImmediate`) | 237,960 | 246,201 | +8,241 |
| `queueSelfCall` (`test_QueueSelfCall_QueuesWithEvent`) | 380,927 | 385,417 | +4,490 |
| Queue + execute a threshold item | 589,358 | 599,089 | +9,731 |
| Cancellation, escape-path tests | — | — | 0 (no policy call) |

The batch cost grows with the entry count (about 1.5k per entry: (53,692 − 9,444) / 29). The guard ABI-encodes the whole
batch into the call, and then decodes the returned `Entry[]` with validation.

## Consequences

- At Phase 5 the split saves 1,480 B. The guard is mostly stateful code: hooks, the timelock,
  storage, the external ABI surface, errors and events. The pure parts of Phases 6-8 move as they
  are written (constraint matching, ERC-20 and upgrade-class calldata classification, token-bucket
  arithmetic). Whether that is enough at the top of the projection is unproven until it is measured.
- A GuardPolicy that reverts blocks batches, `disableModule` and timelocked self-calls, but never
  the escape or the cancellation. That is the recovery path, by design.

## P.Q1: what moves (owner, 2026-12-22, option A)

All three groups move: MultiSend decoding (`decodeBatch`), self-call classification
(`classifySelfCall` at execution, `queueableSelfCall` at queue time) and the `disableModule`
exact-removal rebuild (`restoredModulesHash`). Owner's reasoning: the extra gas lands only on batches
and self-calls, cents per transaction (as ADR 0021).

**Permanent gas evidence (tests):** a plain signed transfer, a module transaction, the escape path
(queue, cancel, `setModuleGuard`, `setGuard`) and the cancellation never call GuardPolicy. This is
asserted with `vm.expectCall(policy, "", 0)`, and with a GuardPolicy whose code always reverts,
under which escape and cancellation still work and a batch fails (positive control).

## P.Q2: where the address comes from (owner, 2026-12-22, option A)

- `FirewallConfig.policy` points at **one shared GuardPolicy per chain**. The guard's CREATE2
  address commits to it through the config (ADR 0007).
- The guard's constructor requires `policy.codehash == keccak256(type(GuardPolicy).runtimeCode)`,
  or reverts with `PolicyCodehashMismatch(policy, actual, expected)`. The expected value is computed
  in the constructor, so the policy's code sits in the guard's init code only.
- `type(GuardPolicy).runtimeCode` exists only while GuardPolicy has no immutables (solc error 9274).
  A test pins this: a fresh `new GuardPolicy()` must have exactly that codehash.
- The deploy script deploys the policy once per chain and checks the hash (Phase 9, which owns the
  deploy scripts).

## Implemented (2026-12-22)

`src/GuardPolicy.sol`: `decodeBatch`, `classifySelfCall`, `queueableSelfCall`, `restoredModulesHash`.

| | Before (Phase 5) | After |
|---|---|---|
| Guard runtime | 16,801 B | **15,385 B** (−1,416 B; the getter and the constructor check cost 64 B over the prototype) |
| Guard init code | 17,958 B | 21,420 B (embeds GuardPolicy's runtime code for the hash) |
| GuardPolicy runtime | — | 4,643 B |
| Factory runtime / init | 1,820 B / 19,891 B | 1,838 B / 23,371 B |

The gas deltas match the prototype: timelocked self-call items about +9.9k per queue-and-execute
(the `.gas-snapshot` diff), batches as measured above. Plain, module, escape and cancellation
transactions are unchanged.

Tests (`test/unit/GuardPolicy.t.sol`, both variants):
- `test_Policy_CodehashMatchesRuntimeCode` (the immutable tripwire);
- `test_Constructor_StoresPolicy`, `test_Constructor_RevertsOnPolicyWithoutCode`,
  `test_Constructor_RevertsOnPolicyWithOtherCode`;
- `test_Policy_NotCalledBy{SignedTransfer,ModuleTransaction,Cancellation,EscapePath,CancelEscape}`,
  with the positive control `test_Policy_CalledOnceByBatch`. That `vm.expectCall(policy, "", 0)`
  catches a real call was checked with a probe;
- `test_RevertingPolicy_{EscapeStillWorks,CancelEscapeStillWorks,CancellationStillWorks,PlainTransfersStillWork}`,
  with the positive control `test_RevertingPolicy_BatchFailsClosed`.

## Exact-call items (owner, 2026-12-22, decided in principle)

Phase 5's self-call items generalise into **timelocked exact-call items**, keyed by
`keccak256(target, data)`, with the delay class looked up by `(target, selector)`. A self-call is
the `target == SAFE` case: behaviour and invariants are unchanged, and I5.1-I5.17 must still pass
unchanged. Phase 8 proxy upgrades reuse it, with:
- a registry of administered proxies;
- a classification table giving each upgrade selector its delay class,
  `max(7d, withdrawal period + 24h)`;
- an `extcodehash` check of the bound implementation at execute.

There is no second queueing system. Before implementing, this was checked against ADRs 0006,
0011, 0015 and 0024; the conflicts are open questions G.Q1-G.Q5.

## Byte breakdown after the split (2026-12-22)

Method: solc 0.8.28 on the forge build-info input, with `generatedSources` selected (the same
15,385 B build). Every runtime instruction is attributed through the source map to the innermost
revert, emit, state-variable or function node, or to the generated Yul function.

| Bytes | Share | Category |
|---|---|---|
| 2,489 | 16.2% | Hooks: pre-check pipeline and post-hook |
| 1,927 | 12.6% | Timelock, self-call queue, guardian, cancel/expire |
| 1,183 | 7.7% | Escape path (R1), queueEscape and cancelEscape |
| 923 | 6.0% | Protected-state snapshot and comparison |
| 592 | 3.9% | Safe reads (SafeSlots), plus 78 MemoryReader |
| 923 | 6.0% | Errors (revert sites) |
| 439 | 2.9% | Events (emit sites) |
| 1,004 | 6.5% | Generated ABI encoding (errors, events, returns, calls) |
| 421 + 807 + 1,967 | 20.8% | External ABI dispatch: selector switch, calldata decoding, and compiler-internal code with no source (jump table and shared stubs) |
| 852 | 5.6% | Decoding return data of external calls (mostly GuardPolicy results) |
| 445 + 582 | 6.7% | View functions; constants and immutables (inlined) and public getters |
| 699 | 4.6% | Other generated helpers (checks, conversions, panics) |
| **15,331** | | Runtime without metadata |

## S.Q1: consolidate the external surface (owner, 2026-12-22, option A with one exception)

- **`queueEscape` and `cancelEscape` stay separate functions.** R1 recognises them by exact
  selector and calldata length and must not parse payloads (ADR 0014).
- Every other config, queue, execute and cancel path is consolidated into one
  **`queue(ItemKind kind, bytes payload)`** and one **`execute(bytes32 id)`**. There is also one
  **`cancel(bytes32 id)`** for signers and guardian, if the prototype shows it saves bytes.
  - Payload decoding is pure, so it runs in GuardPolicy.
  - Payloads must be canonical, with the same reasoning as ADR 0003 and I5.16. A non-canonical
    payload reverts with an error that carries the kind and the payload length.
- **Per-kind views are replaced** by the one `getItem(id)`, which returns the item struct.
  `pendingEscape(target)` and `pendingSelfCall(dataHash)` go. Tests read the pending maps through
  the test harness, so no assertion loses strength.
- **Events stay typed**, with `kind` in `Queued`, `Executed`, `Cancelled` and `Expired`.
- **Every error keeps carrying its diagnostic data.**
- Process: prototype on a scratch copy, measure, and re-project. If the end-of-Phase-8 projection
  is under 22,000 B, implement it and continue. If not, stop. The next option, a second contract
  for config storage, is the owner's decision.

## G.Q1-G.Q5: exact-call items (owner, 2026-12-22)

- **G.Q1 (A):** key = `keccak256(abi.encode(target, operation, data))`. DelegateCall is allowed
  only for the migration class (`migrateSingleton()`), with the ADR 0015 bindings in the payload
  (ADR 0015 amended).
- **G.Q2 (A):** the upgrade class comes from the proxy registry plus a fixed selector table, never
  from an allowlist flag. Table selectors on unregistered targets are rejected even if allowlisted
  (fail closed) (ADR 0006 amended).
- **G.Q3 (A):** every upgrade authority (ProxyAdmin, beacon, AccessControl contract) is registered
  with the longest exit window it controls. Every `grantRole` on a registered authority is
  upgrade-class (ADR 0006 amended).
- **G.Q4 (B):** at execute, `now >= max(eta, queuedAt + currentDelay)`, and the target must still
  be registered, so deregistering a target kills its pending upgrades (ADR 0011 amended).
- **G.Q5 (B):** one generic ABI and one hash convention. Changes to the Phase 5 tests must be
  mechanical (renames, the new hash convention), and no assertion may be weakened. Every assertion
  whose meaning changed is listed in `docs/test-plan.md`. I5.1-I5.17 must hold (ADR 0024
  amended).

## S.Q1 prototype measurements (2026-12-22)

These were measured on scratch copies, not in the repo, at solc 0.8.28, 200 runs and forge 1.8.5.
Sizes are guard runtime bytes.

| Variant | Guard | GuardPolicy | Delta |
|---|---|---|---|
| HEAD `1001824` | 15,385 | 4,643 | |
| Consolidated `queue`/`execute`/`cancel`, exact-call items (Phase 5 scope) | 15,589 | 5,578 | +204 |
| HEAD + allowlist kind as separate `queueEntry`/`executeEntry` (B) | 17,064 | 4,643 | +1,679 per kind |
| Consolidated + allowlist kind, struct returned from the policy (A) | 17,002 | 6,707 | +1,413 per kind |
| Consolidated + generic config path: the policy returns `(bytes32 key, bytes32[5] words)` and the guard stores the words (C) | 16,425 | 7,155 | +836 first kind |
| C + a second config kind (value recipient) | 16,493 | 7,378 | +68 per further kind |
| C2 + step-5 enforcement (`_checkAllowed`: lookup, value bit, constraints) + generic `remove(kind, payload)` | 17,824 | 7,378 | +1,331 |

In A, about 380 B is generated code that decodes the returned struct (`Constraint[4]`) and 191 B
is the storage copy. Variant C removes both. Packed words, generic storage and a generic
`remove` are prototype choices for measurement only; none of them is decided.

### End-of-Phase-8 projection (consolidated, variant C)

| Phase | Basis | Guard after |
|---|---|---|
| 5 consolidated | measured | 15,589 |
| 6 | measured prototype 17,824, plus an estimated 150-550 for what it lacks (`remove` in the closed list, the bounds-checked CallView for batch entries, pending-entry cleanup) | 17,975-18,375 |
| 7 | estimate: caps kind on the generic path (~70), `lowerCaps` (~250), bucket accounting (~700), ERC-20 classification call and return decoding (~250), transient outflow map (~300), outflow post-check (~800-1,200) | +2,200-3,000 |
| 8 | estimate: registry kinds (~140), registry lookup and delay `max(7d, exit + 24h)` at queue (~250), upgrade-class recognition at check time (~400), execute-time `currentDelay`/registered/impl-codehash checks (~350), `queuedAt` in Item (~60), migration DelegateCall item and slot-0 acceptance (~400) | +1,600-2,300 |
| **End of Phase 8** | | **21,775-23,675** |

The earlier projection was 22.3-26.2 KB. The range now straddles the 22,000 B threshold. Under
S.Q1's rule, the consolidation was not implemented and the choice went back to the owner (S.Q2 in
`v1-spec.md`).

## S.Q2: consolidated generic design, budget rule (owner, 2026-12-22)

- **Decision (B, variant C):** implement the consolidation now. That means `queue(kind, payload)`,
  `execute(id)` and `cancel(id)`, with `queueEscape` and `cancelEscape` kept separate (S.Q1).
  Config kinds go through the generic path: GuardPolicy decodes and validates the payload and
  returns `(bytes32 key, bytes32[5] words)`, and the guard stores the words. The path arrives with
  the first config kind in Phase 6, so no untested plumbing lands before then.
- **Reason (owner):** the 22,000 B continue threshold was a buffer, not the gate. The hard gate is
  24,000 B, and the top of the projection (measured plus estimated) is 23,675 B.
- **The continue threshold is replaced** by re-measuring at every phase against the 24,000 B gate.
- **Budget rule:** at every phase boundary, report the measured guard size and a revised
  projection. If the projection's top end is over 23,500 B, apply these levers in order and
  re-measure after each:
  1. move more pure computation into GuardPolicy (ERC-20 amount decoding, the upgrade-class table
     lookup). Bucket arithmetic was removed from this list in Phase 7 (7.Q5 A). Inlined in the
     guard it measured 96 B smaller than the STATICCALL version, and keeping it out of the policy
     preserves P.Q1, GP2 and GP3 for ETH transfers;
  2. trim view functions, keeping `getItem`;
  3. if still over, stop. A second contract for config storage is the owner's decision.
- **Minor choices approved:** `PayloadNotCanonical(kind, length)`; `KindNotQueueable`;
  `KindNotExecutable`; the merged `cancel` checks the Safe before the guardian; the pending maps
  are internal and the test harness reads them.

## Budget check: consolidation boundary (2026-12-22)

Measured at the boundary (forge 1.8.5, 200 runs): guard runtime 15,608 B, init 22,558 B;
GuardPolicy 5,530 B; factory runtime 1,838 B, init 24,509 B. The guard's init code embeds
GuardPolicy's runtime code (P.Q2), so the factory's init code grows with both contracts. At the
end of Phase 8 that is about guard + policy + 3.4 KB, still well under 49,152 B.

| Phase | Basis | Guard after (B) |
|---|---|---|
| Consolidation | measured | 15,608 |
| 6 | measured prototype delta +2,235 (variant C), plus 150-550 estimated | 17,993-18,393 |
| 7 | estimate (as in "S.Q1 prototype measurements") | +2,200-3,000 |
| 8 | estimate | +1,600-2,300 |
| **End of Phase 8** | | **21,793-23,693** |

The top end is over 23,500 B, so **lever 1 is applied**. The following are binding implementation
constraints for Phases 7 and 8. Each runs in GuardPolicy, and the guard keeps only storage access
and one STATICCALL per use:
- bucket arithmetic: refill, clamp and debit, computed from the stored state and `block.timestamp`
  passed in;
- ERC-20 amount and spender decoding;
- the upgrade-class selector table and the delay `max(7d, exitWindow + 24h)`. **Superseded by
  8.Q6 (below).**

Revised estimates with lever 1:
- Phase 7: bucket accounting in the guard ~400 (was ~700).
- Phase 8: upgrade-class recognition ~250 (was ~400).
- Phase 7: +1,950-2,700.
- Phase 8: +1,450-2,150.
- **End of Phase 8: 21,393-23,243 B**, under 23,500 B. Lever 2 (trimming views) is not needed. The
  savings are estimates; each phase boundary re-measures.

## Budget check: Phase 6 boundary (2026-12-22)

Measured (forge 1.8.5, 200 runs): guard runtime 17,800 B, init 26,915 B; GuardPolicy 7,660 B;
factory runtime 1,838 B, init 28,866 B (20,286 B under 49,152 B). Phase 6 added +2,192 B to the
guard, below the 17,993-18,393 B estimate, because the canonical payload decoding went to
GuardPolicy (+2,130 B there).

| Phase | Basis | Guard after (B) |
|---|---|---|
| 6 | measured | 17,800 |
| 7 | estimate with lever 1 (unchanged) | +1,950-2,700 |
| 8 | estimate with lever 1 (unchanged) | +1,450-2,150 |
| **End of Phase 8** | | **21,200-22,650** |

The top end is under 23,500 B. Lever 1 stays binding for Phases 7 and 8 as recorded above. Lever 2
is not needed.

## Budget check: Phase 7 boundary (2026-12-22)

Measured (forge 1.8.5, 200 runs):

| Point | Guard runtime (B) | Notes |
|---|---|---|
| Phase 6 | 17,800 | |
| Phase 7, 7.Q5 A + `AmountTooLarge` | 21,400 | +3,600 (the +3,625 B the owner cited was measured with the arithmetic still in GuardPolicy). Estimate was +1,950-2,700 |
| Lever 2 applied | 21,043 | −357 B. Ten getters removed (`MULTISEND_CALL_ONLY`, `PERMIT2`, `POLICY`, `expectedSingleton`, `guardian`, `keyEpoch`, four delay constants) |
| Phase 7 final | **21,046** | +3 B from explicit local defaults (Slither #39-42). Init 32,457 B. GuardPolicy 9,963 B. Factory runtime 1,838 B, init 34,408 B (14,744 B under 49,152) |

Where Phase 7 overshot (removal experiments on the as-built tree, before 7.Q5): the transient map
together with the post-check debit loop came to about 2,100 B, against an estimate of
1,100-1,500. Token rules (classification call, SPENDER check, revocation) came to about 990 B,
against 250. `lowerCaps` came to about 380 B, against 250.

Recalibration: the observed overshoot ratio is 3,625 / 2,325 (estimate midpoint) = **1.559**. The
ratio is 1.343 against the top of the estimate and 1.859 against the bottom.

| Projection, end of Phase 8 | Phase 8 delta | From 21,400 (before lever 2) | From 21,046 (now) |
|---|---|---|---|
| Old estimate (lever 1 already assumed for upgrade-class recognition) | +1,450-2,150 | 22,850-23,550 | 22,496-23,196 |
| Recalibrated (×1.559) | +2,261-3,352 | 23,661-24,752 | **23,307-24,398** |

**Lever 1 for Phase 8** (the upgrade-class table lookup and payload decoding, for calls to
registered proxies only, never plain transfers): the old estimate already counts recognition at
~250 B (down from ~400) for this lever. The rest that can move is decoding the implementation
address from the upgrade calldata, for the execute-time `extcodehash` check (part of the ~350 B
execute-time checks). Phase 7 measured how much moving code can save: moving classification into
the policy saved 166 B, and moving the arithmetic *cost* 96 B. So the extra saving is estimated at
0-250 B raw, or 0-390 B recalibrated.

**After levers 1 and 2: 22,917-24,398 B.** The top end is over 23,500 B, and even at the full lever
1 saving it is 24,008 B, over the 24,000 B hard gate. Under the budget rule Phase 8 stops here (B.Q1
in `v1-spec.md`).

Also measured, as a check: optimizer runs 50 gives 20,970 B and runs 1 gives 20,964 B, a saving of
at most 82 B. It isn't a usable lever.

## 8.Q6: Phase 8 placement, and the lever-1 rule (owner, 2026-12-22)

- **The lever-1 rule is now: move code to GuardPolicy only where measurement shows it saves
  bytes.** It replaces the fixed list of binding constraints above. Phase 7 showed that the list
  could make the guard larger: moving the bucket arithmetic to the policy cost 96 B (7.Q5).
- **Phase 8 placement (A):**
  - T is a constant pre-filter in the guard, so calls without a T selector never reach the policy;
  - GuardPolicy does the canonical check and decodes the implementation address, only for T
    selectors;
  - the delay `max(7d, wp + 24h)` is computed inline in the guard.
- **One shared library defines T** (`src/libraries/UpgradeSelectors.sol`), and both contracts
  compile it in. A test checks that every T selector passes the guard's pre-filter and is
  classified by the policy (`test_UpgradeSelectors_EveryTableSelectorPrefilteredAndClassified`).
- The policy-placement variant of the delay is measured on a scratch copy. Both numbers are
  recorded under "Budget check: Phase 8".

## Budget check: Phase 8 (2026-12-22)

Measured (forge 1.8.5, 200 runs), built for real as B.Q1 requires, with 8.Q6 A placement:

| Point | Guard runtime (B) | GuardPolicy (B) | Notes |
|---|---|---|---|
| Phase 7 final | 21,046 | 9,963 | |
| Upgrades (P8.1-P8.9, P8.13-P8.15) | 22,820 | 12,260 | +1,774. The recalibrated projection was +2,261-3,352 |
| With migration (P8.10, P8.11) | 23,237 | 12,260 | +417 for migration |
| Phase 8 final | **23,204** | 12,255 | −33 B: the dead EXACT_CALL line in `_delay` was removed (it was an uncovered branch), and the stored period is read only for AUTHORITY. Policy −5 B: `decodeConfig` reuses `_isTableSelector` (Slither #46). Init 36,914 B. Factory runtime 1,838 B, init 38,865 B (10,287 B under 49,152) |

**8.Q6 variant, measured on a scratch copy:** the delay `max(7d, wp + 24h)` computed in GuardPolicy
(`_upgradeDelay` becomes a STATICCALL to `GuardPolicy.upgradeDelay(period)`) gives a guard of 23,300 B and a policy of
12,377 B. Computing it inline is **63 B smaller** in the guard (23,237 against 23,300, both measured
before the −33 B tidy). This is the lever-1 rule as recorded under 8.Q6: the move would cost bytes, so
the delay stays in the guard.

**B.Q1 rule 1 applies:** 23,204 B is at most 23,500 B, so Phase 8 finished normally and the
singleton-migration item stays in v1 (ADR 0015). The margin to the 24,000 B hard gate is 796 B.
Phases 9-13 add no guard code by the build plan (install script, invariants, fork demo, alert bot,
docs). Any change to the guard from here on must be measured against this margin.

Gas: queueing an exact call now costs about 35k more (`_pendingWords` is written for every exact call:
one non-zero word and four zero-to-zero writes), and guard deployment costs about 530k more for the
larger init code. Both are rare governance actions. The constraint here is bytes, not gas.
