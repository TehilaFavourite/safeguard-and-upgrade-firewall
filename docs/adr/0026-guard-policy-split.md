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
