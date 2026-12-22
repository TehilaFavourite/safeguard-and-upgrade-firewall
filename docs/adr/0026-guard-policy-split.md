# ADR 0026: Move pure policy computation into a fixed, codehash-pinned GuardPolicy contract

- Status: **Accepted in principle** (owner, 2026-12-22). The list of moved functions (below) is
  **proposed**, pending owner approval.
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
- Open (owner): which groups move, and where the policy address comes from (`docs/v1-spec.md`, Open
  v1 items).
