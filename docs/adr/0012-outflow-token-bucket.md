# ADR 0012: Outflow window as a per-token token bucket

- Status: Accepted
- Date: 2026-10-09
- Refines: ADR 0005 (moves cap enforcement from the pre-check to the post-check)

## Context

ADR 0004 sets per-token caps over a rolling window, but doesn't define the window. The choice
affects storage, gas, the worst-case loss, and when a transaction blocked by the cap becomes valid
again.

## Options

### A. Per-token token bucket
Capacity = cap, refilling linearly at cap per 24h.
- (+) O(1) storage per token (level and last update).
- (+) No reset moment to time an attack around.

### B. Fixed 24h buckets (reset at boundaries)
- (−) Same 2× cap bound as A, plus timing games at the reset (spend the cap just before the reset
  and again just after).

### C. True sliding window (log of every outflow)
- (−) Unbounded storage and gas.

## Decision

**Option A.** Checked and debited in the post-check, consistent with ADR 0005's decision to record
only when `success == true`.

**Bounds:**
- at most **cap per transaction** (a batch counts as one transaction);
- at most **2× cap in any 24h period** (a full bucket plus 24h of refill).

## Consequences

- **Enforcement moves to the post-check.** ADR 0005 said the cap is enforced in the pre-check;
  this ADR moves it to the post-check. A revert in the post-check undoes the whole transaction,
  so enforcement is equivalent. Reentrancy is blocked (ADR 0005), so no nested transaction sees a
  stale level.
- **Passing the amount.** The pre-check still computes the transaction's per-token totals and
  passes them to the post-check through transient storage. `checkAfterExecution` only receives
  `(txHash, success)`.
- **Optional fail-fast.** The pre-check may also reject a transaction whose total exceeds the
  current level, to fail before execution and save gas. The post-check stays authoritative.
- **Deny by default.** Unconfigured tokens have capacity 0 (P2).
- **Blocked transactions.** A transaction blocked by the cap becomes valid again as the bucket
  refills, without any state change. The runbook's immediate cancellation applies.

## Cap changes (owner, 2026-10-10)

- **Settle first.** Before any cap change, settle the bucket to the current timestamp using the
  **old** rate. The new rate never applies retroactively to time that has already passed.
- **Raising** keeps the current level. It refills at the new rate, with no instant top-up.
  Timelocked (48h config).
- **Lowering** clamps the level to the new cap. Immediate through the signed path (P1).
- **Lowering also cancels pending raises.** A power-reducing change to a key (here, a token's cap)
  cancels every pending power-adding change to that same key. Otherwise an incident-time lowering
  would be undone when an already-queued raise matures. Cancelling only reduces power (P1).
  Immediate lowering is signed-path only, so it can't be used for griefing.

## Amendment (owner, 2026-12-22, Phase 7): lowering, settlement and storage

- **Immediate lowering is `lowerCaps(address[] tokens, uint256[] caps)`** (7.Q3 A). It is signed
  path only and on the closed list (ADR 0018). It takes 1 to 32 entries with equal lengths. Empty
  or oversized arrays revert `ArrayLengthInvalid`, unequal lengths revert `ArrayLengthMismatch`.
  - Each new cap must be ≤ the current cap, so 0 → 0 is allowed. Otherwise it reverts
    `CapNotLower`.
  - For each token, the bucket settles at the old rate, the level is clamped to the new cap, the
    new cap is stored, and the token's `CAP` key epoch advances. That supersedes every pending CAP
    item for the token (D6).
- **Raising, and any queued change, is a `CAP` item.** Payload `abi.encode(address token, uint256
  cap)`, 48h. `token == address(0)` means ETH. Executing it uses the same settle → clamp → store
  steps, so a queued lowering also clamps. A raise keeps the settled level (no instant top-up), and
  a token's first cap starts with an empty bucket. Caps above `type(uint192).max` revert
  `CapTooLarge` at queue time. CAP is not removable; lowering to 0 is the reduction.
- **Settlement is exact over time.** The refill is `cap * elapsed / 24h`, rounded down. The
  seconds the rounding didn't credit are carried forward (`updatedAt` moves back by
  `remainder / cap`), so frequent debits can't starve a small-cap bucket. On a cap change the
  carried time is discarded, so the new rate never applies to time before the change. A full
  bucket resets `updatedAt` to now.
- **Uncapped tokens.** A debit against cap 0 reverts `TokenNotCapped(token)`, even for amount 0
  (ADR 0004 amendment, 7.Q1).
- **Storage (owner-approved minor choice):** per token, `level` (uint192) and `updatedAt` (uint64)
  share one slot, and `cap` (uint192) has its own.
- **No early rejection in the pre-check** (owner-approved minor choice). The post-check is the only
  enforcement point.
- **Events:** `OutflowDebited(token, amount, levelAfter)` for each debited token, for the bot's
  near-exhaustion alert, and `CapSet(token, cap, level)` whenever a cap is stored.
- The arithmetic (settle, clamp, debit) is the internal library `BucketMath`, compiled into the
  guard (7.Q5 A, owner 2026-12-22). It was first built in GuardPolicy under lever 1. That broke
  ADR 0026 P.Q1 (GP2, GP3), because ETH counts (O2), so every plain ETH transfer would have called
  the policy in the post-check. Inlined, it is also 96 B smaller. Token classification stays in
  GuardPolicy, behind a selector pre-filter, so plain transfers never reach it.
- **`success == false` debits nothing** (O18), on both paths. The per-token totals are cleared in
  every post-hook that isn't a fast path, whatever `success` is.
