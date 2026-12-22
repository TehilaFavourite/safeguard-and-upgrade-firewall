# ADR 0025: Allowlist parameter constraints, removal, and forbidden targets

- Status: Accepted
- Date: 2026-12-22
- Builds on: ADR 0017 (entry shape), ADR 0002 (power-adding changes are timelocked), ADR 0023 (queue
  mechanics, D6 key epochs), ADR 0018 (calls to the guard)
- Amends: ADR 0017 (adds constraints, removal and forbidden-target rules)

## Context

`docs/v1-spec.md` (pipeline step 5) says entries "constrain free parameters such as the recipient",
and threat model §3.1 says an allowlisted contract with attacker-chosen parameters leaks up to the
caps. ADR 0017 fixes the entry as (target, selector, allowValue) but defines no constraint shape. It
also says adding is timelocked and removing is immediate, but not what a change to an existing
entry is, or which pending items a removal cancels. Phase 6 questions 6.Q1, 6.Q3 and 6.Q4.

## Decisions (owner, 2026-12-22)

### 1. Constraint shape (6.Q1, option A)

- An entry carries **at most 4 constraints**. Each is (word index, required 32-byte value).
- Word `i` is the 32 bytes at calldata offset `4 + 32*i`. It is compared **as a raw word**, so a
  dirty encoding (for example an address word with non-zero high bytes) fails the constraint.
- Calldata shorter than `4 + 32*(max constrained index + 1)` is **rejected**.
- Constraints apply to **head words only**. A selector whose free parameter sits inside dynamic data
  (for example a router path) can't be constrained, so it must not be allowlisted. That is part of
  the allowlist review (threat model §5).

Owner's reasoning: this is the smallest rule that stops the attacker-chosen-recipient case. Raw-word
comparison avoids depending on how the target's ABI decoder treats dirty bits.

Considered and rejected: set membership per word (more storage and config surface), and a mask plus
expected values over the first K words (flexible, but hard to review).

### 2. Changes and removal (6.Q3, option A)

- Only **`removeEntry(target, selector)`** and **`removeValueRecipient(target)`** are immediate (P1).
- Each advances its own key's epoch (ADR 0023 D6): the key of `(target, selector)` for an entry, and
  the key of `target` for a value recipient. That supersedes every pending add or replacement for
  the key (`ItemSuperseded`).
- **Every other change** (allowValue, constraints, a new entry) is a **timelocked whole-entry
  replacement** (`CONFIG`, 48h). There is no immediate "narrowing" operation, so "narrower than"
  never needs a definition or a proof.
- To tighten an entry quickly: remove it (immediate), then queue the narrowed entry. A replacement
  queued after the removal records the new epoch, so the removal doesn't supersede it.

### 3. Forbidden targets (6.Q4, option A)

At queue time, as both entry targets and value recipients, these are rejected: `SAFE`, `GUARD`,
`address(0)`, `MULTISEND_CALL_ONLY` and `PERMIT2`.

- `SAFE`: self-calls have their own rule (ADR 0016, ADR 0024).
- `GUARD`: ADR 0018.
- `address(0)`: a batch entry to 0 is normalized to `SAFE` (I5.7).
- `MULTISEND_CALL_ONLY`: reachable only by DELEGATECALL through the batch decoder (ADR 0003). As a
  plain call target it has no use.
- **`PERMIT2`:** an entry on Permit2 would let Permit2's `transferFrom`
  bypass the Phase 7 spender rules (ADR 0004), which are only enforced on the token's own
  `approve`.

## Consequences

- The seam must see the whole calldata of a batch entry, not just the first 4 bytes; see the ADR 0020
  amendment (`CallView`, 6.Q2).
- Each entry's storage holds its constraints as a fixed-size array of 4 (index, value) slots plus a
  count. The read cost is at most 4 word reads per call.
- Tests: `docs/test-plan.md` Phase 6 (A1-A6 plus the rows these decisions add).
