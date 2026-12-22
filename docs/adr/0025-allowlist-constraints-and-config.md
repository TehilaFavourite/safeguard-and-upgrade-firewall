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

## Amendment (owner, 2026-12-22, Phase 6): consolidated ABI, kinds, keys, A13-A14

- **6.Q5 (A):** the two removals become one **`remove(kind, payload)`**. It accepts only kinds
  marked removable (`ALLOW_ENTRY`, `VALUE_RECIPIENT`) and reverts `KindNotRemovable(kind)` for any
  other. Escape items can never be removed through it; only `cancelEscape` cancels them. It is
  signed path only, and it is on the closed list (ADR 0018 amendment).
  - Payloads: `abi.encode(address target, bytes4 selector)` for an entry and
    `abi.encode(address target)` for a value recipient, canonical as in ADR 0026 S.Q1.
  - Removal deletes the entry and advances its key's epoch, which supersedes every pending item for
    that key (§2).
  - **Removing an entry that doesn't exist does not revert.** It still advances the epoch and
    emits `KeyEpochAdvanced`, so the alert bot sees it and signers can kill a pending add with it.
- **6.Q6 (A):** `ItemKind.CONFIG` at index 2 becomes **`ALLOW_ENTRY`**, and **`VALUE_RECIPIENT`**
  is appended. Both use the 48h config delay. Later phases append their own kinds. Additions and
  replacements are queued with `queue(kind, payload)` and applied by `execute(id)`:
  - `ALLOW_ENTRY`: `abi.encode(address target, bytes4 selector, bool allowValue, (uint8 index,
    bytes32 value)[] constraints)`, with at most 4 constraints;
  - `VALUE_RECIPIENT`: `abi.encode(address target)`.
  GuardPolicy checks the payload is canonical and the target isn't forbidden (§3), and returns
  `(key, bytes32[5] words)`, which the guard stores (ADR 0026 S.Q2, variant C).
- **6.Q7 (A):** keys are tagged by family for every family (ADR 0023 D6 amendment). In §2, "the key
  of `(target, selector)`" is `keccak256(abi.encode(ALLOW_ENTRY, target, selector))`, and "the key
  of `target`" is `keccak256(abi.encode(VALUE_RECIPIENT, target))`.
- **A13 (owner):** no allowlist decision depends on the target's code, code size or code hash.
  That covers EIP-7702: an allowlisted EOA that gains a delegation designator gets the same
  decisions before and after.
- **A14 (owner):** entries authorise only `Call`. A call matching an entry but using
  `operation = DelegateCall` is rejected. DelegateCall stays limited to the pinned
  `MULTISEND_CALL_ONLY` (ADR 0003) and, from Phase 8, the migration class.

## Amendment (owner, 2026-12-22, Phase 7): more kinds, array removals, reserved selectors

- **Kinds appended:** `SPENDER` (index 5) and `CAP` (index 6), both with the 48h config delay
  (ADR 0004 and ADR 0012 Phase 7 amendments). `SPENDER` is removable. `CAP` is not: `lowerCaps`
  is its reduction.
- **`remove` payloads are arrays** (7.Q3, ADR 0023 D3 amendment). They replace the single-item
  payloads of 6.Q5 and hold 1 to 32 items:
  - ALLOW_ENTRY `abi.encode((address target, bytes4 selector)[])`;
  - VALUE_RECIPIENT `abi.encode(address[])`;
  - SPENDER `abi.encode((address token, address spender)[])`.
  Each is canonical: offset `0x20`, exact length, clean words. The rest of 6.Q5 is unchanged: no
  revert for a missing item, and every item's epoch advances.
- **Reserved selectors (O16).** An ALLOW_ENTRY whose selector is `approve`, `increaseAllowance`
  or `setApprovalForAll` reverts `SelectorReserved(selector)` at queue time. Those calls are
  decided by the approval rule (ADR 0004 amendment). `transfer` and `transferFrom` entries are
  still required: the entry and the cap both apply.
- **Forbidden addresses for the new kinds:** a SPENDER's token and spender both use the §3 list
  (`address(0)`, SAFE, the guard, MULTISEND_CALL_ONLY, PERMIT2). The owner named PERMIT2, SAFE,
  the guard and `address(0)` for spenders; MULTISEND_CALL_ONLY is included because the list is
  shared (minor choice, fails closed). A CAP token has no forbidden list, and `address(0)` there
  means ETH.

## Amendment (owner, 2026-12-22; Phase 8, 8.Q5): the AUTHORITY kind

- **`ItemKind.AUTHORITY = 7`**, payload exactly `abi.encode(address authority, uint256
  withdrawalPeriod)`: a clean address word, and the same forbidden targets as entries (SAFE, the
  guard, MULTISEND_CALL_ONLY, PERMIT2, `address(0)`). A period over 365 days reverts
  `PeriodTooLarge(period)`. That keeps `eta` from overflowing and stops a typo from freezing
  upgrades.
- Delay at queue: 48h, unless the period is lower than the stored period (registered or kept after
  deregistration). Then it waits `upgradeDelay(stored period)` (ADR 0011 amendment).
- `remove(AUTHORITY, abi.encode(address[]))` deregisters, immediately, 1-32 items. It clears the
  flag, keeps the period, and advances the AUTHORITY and UPGRADE epochs.
- **An ALLOW_ENTRY for a T selector reverts `SelectorReserved`** (as O16 does for approvals).
