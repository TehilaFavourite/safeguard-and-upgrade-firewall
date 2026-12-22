# Findings

Things found while building the firewall that are not obvious from the Safe documentation. Each
entry gives the evidence, the test that pins it, and what it changed. The README links here.

## 1. The deployed Safe v1.5.0 accepts dirty address arguments (Phase 4)

**Finding.** The canonical v1.5.0 singleton on mainnet was compiled with solc 0.7.6 and ABI coder v1
(`lib/safe-smart-account/hardhat.config.ts:53`; `Safe.sol` has no `pragma abicoder v2`). ABI coder
v1 does not validate address arguments. `setModuleGuard(x)` with non-zero high 96 bits in the
argument word **succeeds** and stores the low 160 bits. The same sources compiled with solc 0.8.28
(ABI coder v2) revert on that input.

**Why it matters.** The firewall recognises escape steps by their calldata (ADR 0014). If R1 had
decoded the argument by truncation, signers could be shown one encoding of a transaction while a
different, never-reviewed encoding was accepted as the escape. R1 now requires a clean ABI word.
A dirty one is not an escape, so it takes the normal pipeline, and the post-check rejects the
guard-slot change.

**How it was found.** Mutation testing. Removing the clean-bits check survived every unit-variant
test and failed only on the fork variant, which runs the real mainnet bytecode (ADR 0013).

**Pinned by:** `test/unit/EscapePath.t.sol`, `test_Escape_DirtyAddressArgumentGetsNoFastPath`.

**General lesson.** Unit tests on a locally compiled Safe are not evidence about how the deployed
Safe handles input. Every property that depends on decoding or validation is asserted against the
deployed bytecode.

## 2. `safeTxGas` cannot make the inner call fail when `gasPrice == 0` (Phase 4)

**Finding.** With `gasPrice == 0`, the Safe forwards `gasleft() - 2500` to the inner call and
ignores `safeTxGas` (`lib/safe-smart-account/contracts/Safe.sol:180`). `safeTxGas` only matters for
whether a failed inner call reverts the whole transaction (`Safe.sol:184`). The firewall bans
refunds (ADR 0010), so `gasPrice` is always 0.

**Why it matters.** "Consume only on success" (ADR 0023, D7) can't be tested by starving the inner
call of gas. The test uses a target whose inner call reverts instead (`SafeRefusingGuard`), with a
non-zero `safeTxGas`.

**Pinned by:** `test_Escape_NotConsumedWhenSetGuardFails`.

## 3. `makeAddr` addresses can have code on mainnet (Phase 3)

**Finding.** Foundry's `makeAddr("alice")` address has an EIP-7702 delegation on mainnet that
forwards ETH. Tests that treat it as an EOA silently test something else on the fork variant.

**What it changed.** All test recipients use `_eoa(label)`. The Phase 6 allowlist must never rely
on a recipient being code-free (`docs/threat-model.md` §8).

## 4. Slither silently skipped the allowlist check for a phase (Phase 7)

**Finding.** Slither 0.11.6 fails to build its intermediate representation for any function that
calls a library function named `selector`. Its `propagate_types` (`slithir/convert.py`) treats
every member access named `selector` as a function-selector lookup (`f.selector`). When a library
is on the left (`CallViewReader.selector(data)`), it reads `.type` on a `Contract` object and
throws. Slither **logs the error, still reports success**, and every detector then skips the
function. `SafeFirewallGuard._checkAllowed`, step 5 of the pipeline, went unanalysed from Phase 6,
when it was written, until Phase 7.

**How it was found.** Phase 7 moved the only call to `_checkAllowed` into `_checkOrdinaryCall`,
which used the same library function and so failed too. With the caller skipped, Slither reported
`_checkAllowed` and `_tokenHeadWords` as dead code and the constant `ETH` as unused, and those code
paths were clearly live. Running Slither's Python API on a `git archive` of the Phase 6 tree showed
the same IR error for `_checkAllowed`.

**What it changed.**
- `CallViewReader.selector` is now `selectorOf`. Bytecode changed only through the
  re-baselined hashes (ADR 0022); there is no behaviour change.
- `script/check-slither.sh` keeps Slither's log and fails on any `Impossible to generate IR` line.
  It was checked on the Phase 6 tree, where it fails naming `_checkAllowed`.
- With the full analysis, two `timestamp` entries pruned in Phase 6 were only "gone" because of the
  blind spot. They are re-accepted (`docs/slither-triage.md` #31, #37-38).

**General lesson.** A static-analysis gate that passes proves only what the tool actually analysed.
A tool that degrades silently must have its own failure output checked.

## 5. Deregistering and then re-registering a proxy could shorten its exit window (Phase 8)

**Finding.** Two approved rules combined into a bypass:
- ADR 0011: lowering an authority's withdrawal period waits for its current upgrade delay.
- G.Q4: deregistering is immediate and kills pending upgrades, and registering is a 48h config
  change.

So a proxy registered with a 31-day withdrawal period (upgrade delay 32 days) could be deregistered
at once, re-registered with period 0 after 48h, and upgraded 7 days later. That is about 9 days in
total, so downstream users would get under a third of the exit window ADR 0006 promises them.

**How it was found.** Writing the Phase 8 invariants, before any code. Each rule was sound on its
own. The bypass only shows up when every path to a lower period is listed, and "remove, then add
again" is one of them.

**What it changed (8.Q1 A).**
- Deregistering keeps the period, and re-registering lower is a lowering that waits the old delay.
- A per-target UPGRADE epoch kills pending upgrades permanently on deregistration, so
  re-registering can't revive them.

Pinned by `test_Deregister_ThenReregisterLowerWaitsOldUpgradeDelay` and
`test_Deregister_ReregisterDoesNotRevivePendingUpgrade` (ADR 0011 amendment).

**General lesson.** For any value whose decrease is slowed down, check every operation sequence
that ends at a lower value, not just the direct setter.
