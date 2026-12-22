# Slither Triage

Command: `slither . --filter-paths 'lib/|test/|script/' --exclude-dependencies`.

Every finding is either fixed or triaged here, with a reason. Each triaged finding is also listed in
`script/slither-accepted.txt`, keyed by detector and contract member (not by line).
`script/check-slither.sh` (run in CI) fails on any finding missing from that list, and on any list
entry Slither no longer reports. Slither rates `timestamp` as Low, so a plain `--fail-low` would
fail on the accepted #13-16; the list-based gate is exact instead.

## Phase 2 (2026-10-14, Slither 0.11.6)

24 contracts analyzed with 102 detectors: **10 results, all informational or optimization**. No
high, medium or low findings.

| # | Detector | Location | Status | Reason |
|---|---|---|---|---|
| 1 | `dead-code` | `SafeFirewallGuard._activePath()` | Accepted | Test seam for invariant I1.8, used only by `test/harness/SafeFirewallGuardHarness.sol`. It is `internal` with no external entry point, so it adds no attack surface. The alternative, a production view of the transient path, was rejected in Phase 1. |
| 2-4 | `naming-convention` | `SafeFirewallGuard.SAFE`, `MULTISEND_CALL_ONLY`, `PERMIT2` | Accepted | Immutables use UPPER_CASE by Solidity style-guide convention. |
| 5-8 | `naming-convention` | `ISafeFirewallGuard.SAFE()`, `MULTISEND_CALL_ONLY()`, `PERMIT2()`, `IGuardFactory.VERSION()` | Accepted | Getters for the immutables and constant above, named to match. |
| 9 | `too-many-digits` | `GuardFactory._predict` | False positive | The flagged "literal" is `type(SafeFirewallGuard).creationCode`, not a numeric literal. |
| 10 | `immutable-states` | `SafeFirewallGuard._expectedSingleton` | Accepted, revisit in Phase 8 | Deliberately storage: the timelocked singleton-migration item (ADR 0015, Phase 8) updates it. Making it immutable now would change the storage layout when Phase 8 lands. If Phase 8 replaces the guard on migration instead, this becomes an immutable. |

## Phase 3 (2026-10-15, Slither 0.11.6)

26 contracts analyzed with 102 detectors: **11 results**. The 10 from Phase 2 are unchanged
(#1-10 above, same reasons). There are two Phase 3 findings: one fixed, one triaged.

| # | Detector | Location | Status | Reason |
|---|---|---|---|---|
| 11 | `uninitialized-local` | `MultiSendDecoder.decode`: `count` | **Fixed** | Solidity zero-initializes locals, so this wasn't a bug. `count` and `pos` are now initialized explicitly for clarity. |
| 12 | `assembly` | `MemoryReader._load` | Accepted | The approved second assembly exception (ADR 0005; engineering principles). Read-only: one `mload` after an overflow-safe bounds check, no `mstore`, marked `memory-safe`, 100% covered and fuzzed against a byte-by-byte reference. |

## Phase 4 (2026-10-15, Slither 0.11.6)

26 contracts analyzed with 102 detectors: **21 results**, all informational. No high, medium or
low findings. The 11 from Phase 3 are unchanged (#1-10 and #12 above, same reasons). There are 10
Phase 4 findings, all triaged.

| # | Detector | Location | Status | Reason |
|---|---|---|---|---|
| 13-16 | `timestamp` | `queueEscape`, `markExpired`, `_requireExecutable`, `_isLive` | Accepted | The timelock is defined in wall-clock time (ADR 0011). The delays are 48h, 72h and 14 days. A proposer can shift `block.timestamp` by seconds at most, which is negligible at that scale. The boundaries (`eta`, `expiresAt`) are tested at ±1 s. Phase 6: Slither no longer reports `queueEscape`; its `_isLive` check is unchanged and is reported at `_isLive` itself. Entry pruned. |
| 17 | `dead-code` | `SafeFirewallGuard._advanceKeyEpoch` | Accepted | The Phase 7 and 8 power-reducing changes call it (ADR 0023, D6). Until then only the test harness reaches it. It is `internal`, so it has no external entry point. |
| 18 | `low-level-calls` | `SafeFirewallGuard._staticWord` | Accepted | The I4.20 binding reads (ADR 0023): `staticcall` only, with success, length and decode checked explicitly, and every failure reported as `EscapeTargetNotBound`. A high-level call would revert with the target's own data and couldn't be checked against length. `check-guard-opcodes.sh` confirms there are 0 CALL, DELEGATECALL or CALLCODE. |
| 19-22 | `naming-convention` | `ISafeFirewallGuard.ESCAPE_DELAY()`, `CONFIG_DELAY()`, `GUARDIAN_DELAY()`, `EXPIRY_WINDOW()` | Accepted | Getters for the constants, named to match (as #5-8). |

## Phase 5 (2026-12-22, Slither 0.11.6)

The Phase 4 results are unchanged except for two changes: one finding is new and one is gone.

| # | Detector | Location | Status | Reason |
|---|---|---|---|---|
| 17 | `dead-code` | `SafeFirewallGuard._advanceKeyEpoch` | **Resolved** | Production code now calls it: a successful `disableModule(m)` advances the module key epoch (ADR 0024 5.7, 5.8). The accepted entry is pruned. |
| 23 | `timestamp` | `queue` (was `queueSelfCall`; renamed by ADR 0026 S.Q1) | **Pruned (Phase 6)** | Same as #13-16: `_isLive(pending)` in the EXACT_CALL duplicate check (`CallAlreadyPending`) compares against wall-clock `eta`/`expiresAt` over a 72 h delay. Covered by `test_QueueSelfCall_OnePendingPerCalldata` and `test_QueueSelfCall_AgainAfterExpiryGetsNewId` (boundary at `expiresAt` ±1 s). Phase 6: Slither no longer reports `queue` (the keys now come from `ItemKeys`); the duplicate check still calls `_isLive`, which stays accepted as #13-16. Entry pruned. |

## Factory size change (2026-12-22, Slither 0.11.6)

`docs/factory-size-plan.md` implemented. 26 findings, all triaged. #9 moved: `type(SafeFirewallGuard).creationCode`
is now used in `GuardFactory`'s constructor, not in `_predict`, which no longer exists. The
accepted entry was re-keyed to `GuardFactory.constructor` (same false positive).

| # | Detector | Location | Status | Reason |
|---|---|---|---|---|
| 24 | `assembly` | `GuardFactory.deploy` | Accepted | The approved third assembly exception (ADR 0005; engineering principles): one `create2`, `memory-safe`, no `mstore`, after the hash and idempotence checks; a zero result reverts with `GuardDeployFailed`, tested. |
| 25-26 | `encode-packed-collision` | `GuardFactory.deploy`, `predict`: `abi.encodePacked(initCode, abi.encode(config))` | Accepted | EIP-1014 defines the init code as creation code ++ constructor arguments, so packing is the required format. `initCode` is pinned by `GUARD_INITCODE_HASH` to exact bytes of a fixed length, so the boundary between the two parts can't move and two configs can't give the same bytes. |
| 27-28 | `naming-convention` | `GuardFactory.GUARD_INITCODE_HASH`, `IGuardFactory.GUARD_INITCODE_HASH()` | Accepted | An immutable and its getter in UPPER_CASE, as #2-8. |

## GuardPolicy split (2026-12-22, Slither 0.11.6)

28 findings, all triaged. `GuardPolicy` has no findings of its own.

| # | Detector | Location | Status | Reason |
|---|---|---|---|---|
| 29-30 | `naming-convention` | `ISafeFirewallGuard.POLICY()`, `SafeFirewallGuard.POLICY()` | Accepted | Getter for the immutable policy address, named like `SAFE()` and `PERMIT2()` (as #5-8). |

## Phase 7 (2026-12-22, Slither 0.11.6)

**A gap in the gate, found and closed.** Slither 0.11.6 couldn't build IR for
`SafeFirewallGuard._checkAllowed` (since Phase 6) or `_checkOrdinaryCall` (Phase 7): `'Contract'
object has no attribute 'type'`. Slither logs that error but still reports success, and every
detector then skips those functions. So **the Phase 6 Slither result didn't cover step 5 of the
pipeline** (the allowlist check). The cause is in `slithir/convert.py` `propagate_types`: any
member access named `selector` is taken for a function-selector lookup (`f.selector`), and with a
library on the left (`CallViewReader.selector(data)`) it reads `.type` on a `Contract`. Phase 7
surfaced it because `_checkOrdinaryCall`, now blind, is the only caller of `_checkAllowed` and
`_tokenHeadWords`. Both then looked like dead code, and `ETH` looked unused.

| # | Detector | Location | Status | Reason |
|---|---|---|---|---|
| 31 | (Slither IR failure) | `_checkAllowed`, `_checkOrdinaryCall` | **Fixed** | `CallViewReader.selector` was renamed to `selectorOf` (no behaviour change). `script/check-slither.sh` now fails if the Slither log has any `Impossible to generate IR` line. Checked on an export of `HEAD` (Phase 6), where it fails naming `_checkAllowed`. With the fix, the false positives `dead-code` (`_checkAllowed`, `_tokenHeadWords`), `unused-state` (`ETH`) and `uninitialized-state` (`_buckets`) are gone. |
| 32-33 | `assembly` | `OutflowMap._tload`, `_tstore` | Accepted | The first approved assembly exception (ADR 0005; engineering principles): the keccak-keyed transient map, two one-line `memory-safe` helpers. `test_TransientMap_DoesNotWriteLowSlots` and `test_TransientMap_NoCollisionWithTypedTransientVars` check the layout. Both were mutation-checked: `BASE = 0` fails them. |
| 34 | `costly-loop` | `SafeFirewallGuard.remove`: `delete _config[keys[i]]` | Accepted | The loop is bounded: `removalKeys` rejects more than 32 items (`ArrayLengthInvalid`). One SSTORE-to-zero per removed item is the work itself, and it gets a refund. |
| 35 | `cyclomatic-complexity` | `GuardPolicy.removalKeys` (12) | Accepted | One linear, canonical decoder for three array payload shapes. Splitting it per kind would duplicate the offset, count and length checks. Every branch is covered (`check-coverage-complete.sh`). |
| 36 | `divide-before-multiply` | `BucketMath._refill` | Accepted (intended) | `used = (refill * REFILL_PERIOD + cap - 1) / cap` recovers, rounded up, the time the rounded-down `refill` used, so that the rest carries forward (ADR 0012, Phase 7 amendment). Tested by `testFuzz_Bucket_Any24hWindowAtMost2xCap` (mutation-checked: not advancing the clock fails it) and `testFuzz_Bucket_SmallCapStillRefills`. |
| 37-38 | `timestamp` | `SafeFirewallGuard.queue`, `queueEscape`: `pending != 0 && _isLive(pending)` | Accepted, as #13-16 | **Correction:** the Phase 6 entries for #13 (`queueEscape`) and #23 (`queue`) said Slither "no longer reports" them, and they were pruned. That came from #31: with one function's IR missing, Slither stopped propagating the timestamp dependence through `_isLive`. The reasoning in #13-16 and #23 applies unchanged. |
| 39-42 | `uninitialized-local` | `_checkOrdinaryCall.{action,spender,amount}`, `GuardPolicy.removalKeys.itemWords` | **Fixed** | The defaults are now explicit (`TokenAction.NONE`, `address(0)`, `0`; `itemWords = 2` with VALUE_RECIPIENT as the exception), with no behaviour change. |
| 2-8, 19-22, 29-30 | `naming-convention` | `MULTISEND_CALL_ONLY`, `PERMIT2`, `POLICY` (guard and interface), the four delay constants (interface) | **Pruned** | Lever 2 (ADR 0026 budget rule) removed these getters. The immutables are now `internal` and named `_multiSendCallOnly`, `_permit2` and `_policy`. `SAFE` (#2, #5) and `IGuardFactory.VERSION` stay. |

## Phase 8 (2026-12-22, Slither 0.11.6)

No IR errors (the gate checks the log). Two changes were made to the code, the rest is triaged.

| # | Detector | Location | Status | Reason |
|---|---|---|---|---|
| 10 | `immutable-states` | `SafeFirewallGuard._expectedSingleton` | **Resolved** | A matured, executed MIGRATION item writes it (ADR 0015, `_settleSelfCall`), so it has to be storage. Slither no longer reports it. Entry pruned. |
| 43 | `timestamp` | `SafeFirewallGuard._checkUpgradeCall`: `block.timestamp < readyAt` | Accepted, as #13-16 | The upgrade delay is wall-clock time, `max(7 days, period + 24h)` (ADR 0011). A shift of seconds is negligible. The boundary is tested at `readyAt - 1` (`test_ProxyUpgrade_AtExtendedBoundaryMinusOneReverts`) and at `readyAt`. |
| 44-45 | `unused-return` | `GuardPolicy._isTableSelector`, `_upgradeBinding`: tuple from `UpgradeSelectors.shape` | Accepted | `shape` returns the whole row for a selector, and each caller destructures only the fields it uses. Nothing is dropped by mistake: the unnamed fields aren't needed at that point. |
| 46 | `unused-return` | `GuardPolicy.decodeConfig`: `UpgradeSelectors.shape` | **Fixed** | It now calls `_isTableSelector`, with no behaviour change. |
| 47 | `divide-before-multiply` | `GuardPolicy._upgradeImpl`: `(length + 31) / 32 * 32` | Accepted (intended) | It rounds the `bytes` length up to whole words, as the ABI pads it. Truncating is the point. `length <= n` is checked first, so the addition can't overflow. Covered by `testFuzz_UpgradeData_AndCallNonCanonicalBytesRejected` and the canonical `*AndCall` tests. |
| 48-49 | `cyclomatic-complexity` | `GuardPolicy.decodeExactCall` (13), `_upgradeImpl` (12) | Accepted | Linear decoders with one revert per malformed case, as #35. `decodeExactCall` was already split once (`_isTableSelector`, `_upgradeBinding`) for stack depth. Splitting further would spread the canonical rules across helpers. Every branch is covered (`check-coverage-complete.sh`, 100%). |
