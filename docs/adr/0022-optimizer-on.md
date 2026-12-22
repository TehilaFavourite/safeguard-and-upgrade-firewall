# ADR 0022: Compile with the optimizer on (200 runs)

- Status: Accepted
- Date: 2026-10-15
- Effective: before Phase 4

## Context

Through Phase 3 the project compiled with the optimizer off (the Foundry default). Safe ships its
audited v1.5.0 contracts with the optimizer **disabled** (`lib/safe-smart-account/CHANGELOG.md:17`).
Our contract sizes grow with every phase, and `GuardFactory` embeds the guard's entire init code
for `new`, so the factory reaches EIP-170's 24,576-byte runtime limit before the guard does.

## Measurements (Phase 3 code)

| | Optimizer off | **Optimizer on, 200 runs** |
|---|---|---|
| `SafeFirewallGuard` runtime | 11,429 B | **6,883 B** |
| `GuardFactory` runtime | 14,964 B | **8,669 B** |
| Both hooks, signed tx (fork; mainnet Safe unchanged) | 68,874 gas | 56,675 gas |
| Pre-check, 3-entry batch (fork) | 66,151 gas | 53,008 gas |
| Decoder alone, 32 entries | 301,425 gas | 167,527 gas |

## Options

### A. Optimizer off
- (+) Matches how Safe ships its audited code.
- (+) Bytecode maps more directly to the source.
- (−) About 40% larger, which puts the factory at risk under EIP-170 as Phases 4–8 add code.

### B. Optimizer on, 200 runs
- (+) About 40% smaller and 18–20% cheaper per guarded transaction.
- (−) Optimizer passes have had bugs (see the known-bugs check below).

## Decision

**Option B**, optimizer on with `runs = 200`, effective before Phase 4 (owner, 2026-10-15).

Owner's reasoning: size is the binding constraint, because the factory embeds the guard's init code
under EIP-170. Gas per transaction is cents either way.

*(Update, owner 2026-12-22.)* The factory no longer embeds the guard in its runtime
(`docs/factory-size-plan.md`), so the guard itself is now the binding contract. Its size gate is
**24,000 B** (576 B under EIP-170), up from 22,000 B. Runs = 200 stays. Measured at Phase 5 on the
unit variant: runs 50 and 1 save only 145 B and 166 B and cost 2-3% more gas per transaction (signed
ETH transfer 228,007 / 231,050 / 234,384 at 200 / 50 / 1), so lowering runs doesn't solve the
guard's size. The structural answer is ADR 0026 (GuardPolicy split).

## Conditions, and their results (2026-10-15)

1. **All Phase 1–3 tests re-run under the new setting:** unit **150/150**, fork **119/119**.
2. **Every gate re-run:**
   - opcode check: ok (0 CALL/DELEGATECALL/CALLCODE, 5 STATICCALL);
   - seam check: ok;
   - coverage gate: ok (every `src/` file present, 100% lines and ≥95% branches per file);
   - sizes: guard 6,883 B, factory 8,669 B.
3. **Per-file coverage thresholds kept.**
4. **Solidity known-bugs check for 0.8.28.**
   - **Source:** `docs/bugs_by_version.json` and `docs/bugs.json` from `ethereum/solidity` (`develop`),
     downloaded 2026-10-15. 0.8.28 lists 7 bugs.
   - **Our configuration:** legacy pipeline (`via_ir = false`), optimizer on with default details,
     which means **the Yul optimizer is enabled** (verified in the build-info:
     `{"enabled": true, "runs": 200}`, no `details`), `evm_version = cancun`.

| Bug | Severity | Conditions | Applies to us? |
|---|---|---|---|
| `TransientStorageClearingHelperCollision` (fixed 0.8.34) | **high** | `viaIR`, cancun | **No:** `via_ir` is off. **Rule: never enable `via_ir` on 0.8.28.** The guard clears transient state and also uses storage, so the bug would be relevant under via-IR. |
| `UnsoundSpillInMutualRecursion` (fixed 0.8.36) | medium | `viaIR` | No |
| `SpillSlotCollisionAcrossMutualRecursion` (fixed 0.8.37) | low/medium | `viaIR` | No |
| `MisorderedNamedParametersInRequireWithCustomErrors` (fixed 0.8.37) | very low | `viaIR` | No |
| `MemoryByteArrayElementDeleteClearsWholeWord` (fixed 0.8.37) | low/medium | legacy pipeline | **Not triggered:** `src/` contains no `delete`. Rule: no `delete` on memory `bytes` elements. |
| `LostStorageArrayWriteOnSlotOverflow` (fixed 0.8.32) | low | none | **Not triggered:** `src/` has no storage arrays. Recheck whenever a storage array is added (Phases 6+). |
| `YulOptimizerKnowledgeBaseStaleBookkeeping` (fixed 0.8.38) | low | `yulOptimizer` | **⚠️ In scope.** The Yul optimizer is on under our settings. It runs on inline assembly and on solc's generated Yul utility code. The bug can replace a load with a stale value, or drop a needed store, when two addresses computed from a reassigned variable coincide at runtime. Our current assembly is a single `mload` (`MemoryReader`), but the Phase 7 transient token map (keccak-keyed `tstore`/`tload`) is exactly the kind of code to worry about. **Owner decision pending:** see the sub-decision. |

### Sub-decision: the Yul-optimizer bug (owner, 2026-10-15): option A

- **A. Keep the legacy optimizer on, turn the Yul optimizer off**
  (`[profile.default.optimizer_details] yul = false`). Measured: guard **7,461 B** (+578), factory
  **9,731 B** (+1,062). Both are still far under the caps. This removes the bug's precondition.
- **B. Upgrade solc to ≥ 0.8.38**, which fixes all 7 listed bugs. This needs a new known-bugs check
  for that version, a re-run of everything, and a check of the `transient` and other features we
  rely on.
- **C. Accept it** (low severity) and add targeted differential tests for the Phase 7 transient map.

**Decided: A.** `[profile.default.optimizer_details] yul = false`.

## The frozen toolchain

**solc 0.8.28, legacy pipeline (`via_ir` off), optimizer on with `runs = 200`, Yul optimizer off.**

- **Verified in the build-info:** `{"enabled": true, "runs": 200, "details": {"yul": false}}`,
  `viaIR` unset.
- **Re-run under it on the committed Phase 3 code:**
  - unit **150/150**, fork **119/119**;
  - opcode, seam and coverage gates ok, fmt clean;
  - sizes: `SafeFirewallGuard` **7,461 B** runtime (8,423 B init), `GuardFactory` **9,731 B**.
- **The compiler version is revisited once, deliberately, before the Phase 10 freeze**, with a fresh
  known-bugs check (0.8.38+ fixes every bug listed above). There are no ad-hoc changes before then.
- **Regardless of compiler settings,** the Phase 7 transient map is fuzzed against a plain reference
  implementation (a storage-backed mapping and array) for every operation.

### Test toolchain: forge pinned at v1.8.5 (owner, 2026-10-22)

**forge 1.8.5 locally and in CI, pinned exactly, never `stable` or `latest`.**

- **Why.** CI installed whatever forge was stable (`foundry-toolchain@v1` with no version), while
  local runs used 1.5.1. Forge 1.8.5 treats each top-level test call as its own transaction. It
  resets transient storage between those calls and charges intrinsic gas (about 21,000) for each.
  `test_PostHook_PathMismatchReverts` relied on transient state carrying over between two pranked
  calls, so it failed in CI only. It was rewritten to produce the mismatch inside one real
  execution (a module transaction that delegatecalls a forwarder into the signed post-hook, on
  `PostCheckOnlyGuard`). Transient storage is per transaction by definition, so no test may rely on
  how forge handles it between top-level calls.
- **Forge is the test tool; solc produces the bytecode.** Bytecode hashes (`forge inspect <C>
  bytecode|deployedBytecode | cast keccak`) were recorded before and after the upgrade, on the same
  commit (`e138bfd`). They are identical:

  | Contract | Init code (`bytecode`) | Runtime (`deployedBytecode`) |
  |---|---|---|
  | `SafeFirewallGuard` | `0xb2d3eea9c048446dad6791a9e9dfd63c96eaabb5482895674c1b63126b2b8264` | `0xc33f31eab444e03fcbb08d8161af2b84c42e58f73b137f4284f2f36141fa6056` |
  | `GuardFactory` | `0xb2f938e1bd997d776650a213ddce0efb5afc535081ac649e4c424a12a9b341d8` | `0x736b2531c99c15af510c550a3a57c62cc2b7aa140a40143274dc5eabe7067524` |

  Any future forge change repeats this check: the hashes must match, or the change is a compiler
  change and needs the known-bugs check above.
- **The check strips solc metadata (owner, 2026-12-22).** The table above hashed the raw bytecode,
  so the relicense (`f86434b`) broke it with no change to the code: the SPDX headers are in the
  source, the source hash is in the metadata, and the metadata is in the bytecode.
  `script/bytecode-hashes.sh` now hashes init code and runtime code with **every** solc CBOR metadata
  blob removed. A blob is removed only if it matches solc's 53-byte layout exactly
  (`a2 64 'ipfs' 58 22 <34-byte multihash> 64 'solc' 43 <3-byte version> 00 33`), and the script
  fails if it finds none. Every match is removed, not only the trailing one: `GuardFactory` embeds
  the `SafeFirewallGuard` creation code for `new`, and with it the guard's metadata blob, so the
  factory carries two. Checked with a throwaway comment added to `SafeFirewallGuard.sol`: the raw
  factory init-code hash changed, all four stripped hashes did not. What the stripped hash does
  not cover is exactly the metadata: the solc version inside it is checked by the compiler pin, not
  by this table. **Re-baseline rule:** the table is replaced only when `src/` logic changes on
  purpose (a phase's implementation), and each replacement records the commit and the reason here.
  A hash that moves without an intended logic change means the compiler output changed, so it gets
  the known-bugs check above, not a re-baseline. The check is a per-phase gate
  (`docs/engineering-principles.md`, workflow step 4).

  New baseline, forge 1.8.5, at `f86434b`, metadata stripped (this replaces the table above):

  | Contract | Init code (`bytecode`), stripped | Runtime (`deployedBytecode`), stripped | Blobs |
  |---|---|---|---|
  | `SafeFirewallGuard` | `0x3e2f0c2fc25d7c8e830d6e2df4e5d728f144114262a1690ebe95a09f2bd0dd16` | `0x2b2c249b5463f39b6df538aa0de6d765d25feacbd2c13027f4a4936de86d5063` | 1 |
  | `GuardFactory` | `0x8d14cde235e6187467cf4d26516712a2972792bfe2f39f631cf08814ece9cfaa` | `0x93e5c6319d8ad5ea7f29c7f5d71066bee393f400bf6c4be92ced5a22b661bd14` | 2 |

  The attribution comment added to `src/interfaces/ISafeGuards.sol` afterwards left all four
  stripped hashes unchanged. It moved five gas snapshot entries by ±12 gas (metadata bytes, as in
  `f86434b`), and the snapshot was regenerated.

  **Re-baseline (2026-12-22), Phase 5.** Reason: `src/` logic changed on purpose, for the Phase 5
  self-call policy (ADR 0024). Base commit `16042f2` plus the Phase 5 commits. Forge 1.8.5,
  metadata stripped. This replaces the `f86434b` table:

  | Contract | Init code (`bytecode`), stripped | Runtime (`deployedBytecode`), stripped | Blobs |
  |---|---|---|---|
  | `SafeFirewallGuard` | `0xc854895add84595aab9edf894ca5e7f7e40f1adb261e94c2bc64d5500f7010a8` | `0x0877c045fe701d43ef965c333f7f69fb3a373bb2c035d67a15b062c6eda5f9cc` | 1 |
  | `GuardFactory` | `0x93c4e74080540b89d0baf99caffbb701e19df8ffa7b2cf7295ae30dcf54f0886` | `0x6a0e9410c397ab15e775b685cb2ab7cbbf1777c9f6ca95730007ea05d2a57a42` | 2 |
  **Re-baseline (2026-12-22), factory size change.** Reason: `src/` logic changed on purpose:
  `GuardFactory` now takes the init code from the caller and CREATE2s it
  (`docs/factory-size-plan.md`). Base commit `2b1024b`. The guard's hashes are unchanged. The
  factory's runtime now has 1 metadata blob, because it no longer embeds the guard:

  | Contract | Init code (`bytecode`), stripped | Runtime (`deployedBytecode`), stripped | Blobs (init / runtime) |
  |---|---|---|---|
  | `SafeFirewallGuard` | `0xc854895add84595aab9edf894ca5e7f7e40f1adb261e94c2bc64d5500f7010a8` | `0x0877c045fe701d43ef965c333f7f69fb3a373bb2c035d67a15b062c6eda5f9cc` | 1 / 1 |
  | `GuardFactory` | `0xd1e1bf86c24be8c2cf296d85d64520d4f25db5a2c70569f1baa9b0a8ac856148` | `0x1549a36273f34c07e5d451f40b0b7955f78650049ffba1ce6374de2cdd01c860` | 2 / 1 |

  Deploy cost: +276,467 gas (`test_Factory_GuardBoundToSafe`, 3,522,155 → 3,798,622), the calldata
  for the init code, as the plan predicted. It is paid once per Safe and once per replacement
  guard.
  **Re-baseline (2026-12-22), GuardPolicy split.** Reason: `src/` logic changed on purpose: pure
  computation moved into `GuardPolicy` (ADR 0026), and `FirewallConfig` gained `policy`. Base
  commit `ffee2f4`. The guard's init code now embeds GuardPolicy's runtime code for the codehash
  check, so it carries 2 metadata blobs; the factory's init code carries 3.

  | Contract | Init code (`bytecode`), stripped | Runtime (`deployedBytecode`), stripped | Blobs (init / runtime) |
  |---|---|---|---|
  | `SafeFirewallGuard` | `0x0bc9e26a462707abe82f6914164465a8004e3e2df934f822d0e99de672dbf469` | `0xdb3581f1e4a139406744ad54c8d19762c4ab15bd4efb8557a1b7e0d99b3681e3` | 2 / 1 |
  | `GuardFactory` | `0x753d3f065c85ec4a7d5f1b4053829db2a10a627b3153b3839359a023bd92f6b3` | `0x1eeb808e53932e42005594c84b13c24929c8c53ec0d818995d800c3372b77be5` | 3 / 1 |
  | `GuardPolicy` | `0x6af92968c20a5979e9dc0b762812a709f57305c71e09ae8fd5116f7d3afc13a5` | `0xa2103d5ccc16060393e162db8f6a16e81b1806b6cb1ac9c077e12f4fdd9104af` | 1 / 1 |
  **Re-baseline (2026-12-22), generic queue and exact-call items.** Reason: `src/` logic changed
  on purpose. `queue(kind, payload)`, `execute(id)` and the merged `cancel(id)` replace the
  per-kind functions; self-call items became EXACT_CALL items keyed by
  `keccak256(abi.encode(target, operation, data))`; the payload decoders live in GuardPolicy
  (ADR 0026 S.Q1, S.Q2, G.Q1-G.Q5). Base commit `1001824`.

  | Contract | Init code (`bytecode`), stripped | Runtime (`deployedBytecode`), stripped | Blobs (init / runtime) |
  |---|---|---|---|
  | `SafeFirewallGuard` | `0x946e03d1a8e38861056f0ce25ceb93318768f540b020a03908d70378429ef2c7` | `0x5b74f26d57c90f31776b55b820d6f5532d857b54b13c618df1ae242d5159c931` | 2 / 1 |
  | `GuardFactory` | `0x9ba4591573462d14c88ccb6a0505ca262f4f51278bb562eea168b04019059521` | `0x1eeb808e53932e42005594c84b13c24929c8c53ec0d818995d800c3372b77be5` | 3 / 1 |
  | `GuardPolicy` | `0x75a68b384b7c201fc1f0050b875b73035b290895838f9f04c29c5a4b6ab3a992` | `0xcf8968dc7f4435d41c1912c6d1dbd529d7d9057d41dadd42f5f66a8d2c8521bb` | 1 / 1 |

  The factory runtime hash is unchanged: the factory's code doesn't change, only the guard init
  code it hashes in its constructor.

  **Re-baseline (2026-12-22), Phase 6 allowlist and family-tagged keys.** Reason: `src/` logic
  changed on purpose. Phase 6 adds the call allowlist (ALLOW_ENTRY and VALUE_RECIPIENT items,
  `remove`, `_checkAllowed`, the `CallView` reader) and tags every key by family
  (`ItemKeys`, ADR 0023 D6 amendment; ADR 0025 Phase 6 amendment).

  | Contract | Init code (`bytecode`), stripped | Runtime (`deployedBytecode`), stripped | Blobs (init / runtime) |
  |---|---|---|---|
  | `SafeFirewallGuard` | `0x65ae4e89ebab3983e3ddc2d2b4081b38299855bed578ee91026a69f01dce108f` | `0x3d4af0bf915e62910401c6df76fb00aa625c5a7714aea9ff6ee31f7985b37a6c` | 2 / 1 |
  | `GuardFactory` | `0xb502ccc0bd0a65323947ddcf197030861e5ea1a2fc40237678c4d565bfc52b64` | `0x1eeb808e53932e42005594c84b13c24929c8c53ec0d818995d800c3372b77be5` | 3 / 1 |
  | `GuardPolicy` | `0xe50bec3af481172cceda6f8b17701f7fc5ce8746cbf0289f644c8c317b3d55af` | `0x32c3fdf864d4757e0d0619cef1d027a6440112309ec4bf5851f10a54b93ee44e` | 1 / 1 |

  The factory runtime hash is again unchanged, for the same reason.

  **Re-baseline (2026-12-22), Phase 7 outflows.** Reason: `src/` logic changed on purpose. Phase 7
  adds outflow caps (`BucketMath`, the transient `OutflowMap`, CAP and SPENDER items, `lowerCaps`,
  token-call classification in GuardPolicy) and lever 2, which removes the view getters (ADR 0026,
  Phase 7 budget check). It also renames `CallViewReader.selector` to `selectorOf`
  (`docs/slither-triage.md` #31).

  | Contract | Init code (`bytecode`), stripped | Runtime (`deployedBytecode`), stripped | Blobs (init / runtime) |
  |---|---|---|---|
  | `SafeFirewallGuard` | `0xcee13488aba0202fd76941eb91b0557b75d09a2f12f5fd96986cd961922ecb66` | `0x477c7ea16023704fb2a78ab7dfdfe5101ba615383e4c179f57bea98397246e60` | 2 / 1 |
  | `GuardFactory` | `0xab89fd01cf1a8a29a276166b84dd952cd345fa6ea8390dd9ed3597d3f175a5c1` | `0x1eeb808e53932e42005594c84b13c24929c8c53ec0d818995d800c3372b77be5` | 3 / 1 |
  | `GuardPolicy` | `0x39c149b0b8a3bd7fb5495f9b21b119e9af1744fc73be867ea26e31d4c73fb890` | `0x99533b09b9f341a80cb59011d41c233cf9a53e4465c27a25ff0906fc74cf9b92` | 1 / 1 |

  The factory runtime hash is unchanged again, for the same reason.
- **Re-baseline (2026-12-22), Phase 8 upgrades and migration.** Reason: `src/` logic changed on
  purpose. Phase 8 adds the AUTHORITY kind and the UPGRADE key family, the shared `UpgradeSelectors`
  table, upgrade-class calls as matured exact-call items with code binding (ADR 0006, 0011
  amendments), and the singleton-migration item (ADR 0015).

  | Contract | Init code (`bytecode`), stripped | Runtime (`deployedBytecode`), stripped | Blobs (init / runtime) |
  |---|---|---|---|
  | `SafeFirewallGuard` | `0x63610fed05556e581c7824ebae06e9fd255da84caed0839bc41397dc07a7baa0` | `0x5059f8a1516c8d7039fb808c5020aecc1df705e3b174c09a417b1ad22e014f10` | 2 / 1 |
  | `GuardFactory` | `0x08cd867e772253e3e52e156edee992ebfb8746c488b06af71d142131a0ac1762` | `0x1eeb808e53932e42005594c84b13c24929c8c53ec0d818995d800c3372b77be5` | 3 / 1 |
  | `GuardPolicy` | `0x15b9c43e59780d3834a3013db62853e625ac22803903f6ccdd86f0fededcf031` | `0x71697d5e637a79bbfc5a1a09bc44442096c55f064fbd950803b80592977bba9a` | 1 / 1 |

  The factory runtime hash is unchanged again, for the same reason.
- **Evidence for a later upgrade to forge 1.9.0 (2026-12-22), not an upgrade.** Before 1.8.5 was
  reinstalled locally, the suite ran on forge 1.9.0 at `f86434b`: the fork variant passed 188/188
  with 0 skipped (`forge test -j 1 --match-contract 'ForkTest|ForkInfra'`), and the Halmos ERC-165
  proof passed (`paths: 2, bounds: []`). The unit variant, the gates and the bytecode-hash check
  were not run on 1.9.0. Moving to 1.9.0 is a deliberate change that needs its own ADR entry and
  this full check.
- **Re-run on 1.8.5 at `f86434b` (2026-12-22):** unit 225/225 and fork 188/188 (both `-j 1`, 0
  skipped), coverage 100% (completeness gate ok), fmt clean, opcode, seam and size gates ok, gas
  snapshot check ok, Slither 21 findings (all triaged), Halmos ERC-165 proof PASS.
- **Every gate re-run on 1.8.5:** unit 219/219, fork 188/188, coverage 100% (completeness gate ok),
  fmt clean, opcode, seam and size gates ok, Slither 21 findings (all triaged).
- **Measured gas changed, the code didn't.** Each top-level test call now includes intrinsic gas,
  and fork tests run under the fork block's gas limit (about 57M, not 1B). So gas figures are
  comparable only within one forge version. The snapshot was regenerated on 1.8.5 as the new
  baseline.
- **The snapshot gate** (`script/gas-snapshot.sh`) covers unit-variant tests that are not fuzz
  tests. Fuzz means change with the inputs (even with a fixed seed they differed between sequential
  and parallel runs), and fork entries would need RPC in the unit job. With this scope the snapshot
  is deterministic and needs no secrets.
- **The 1.5.1 `expectRevert("")` panic is fixed in 1.8.5.** `vm.expectRevert(bytes(""))` against
  non-empty revert data now fails the test cleanly. Checked with a throwaway probe, which was then
  deleted. `_execTxExpectEmptyRevert` stays: it states the intent explicitly and doesn't depend on
  a forge version.
- **New in 1.8.5: lint warnings at build time** (`block-timestamp`, `require-revert-in-loop`,
  `reentrancy-events`, `encode-packed-collision`, `environment-read-across-mutation` in tests).
  They are warnings only. They're triaged when the code they point at is next touched.
- **CI pins every action to a commit SHA and pins the runner image (`ubuntu-24.04`)**, for the same
  reason (ADR 0013).

## Consequences

- The fork variant still runs the real mainnet Safe (built with 0.7.6, optimizer off). The unit
  variant's locally built Safe is now compiled with the optimizer on, which is another reason the
  fork variant stays mandatory (ADR 0013).
- Any change to the compiler version, the optimizer settings or `via_ir` requires this known-bugs
  check again, plus a full re-run of tests and gates.
- Any change to the forge version requires the bytecode-hash check above, plus a full re-run of
  tests and gates on both variants.
