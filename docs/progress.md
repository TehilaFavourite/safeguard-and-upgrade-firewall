# Progress

Resume from this file. Sources of truth: `docs/engineering-principles.md`, `docs/build-plan.md`,
`docs/v1-spec.md`, `docs/test-plan.md`, `docs/threat-model.md`, `docs/adr/`.

Last updated: 2026-12-22 (Phase 6 allowlist done, all gates green; Phase 7 waiting on 7.Q1-7.Q4 and approval of O1-O16).

## Phase status

| Phase | Status |
|---|---|
| 0. Traceability | Done |
| 1. Skeleton and harness | Done |
| 2. Bybit stopper | Done |
| 3. MultiSend decoder | Done |
| 4. Timelock and config | Done (`fc1bcea`) |
| 5. Self-call policy | Done (`c9a812d`) |
| Factory size change | Done (`20d37cf`) |
| GuardPolicy split (ADR 0026) | Done (`1001824`) |
| Consolidation + exact-call generalisation (ADR 0026) | Done |
| 6. Allowlist | Done, not yet committed. Guard 17,800 B; end-of-Phase-8 projection 21,200-22,650 B with lever 1 (ADR 0026 "Budget check: Phase 6 boundary") |
| 7. Outflows | Design questions 7.Q1-7.Q4 and invariants O1-O16 waiting on the owner |
| 8-13 | Not started |

## Toolchain

- forge **1.8.5**, pinned (ADR 0022). Check `forge --version` before every red-check.
- Halmos 0.3.3. Run: `export FOUNDRY_DYNAMIC_TEST_LINKING=false` (exported, not per command), then
  `forge build --ast --force`, then `halmos --contract ERC165Halmos`, then `unset` it and run
  `forge build --force`.
- Fork RPC: the `mainnet` alias in `foundry.toml`, read from `.env` (`ETH_RPC_URL`). Never print it.
- Byte attribution of a contract (per source node via the source map): run solc 0.8.28 on the
  forge build-info input with `evm.deployedBytecode.generatedSources` selected (method in ADR 0026).

## Last green gates (forge 1.8.5, Phase 6 uncommitted, 2026-12-22)

| Gate | Result |
|---|---|
| Unit variant | 419/419, 0 skipped |
| Fork variant | 378/378, 0 skipped |
| Coverage | 100% lines, statements, branches and functions. `ConfigWords.sol` is constant-only and listed by name in the gate script, which fails if it ever gains a function; files with `N/A (0/0)` branches pass the branch threshold |
| fmt, build | ok |
| Sizes | guard runtime **17,800 B** (max 24,000), init 26,915 B; GuardPolicy 7,660 B; factory runtime 1,838 B, init 28,866 B |
| Opcode gate | guard: 0 CALL/DELEGATECALL/CALLCODE, 13 STATICCALL; GuardPolicy: no calls, storage, transient storage, CREATE or SELFDESTRUCT |
| Seam gate | ok |
| Gas snapshot | regenerated (+0.5% overall: allowlist lookups and allowlisting fixtures in `setUp`) |
| Slither | 26 findings, all triaged (two `timestamp` entries pruned: Slither now reports the `_isLive` comparison at `_isLive` only) |
| Halmos ERC-165 | PASS, `paths: 2, bounds: []` |
| Stripped bytecode hashes | re-baselined in ADR 0022 (Phase 6 allowlist and family-tagged keys) |
| Mutation check | M1-M9 and R2a-d all caught (`docs/test-plan.md`, Phase 6) |

## Open items

- 7.Q1-7.Q4 (Phase 7 design) and approval of the Phase 7 invariants O1-O16. See the Phase 7
  question message of 2026-12-22. The answers will be recorded in ADR 0004, ADR 0012, ADR 0018 and
  `v1-spec.md`.

## Next step

1. The owner runs the Phase 6 commits.
2. Once 7.Q1-7.Q4 are answered and O1-O16 approved: record them, write the Phase 7 tests, run the
   red check, then implement. Lever 1 is binding: bucket arithmetic and ERC-20 amount and spender
   decoding go in GuardPolicy (ADR 0026).

## Working mode (owner, 2026-12-22)

Don't stop at phase boundaries. Print commit commands at the end of each phase (Conventional
Commits, no trailers, no mention of AI); the owner runs them. Stop and ask only for: an unsettled
design decision, a security issue or ADR conflict, a gate failure whose fix changes an approved ADR,
RPC or tooling failure, or factory headroom below 4 KB. Collect questions per phase into one message.
Record every answer in the ADR and `v1-spec.md` before writing code that depends on it. Update this
file after every phase.
