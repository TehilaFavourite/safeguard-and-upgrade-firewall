# Progress

Resume from this file. Sources of truth: `docs/engineering-principles.md`, `docs/build-plan.md`,
`docs/v1-spec.md`, `docs/test-plan.md`, `docs/threat-model.md`, `docs/adr/`.

Last updated: 2026-12-22 (Phase 7 done, uncommitted; stopped before Phase 8 on the budget rule, B.Q1).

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
| 6. Allowlist | Done (pushed) |
| 7. Outflows | Done, uncommitted (7.Q5 A, lever 2 applied). Guard 21,046 B |
| 8. Proxy upgrades | Blocked on B.Q1: the projection is over 23,500 B after levers 1 and 2 |
| 9-13 | Not started |

## Toolchain

- forge **1.8.5**, pinned (ADR 0022). Check `forge --version` before every red-check.
- Halmos 0.3.3. Run: `export FOUNDRY_DYNAMIC_TEST_LINKING=false` (exported, not per command), then
  `forge build --ast --force`, then `halmos --contract ERC165Halmos`, then `unset` it and run
  `forge build --force`.
- Fork RPC: the `mainnet` alias in `foundry.toml`, read from `.env` (`ETH_RPC_URL`). Never print it.
- Byte attribution of a contract (per source node via the source map): run solc 0.8.28 on the
  forge build-info input with `evm.deployedBytecode.generatedSources` selected (method in ADR 0026).

## Last green gates (forge 1.8.5, Phase 7 uncommitted, 2026-12-22)

| Gate | Result |
|---|---|
| Unit variant | 516/516, 0 skipped |
| Fork variant | 462/462, 0 skipped |
| Coverage | 100% lines, statements, branches and functions on every `src/` file (`OutflowMap.sol` 100%) |
| fmt, build | ok |
| Sizes | guard runtime **21,046 B** (max 24,000), init 32,457 B; GuardPolicy 9,963 B; factory runtime 1,838 B, init 34,408 B (14,744 B headroom) |
| Opcode gate | guard: 0 CALL/DELEGATECALL/CALLCODE, 14 STATICCALL; GuardPolicy: no calls, storage, transient storage, CREATE or SELFDESTRUCT |
| Seam gate | ok |
| Gas snapshot | regenerated (+0.76% overall, mostly fixtures: `_capEth()` in setup, array removals) |
| Slither | 23 findings, all triaged. **The gate now fails on Slither IR errors**: Slither had silently skipped `_checkAllowed` since Phase 6 (`docs/slither-triage.md` #31) |
| Halmos ERC-165 | PASS, `paths: 2, bounds: []` |
| Stripped bytecode hashes | re-baselined in ADR 0022 (Phase 7 outflows) |
| Mutation check | M7.1-M7.17 all caught. M7.9 needed a new test (`docs/test-plan.md`, Phase 7) |

## Open items

- **B.Q1** (`docs/v1-spec.md`): the recalibrated end-of-Phase-8 projection is 22,917-24,398 B after
  levers 1 and 2 (ADR 0026, "Budget check: Phase 7 boundary"). Over 23,500 B, so stop per the
  budget rule.

## Next step

1. The owner runs the Phase 7 commit commands.
2. The owner answers B.Q1.
3. Phase 8: design questions and invariants for approval, then tests, red check, implement.

## Working mode (owner, 2026-12-22)

Don't stop at phase boundaries. Print commit commands at the end of each phase (Conventional
Commits, no trailers, no mention of AI); the owner runs them. Stop and ask only for: an unsettled
design decision, a security issue or ADR conflict, a gate failure whose fix changes an approved ADR,
RPC or tooling failure, or factory headroom below 4 KB. Collect questions per phase into one message.
Record every answer in the ADR and `v1-spec.md` before writing code that depends on it. Update this
file after every phase.
