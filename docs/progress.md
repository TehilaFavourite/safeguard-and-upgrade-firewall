# Progress

Resume from this file. Sources of truth: `docs/engineering-principles.md`, `docs/build-plan.md`,
`docs/v1-spec.md`, `docs/test-plan.md`, `docs/threat-model.md`, `docs/adr/`.

Last updated: 2026-12-22 (Phase 8 done, uncommitted; Phase 9 questions sent).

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
| 7. Outflows | Done (`c2276ce`, pushed). Guard 21,046 B |
| 8. Proxy upgrades and migration | Done (uncommitted). Guard 23,204 B; migration kept (B.Q1 rule 1) |
| 9. Install | Invariants and 9.Q questions sent to the owner |
| 10-13 | Not started |

## Toolchain

- forge **1.8.5**, pinned (ADR 0022). Check `forge --version` before every red-check.
- Halmos 0.3.3. Run: `export FOUNDRY_DYNAMIC_TEST_LINKING=false` (exported, not per command), then
  `forge build --ast --force`, then `halmos --contract ERC165Halmos`, then `unset` it and run
  `forge build --force`.
- Fork RPC: the `mainnet` alias in `foundry.toml`, read from `.env` (`ETH_RPC_URL`). Never print it.
- Byte attribution of a contract (per source node via the source map): run solc 0.8.28 on the
  forge build-info input with `evm.deployedBytecode.generatedSources` selected (method in ADR 0026).

## Last green gates (forge 1.8.5, Phase 8 uncommitted, 2026-12-22)

| Gate | Result |
|---|---|
| Unit variant | 587/587, 0 skipped |
| Fork variant | 530/530, 0 skipped |
| Coverage | 100% lines, statements, branches and functions on every `src/` file |
| fmt, build | ok |
| Sizes | guard runtime **23,204 B** (max 24,000; 796 B margin), init 36,914 B; GuardPolicy 12,255 B; factory runtime 1,838 B, init 38,865 B (10,287 B headroom) |
| Opcode gate | guard: 0 CALL/DELEGATECALL/CALLCODE, 14 STATICCALL; GuardPolicy: no calls, storage, transient storage, CREATE or SELFDESTRUCT |
| Seam gate | ok |
| Gas snapshot | regenerated. An exact-call queue costs about +35k (`_pendingWords` for every exact call); guard deployment about +530k |
| Slither | 28 findings, all triaged (`docs/slither-triage.md`, Phase 8). #10 resolved, #46 fixed |
| Halmos ERC-165 | PASS, `paths: 2, bounds: []` |
| Stripped bytecode hashes | re-baselined in ADR 0022 (Phase 8 upgrades and migration) |
| Mutation check | M8.1-M8.35 all caught. M8.32 needed a new test (`docs/test-plan.md`, Phase 8) |

## Open items

- Phase 9 questions (9.Q*), sent with the Phase 8 report.
- The 796 B margin to the 24,000 B gate: any later guard change must be measured against it.

## Next step

1. The owner runs the Phase 8 commits.
2. The owner answers the Phase 9 questions and approves the I-rows.
3. Phase 9 tests, red check, implementation, gates.

## Working mode (owner, 2026-12-22)

Don't stop at phase boundaries. Print commit commands at the end of each phase (Conventional
Commits, no trailers, no mention of AI); the owner runs them. Stop and ask only for: an unsettled
design decision, a security issue or ADR conflict, a gate failure whose fix changes an approved ADR,
RPC or tooling failure, or factory headroom below 4 KB. Collect questions per phase into one message.
Record every answer in the ADR and `v1-spec.md` before writing code that depends on it. Update this
file after every phase.
