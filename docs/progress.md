# Progress

Resume from this file. Sources of truth: `docs/engineering-principles.md`, `docs/build-plan.md`,
`docs/v1-spec.md`, `docs/test-plan.md`, `docs/threat-model.md`, `docs/adr/`.

Last updated: 2026-12-22 (GuardPolicy split implemented; stopped on the size projection and G.Q1-G.Q5).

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
| GuardPolicy split (ADR 0026) | **Implemented, all gates green, ready to commit** |
| Exact-call generalisation (ADR 0026) | **Blocked on G.Q1-G.Q5** (conflicts with ADRs 0006, 0011, 0015, 0024). Not started |
| 6. Allowlist | **Not started: the owner's rule is to stop unless the end-of-Phase-8 projection is under 22,000 B** (S.Q1) |
| 7-13 | Not started |

## Toolchain

- forge **1.8.5**, pinned (ADR 0022). Check `forge --version` before every red-check.
- Halmos 0.3.3. Run: `export FOUNDRY_DYNAMIC_TEST_LINKING=false` (exported, not per command), then
  `forge build --ast --force`, then `halmos --contract ERC165Halmos`, then `unset` it and run
  `forge build --force`.
- Fork RPC: the `mainnet` alias in `foundry.toml`, read from `.env` (`ETH_RPC_URL`). Never print it.
- Byte attribution of a contract (per source node via the source map): run solc 0.8.28 on the
  forge build-info input with `evm.deployedBytecode.generatedSources` selected (method in ADR 0026).

## Last green gates (forge 1.8.5, `ffee2f4` plus the uncommitted split, 2026-12-22)

| Gate | Result |
|---|---|
| Unit variant | 329/329, 0 skipped |
| Fork variant | 291/291, 0 skipped |
| Coverage | 100% lines, statements, branches and functions (GuardPolicy included) |
| fmt, build | ok |
| Sizes | guard runtime **15,385 B** (max 24,000), init 21,420 B; GuardPolicy 4,643 B; factory runtime 1,838 B, init 23,371 B |
| Opcode gate | guard: 0 CALL/DELEGATECALL/CALLCODE, 10 STATICCALL; GuardPolicy: no calls, storage, transient storage, CREATE or SELFDESTRUCT |
| Seam gate | ok |
| Gas snapshot | regenerated (batches and self-call items: about +9.4k-9.9k) |
| Slither | 28 findings, all triaged (#29-30 new) |
| Halmos ERC-165 | PASS, `paths: 2, bounds: []` |
| Stripped bytecode hashes | re-baselined in ADR 0022 (split) |

## Open items

G.Q1-G.Q5 and S.Q1 (`docs/v1-spec.md`, Open v1 items).

## Next step

1. The owner commits the split.
2. The owner answers S.Q1 (size) and G.Q1-G.Q5. Record them in ADR 0026 (and amend ADRs 0006,
   0011, 0015 and 0024 as answered) and in `v1-spec.md`.
3. Implement the exact-call generalisation (tests first; I5.1-I5.17 must still pass), then
   re-measure and re-project.
4. Phase 6, if the projection allows it.

## Working mode (owner, 2026-12-22)

Don't stop at phase boundaries. Print commit commands at the end of each phase (Conventional
Commits, no trailers, no mention of AI); the owner runs them. Stop and ask only for: an unsettled
design decision, a security issue or ADR conflict, a gate failure whose fix changes an approved ADR,
RPC or tooling failure, or factory headroom below 4 KB. Collect questions per phase into one message.
Record every answer in the ADR and `v1-spec.md` before writing code that depends on it. Update this
file after every phase.
