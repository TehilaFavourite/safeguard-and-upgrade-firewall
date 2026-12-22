# Progress

Resume from this file. Sources of truth: `docs/engineering-principles.md`, `docs/build-plan.md`,
`docs/v1-spec.md`, `docs/test-plan.md`, `docs/threat-model.md`, `docs/adr/`.

Last updated: 2026-12-22 (factory size change done; GuardPolicy split measured, awaiting approval).

## Phase status

| Phase | Status |
|---|---|
| 0. Traceability | Done |
| 1. Skeleton and harness | Done |
| 2. Bybit stopper | Done |
| 3. MultiSend decoder | Done |
| 4. Timelock and config | Done (`fc1bcea`) |
| 5. Self-call policy | Done (`c9a812d`). 5.Q6 resolved (ADR 0024 5.9) |
| Factory size change | **Done, gates green, ready to commit** (`docs/factory-size-plan.md`) |
| GuardPolicy split (ADR 0026) | **Measured on a scratch prototype; waiting on P.Q1-P.Q2.** No `src/` changes |
| 6. Allowlist | Decisions recorded (ADR 0025, the ADR 0020 `CallView` amendment). Invariants not drafted yet; code waits on the split |
| 7-13 | Not started |

## Toolchain

- forge **1.8.5**, pinned (ADR 0022). Check `forge --version` before every red-check.
- Halmos 0.3.3. Run: `FOUNDRY_DYNAMIC_TEST_LINKING=false forge build --ast --force`, then
  `halmos --contract ERC165Halmos`, then `forge build --force` to restore `out/`.
- Fork RPC: the `mainnet` alias in `foundry.toml`, read from `.env` (`ETH_RPC_URL`). Never print it.

## Last green gates (forge 1.8.5, `2b1024b` plus the uncommitted factory change, 2026-12-22)

| Gate | Result |
|---|---|
| Unit variant, `forge test -j 1 --no-match-contract 'ForkTest\|ForkInfra'` | 314/314, 0 skipped |
| Fork variant, `forge test -j 1 --match-contract 'ForkTest\|ForkInfra'` | 276/276, 0 skipped |
| Coverage (`script/check-coverage-complete.sh`) | 100% lines, statements, branches and functions; completeness ok |
| fmt, build | ok |
| Sizes | guard runtime 16,801 B (max **24,000**), init 17,958 B; factory runtime **1,820 B** (max 24,576), init 19,891 B (max 49,152) |
| Opcode, seam gates | ok |
| Gas snapshot | regenerated (factory deploy tests +276k gas: the init code is now calldata) |
| Slither | 26 findings, all triaged (#24-28 new; #9 re-keyed) |
| Stripped bytecode hashes | re-baselined in ADR 0022 (factory change; the guard's hashes are unchanged) |

## Open items

- **P.Q1** Which pure groups move to `GuardPolicy` now (ADR 0026, measured).
- **P.Q2** Where the `GuardPolicy` address comes from.

## Next step

1. The owner commits the factory change and the docs.
2. The owner answers P.Q1-P.Q2. Record them in ADR 0026 and `v1-spec.md`.
3. Implement the split: tests first, including GuardPolicy's opcode gate and "escape and
   cancellation work when GuardPolicy always reverts".
4. Then Phase 6: draft the invariants (A1-A6 plus ADR 0025 and the `CallView` helper), get them
   approved, write the tests, red-check, implement.

## Working mode (owner, 2026-12-22)

Don't stop at phase boundaries. Print commit commands at the end of each phase (Conventional
Commits, no trailers, no mention of AI); the owner runs them. Stop and ask only for: an unsettled
design decision, a security issue or ADR conflict, a gate failure whose fix changes an approved ADR,
RPC or tooling failure, or factory headroom below 4 KB. Collect questions per phase into one message.
Record every answer in the ADR and `v1-spec.md` before writing code that depends on it. Update this
file after every phase.
