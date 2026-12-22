# Progress

Resume from this file. Sources of truth: `docs/engineering-principles.md`, `docs/build-plan.md`,
`docs/v1-spec.md`, `docs/test-plan.md`, `docs/threat-model.md`, `docs/adr/`.

Last updated: 2026-12-22.

## Phase status

| Phase | Status |
|---|---|
| 0. Traceability | Done |
| 1. Skeleton and harness | Done |
| 2. Bybit stopper | Done |
| 3. MultiSend decoder | Done |
| 4. Timelock and config | Done (`fc1bcea`) |
| 5. Self-call policy | **In progress.** Decisions in ADR 0024 (`fc4553f`). No tests or code yet: blocked on Q1 and Q2 below |
| 6-13 | Not started |

Side work, done 2026-12-22, ready to commit: Halmos proof of I1.2 (`test/halmos/`,
`docs/fv/erc165-halmos.md`), metadata-stripped bytecode-hash check (`script/bytecode-hashes.sh`,
ADR 0022), Safe interface attribution (`src/interfaces/ISafeGuards.sol`, README Notice).

## Toolchain

- forge **1.8.5**, pinned (ADR 0022). Check `forge --version` before every red-check.
- Halmos 0.3.3. Run: `FOUNDRY_DYNAMIC_TEST_LINKING=false forge build --ast --force`, then
  `halmos --contract ERC165Halmos`, then `forge build --force` to restore `out/`.
- Fork RPC: the `mainnet` alias in `foundry.toml`, read from `.env` (`ETH_RPC_URL`). Never print it.

## Last green gates (forge 1.8.5, `f86434b` plus the uncommitted side work, 2026-12-22)

| Gate | Result |
|---|---|
| Unit variant, `forge test -j 1 --no-match-contract 'ForkTest\|ForkInfra'` | 225/225, 0 skipped |
| Fork variant, `forge test -j 1 --match-contract 'ForkTest\|ForkInfra'` | 188/188, 0 skipped |
| Coverage (`script/check-coverage-complete.sh`) | 100% lines and branches, completeness ok |
| fmt, build | ok |
| Sizes | guard runtime 13,285 B (max 22,000); factory runtime 15,763 B (max 24,576), headroom 8,813 B |
| Opcode, seam gates | ok |
| Gas snapshot (`script/gas-snapshot.sh --check`) | ok (regenerated after the attribution comment) |
| Slither (`script/check-slither.sh`) | 21 findings, all triaged |
| Halmos ERC-165 | PASS, `paths: 2, bounds: []` |
| Stripped bytecode hashes (`script/bytecode-hashes.sh`) | match the ADR 0022 baseline |

## Open items

- **Q1 (Phase 5):** I5.1-I5.15 are not defined in the repo; a draft numbering awaits approval.
- **Q2 (Phase 5):** I5.16 and `v1-spec.md:138` say "seven" timelocked functions; ADR 0016 lists six.
- **Q3 (Phase 5, process):** whether to stop for review after the Phase 5 tests are written and
  red-checked, before implementing.

## Next step

Answer Q1-Q3, record the answers in ADR 0024, `v1-spec.md` and `docs/test-plan.md`, then write the
Phase 5 tests (both variants, including dirty address words through the canonical mainnet Safe for
I5.16), red-check them against the Phase 4 code, and list the tests that flip from post-check to
pre-check and the tests that move to `PostCheckOnlyGuard`.

## Working mode (owner, 2026-12-22)

Don't stop at phase boundaries. Print commit commands at the end of each phase (Conventional
Commits, no trailers, no mention of AI); the owner runs them. Stop and ask only for: an unsettled
design decision, a security issue or ADR conflict, a gate failure whose fix changes an approved ADR,
RPC or tooling failure, or factory headroom below 4 KB. Collect questions per phase into one message.
Record every answer in the ADR and `v1-spec.md` before writing code that depends on it. Update this
file after every phase.
