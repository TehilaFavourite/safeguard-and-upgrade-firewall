# Progress

Resume from this file. Sources of truth: `docs/engineering-principles.md`, `docs/build-plan.md`,
`docs/v1-spec.md`, `docs/test-plan.md`, `docs/threat-model.md`, `docs/adr/`.

Last updated: 2026-12-22 (Phase 5 implemented, all gates green).

## Phase status

| Phase | Status |
|---|---|
| 0. Traceability | Done |
| 1. Skeleton and harness | Done |
| 2. Bybit stopper | Done |
| 3. MultiSend decoder | Done |
| 4. Timelock and config | Done (`fc1bcea`) |
| 5. Self-call policy | **Implemented, all gates green, ready to commit.** I5.1-I5.17 (ADR 0024 5.1-5.13). One item open: 5.Q6 (it doesn't block the Phase 5 commits, because the escape path is unchanged) |
| 6. Allowlist | **Started: questions 6.Q1-6.Q4 open.** Invariants are not drafted yet; they depend on the answers |
| 7-13 | Not started |

## Toolchain

- forge **1.8.5**, pinned (ADR 0022). Check `forge --version` before every red-check.
- Halmos 0.3.3. Run: `FOUNDRY_DYNAMIC_TEST_LINKING=false forge build --ast --force`, then
  `halmos --contract ERC165Halmos`, then `forge build --force` to restore `out/`.
- Fork RPC: the `mainnet` alias in `foundry.toml`, read from `.env` (`ETH_RPC_URL`). Never print it.

## Last green gates (forge 1.8.5, `16042f2` plus the uncommitted Phase 5 work, 2026-12-22)

| Gate | Result |
|---|---|
| Unit variant, `forge test -j 1 --no-match-contract 'ForkTest\|ForkInfra'` | 307/307, 0 skipped |
| Fork variant, `forge test -j 1 --match-contract 'ForkTest\|ForkInfra'` | 269/269, 0 skipped |
| Coverage (`script/check-coverage-complete.sh`) | 100% lines, statements, branches and functions; completeness ok |
| fmt, build | ok |
| Sizes | guard runtime 16,801 B (max 22,000), init 17,958 B; factory runtime 19,293 B (max 24,576), **headroom 5,283 B** (stop if below 4 KB) |
| Opcode, seam gates | ok (0 CALL/DELEGATECALL/CALLCODE, 6 STATICCALL) |
| Gas snapshot (`script/gas-snapshot.sh --diff`) | regenerated for Phase 5; the diff now shows 0 change |
| Slither (`script/check-slither.sh`) | 21 findings, all triaged (#23 new, #17 resolved; `docs/slither-triage.md`, Phase 5) |
| Halmos ERC-165 | PASS, `paths: 2, bounds: []` (not re-run: no ERC-165 change) |
| Stripped bytecode hashes (`script/bytecode-hashes.sh`) | re-baselined in ADR 0022 for Phase 5 (logic changed on purpose) |

## Open items

- **5.Q6** (`docs/v1-spec.md`, Open v1 items; ADR 0024 5.9): whether the success == false full
  comparison applies to escape items. It conflicts with ADR 0014 and I4.9, so escape is unchanged.
- **6.Q1** Shape of the parameter constraints (A2).
- **6.Q2** How a batch entry's full calldata reaches `_checkCall`. Phase 5 passes only the first 4
  bytes (`_entryPrefix`, `src/SafeFirewallGuard.sol`), which is enough for the self-call and
  delegatecall rules but not for parameter constraints.
- **6.Q3** Changing an existing entry (allowValue, constraints): timelocked add, or immediate when
  narrowing; the epoch key of allowlist items (ADR 0023 D6).
- **6.Q4** Targets that can never be allowlisted or be value recipients.

## Next step

1. The owner runs the Phase 5 commits.
2. The owner answers 5.Q6 and 6.Q1-6.Q4. Record the answers in ADR 0024 / a new Phase 6 ADR
   (or ADR 0017 amendments) and `v1-spec.md`.
3. Draft the Phase 6 invariants from test-plan rows A1-A6 plus the answers, and get them approved.
4. Write the tests and red-check them, then implement.

## Working mode (owner, 2026-12-22)

Don't stop at phase boundaries. Print commit commands at the end of each phase (Conventional
Commits, no trailers, no mention of AI); the owner runs them. Stop and ask only for: an unsettled
design decision, a security issue or ADR conflict, a gate failure whose fix changes an approved ADR,
RPC or tooling failure, or factory headroom below 4 KB. Collect questions per phase into one message.
Record every answer in the ADR and `v1-spec.md` before writing code that depends on it. Update this
file after every phase.
