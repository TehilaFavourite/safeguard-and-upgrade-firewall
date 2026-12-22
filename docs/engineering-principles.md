# Engineering Principles

## Design principles

- **P1:** An action may be fast only if it reduces power (cancel, revoke, pause) **and** cannot
  reduce the signers' ability to reach the threshold. Anything else goes through the timelock
  (ADR 0016).
- **P2:** Deny by default. Unconfigured tokens have cap 0. Unlisted targets and operators are rejected.

## Sources of truth

`docs/v1-spec.md`, `docs/threat-model.md` and `docs/adr/` define the design. If an instruction
conflicts with them, stop and resolve it as a decision. Never resolve it silently in code. A gap
the spec doesn't cover goes into "Open v1 items" in `docs/v1-spec.md` and is decided before it is
implemented. Every design decision is recorded as an ADR (context, options, decision,
consequences).

The v1 scope is fixed by ADR 0009. Every new question goes into either the v1 list or the v2
backlog. No open-ended design rounds.

## Engineering standard

- **Compiler:** Solidity 0.8.28, EVM `cancun` (`foundry.toml`). **Test tool:** forge `v1.8.5`,
  pinned exactly, locally and in CI (ADR 0022).
- **Transient state:** use typed `transient` variables.
- **Inline assembly is allowed in exactly three places in `src/`**, listed by name (ADR 0005). All
  keep reads and writes to the minimum, have 100% line and branch coverage, and are fuzzed.
  1. **The per-token transient map** (ADR 0005): keccak-keyed `tstore`/`tload` and a bounded token
     list. Its slot derivation is documented and collision-tested.
  2. **`src/libraries/MemoryReader.sol`** (ADR 0005, Phase 3): **read-only**. Each read does a
     bounds check (overflow-safe: `offset > length || size > length - offset`), then exactly
     **one `mload`**, and there is **no `mstore`**. Its assembly is marked `memory-safe`. It is
     fuzzed against a byte-by-byte reference, including fields ending at the last byte of the buffer
     (with non-zero memory beyond it) and offsets near `type(uint256).max`.
  3. **The `create2` in `GuardFactory.deploy`** (ADR 0005, owner 2026-12-22;
     `docs/factory-size-plan.md`): one `create2` of the verified init code held in memory, marked
     `memory-safe`, with **no `mstore`**. The init-code hash check and the idempotence check (code at
     the predicted address → return it) run **before** it, and a zero result reverts with
     `GuardDeployFailed`. The failure path is tested.

  Anything else needs a new ADR first.
- **Structure:**
  - one contract per responsibility, with pure logic in internal libraries;
  - no external "pluggable policy" calls: one audited artifact and no extra call surface. *(Revised
    by ADR 0026, in principle:)* the one exception is `GuardPolicy`, which is fixed, codehash-pinned
    and pure, is reached only by STATICCALL, and is never on the escape or cancellation path.
- **Not upgradeable.** The guard is replaced only through the escape path (R1, ADR 0014).
- **Errors:** custom errors only, no revert strings. Each error carries the data needed to
  diagnose it.
- **Events:** one for every state change and every queue, execute, cancel or expiry, designed so
  the alert bot can work from events alone. Blocked transactions revert and cannot emit events;
  the bot decodes their revert data instead (v1 spec).
- **NatSpec:** on every external and public function, with `@dev` notes referencing the ADR that
  justifies the behaviour.
- **Constants:** no magic numbers; use named constants.
  - Storage slot constants (singleton, guard, module guard, fallback handler, module and owner
    sentinels) must come from the installed Safe v1.5.0 source, with `file:line` cited in a
    comment.
  - Canonical external addresses are constructor immutables, verified by `extcodehash` in the
    deploy script (ADR 0013).
- **Coding practice:** checks-effects-interactions, explicit visibility everywhere, immutables
  where possible.
- **Tooling gates:**
  - `forge fmt` clean;
  - Slither run on `src/`, with every finding fixed or triaged in `docs/slither-triage.md` and
    listed in `script/slither-accepted.txt` (`script/check-slither.sh` fails on anything else);
  - coverage on `src/`: 100% lines and at least 95% branches, with every uncovered branch
    explained;
  - a gas snapshot committed (`script/gas-snapshot.sh`), so gas changes are visible in review;
  - **green CI on both jobs** (`unit` and `fork`, ADR 0013) before a phase is done.

## Workflow per phase

1. **Invariants.** Write the phase's invariants in plain English, each traced to a spec line or
   ADR. The maintainer approves them.
2. **Tests.** Write the tests (unit tests, plus fuzz tests where inputs vary). The maintainer
   reviews every assertion.
3. **Implementation.** Implement until all tests pass on both Safe sources: the local build, and
   the fork singleton when `ETH_RPC_URL` is set (ADR 0013).
4. **Checks.** Run:
   - `forge fmt --check` and `forge build`;
   - `forge test -j 1` (single-threaded, because the fork variant hits RPC rate limits in parallel;
     ADR 0013);
   - `script/check-coverage-complete.sh`: every `src/` file except interfaces is in the coverage
     report, with 100% lines and at least 95% branches;
   - `script/check-contract-sizes.sh`: `forge build --sizes`, failing if `SafeFirewallGuard` runtime
     exceeds 24,000 B (576 B under EIP-170, owner 2026-12-22), `GuardFactory` runtime exceeds
     EIP-170's 24,576 B, or either init code exceeds EIP-3860's 49,152 B. The factory embeds the
     guard's init code in its own init code only (`docs/factory-size-plan.md`);
   - `script/check-seam-overrides.sh` and `script/check-guard-opcodes.sh` (the guard: no CALL,
     DELEGATECALL or CALLCODE; `GuardPolicy`, ADR 0026: no calls of any kind, no storage or
     transient storage, no CREATE, CREATE2 or SELFDESTRUCT);
   - `script/gas-snapshot.sh --diff` (against the previous phase), then `script/gas-snapshot.sh` to
     update;
   - `script/check-slither.sh`, with findings triaged in `docs/slither-triage.md` and
     `script/slither-accepted.txt`;
   - `script/bytecode-hashes.sh`, compared with the baseline in ADR 0022. The hashes strip solc
     metadata, so comment, NatSpec and licence changes don't move them. Re-baseline only when `src/`
     logic changed on purpose, and record the new table and the reason in ADR 0022. A mismatch with
     no intended logic change (for example after a toolchain change) is a compiler change and needs
     the known-bugs check (ADR 0022);
   - green CI on both jobs after the maintainer pushes.

   Report the results as they are, including failures.
5. **Summary.** A five-line summary, any decisions that came up, and the proposed commits.

The phase list is in `docs/build-plan.md`.

**Working-tree hygiene (owner, 2026-12-22).** Never `rm` a tracked file. Every cleanup starts with
`git status` and touches only untracked files. To remove a tracked file on purpose, use `git rm` as
part of a reviewed change, with the reason in the commit. Scratch work goes in the session
scratchpad, never in the repository.

## Commits

- Conventional Commits style.
- The maintainer makes every commit, after reviewing the diff.
- Commit messages carry no co-author or "generated with" trailers.
