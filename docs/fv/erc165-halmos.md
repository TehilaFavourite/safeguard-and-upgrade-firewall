# FV note: ERC-165 rejects every other interface ID (Halmos)

Invariant I1.2. Test: `test/halmos/ERC165.halmos.t.sol`, `ERC165Halmos.check_ERC165_RejectsOtherIds`.

## Property

For every well-formed `bytes4 id` other than `0xe6d7a83a` (`ITransactionGuard`), `0x58401ed8`
(`IModuleGuard`) and `0x01ffc9a7` (`IERC165`), `SafeFirewallGuard.supportsInterface(id)` returns false.

## How to run

```bash
export FOUNDRY_DYNAMIC_TEST_LINKING=false
forge build --ast --force
halmos --contract ERC165Halmos --function check_ERC165_RejectsOtherIds
```

- Halmos 0.3.3, forge 1.8.5 (pinned, ADR 0022), `[profile.default]` from `foundry.toml` (solc 0.8.28, EVM `cancun`,
  optimizer on with 200 runs, Yul optimizer off, `via_ir` not set so the legacy pipeline; ADR 0022).
- `FOUNDRY_DYNAMIC_TEST_LINKING=false` is set for the run only. `foundry.toml` is unchanged.
- Afterwards, `forge build --force` (or `forge test`) rebuilds `out/` with the default settings.

The setup is deliberately minimal: five fixed non-zero placeholder addresses, a real
`new GuardPolicy()` (the constructor checks its codehash, ADR 0026), and `new SafeFirewallGuard(cfg)`.
No Safe and no cheatcodes. The constructor only checks that the addresses are non-zero, that the
guardian is neither zero nor the guard, and that the policy has the reviewed code
(`src/SafeFirewallGuard.sol`, constructor).
- Re-run 2026-12-22 after the GuardPolicy split: `[PASS] check_ERC165_RejectsOtherIds(bytes4)
  (paths: 2, time: 0.03s, bounds: [])`. `FOUNDRY_DYNAMIC_TEST_LINKING=false` must be **exported**
  (as above), not set only for `forge build`. Otherwise halmos's own compile links dynamically, and
  `new` in `setUp` becomes the unsupported `deployCode` cheatcode.

## Blockers hit before the pass

Each is a way the tool fails that says nothing about the property.

1. **Unsupported `vm.toString`** in the shared base setUp (`test/base/FirewallTestBase.sol:118`).
   Result: `No successful path found in setUp()`, so the test body never ran. Avoided by not using
   the shared base.
2. **Artifacts without AST.** After a plain `forge build`, Halmos printed
   `Skipped ERC165Halmos.json due to parsing failure: KeyError: 'ast'` and then
   `No tests with --match-contract ...`. Fixed by `forge build --ast --force`. The same warning on
   forge-std helper files is harmless; on the target contract it is the cause.
3. **Unsupported `deployCode(string,bytes)`** in setUp, a cheatcode the test never calls.
   Observed behaviour: forge 1.8.5 (and 1.9.0) reports `dynamic_test_linking = true` by default, and
   with it set to false the call disappears and setUp succeeds. The working explanation is that
   dynamic test linking turns `new SafeFirewallGuard(cfg)` into a cheatcode call; not confirmed from
   Foundry's docs.

## Result

```
[PASS] check_ERC165_RejectsOtherIds(bytes4) (paths: 2, time: 0.02s, bounds: [])
```

`bounds: []`: no loop or array bound was applied, so the result is not limited by a bound.

Compared with the fuzz test `testFuzz_ERC165_RejectsOtherIds`: a fuzz pass means none of the sampled
inputs (256 by default) broke the assertion, while this pass means the solver found no input at all
among the 2^32 − 3 allowed values that breaks it, because the two paths cover every possible `id`.

The two paths, from `-vvvv`:

- **Path 0, `REVERT`:** the 32-byte calldata word for `id` has non-zero low 28 bytes. The ABI decoder
  rejects the input before the test body runs. A revert is not a failed assertion.
- **Path 1, `STOP`:** clean input that differs from the three supported IDs. The assertion holds.

Neither `vm.assume` nor `supportsInterface` forks a path. The trace shows `vm.assume` receiving one
symbolic boolean, which becomes a constraint, and `supportsInterface` returning a symbolic `If(...)`
value rather than branching.

## What this proof does not cover

- **Deployment context.** The guard is deployed by the minimal setup with placeholder config, not
  installed on a Safe. This does not affect the result: `supportsInterface`
  (`src/SafeFirewallGuard.sol:317-320`) compares only against `type(ITransactionGuard).interfaceId`,
  `type(IModuleGuard).interfaceId` and `type(IERC165).interfaceId`. These are compile-time constants,
  and the function reads no storage, immutables or external state, so its output depends only on `id`.
- **Where the three IDs come from.** The test hard-codes them as literals (`0xe6d7a83a`, `0x58401ed8`,
  `0x01ffc9a7`, copied from the Safe source); the guard uses `type(I).interfaceId`. The pass shows the
  guard supports no ID outside these three literals. It does not show that it supports each of them:
  a guard that returned false for every ID would also pass. The positive unit tests do. Together the
  two give equality of the supported set with the three literals.
- **The three positive cases.** That the three supported IDs return true is covered by the I1.2 unit
  tests (`test_ERC165_Supports*` in `test/unit/Hooks.t.sol`), not by this proof.
- **The Safe's own ERC-165 check** in `setGuard` / `setModuleGuard` when the guard is installed.
- **Other bytecode.** The result is for the bytecode built by `[profile.default]` as above. A build with
  different optimizer or `via_ir` settings is a different artifact.
- **Reverts.** Halmos reports assertion failures only. A path that reverts, such as path 0, is never
  flagged. Here that is harmless, since a malformed `bytes4` should be rejected. In a test where a
  revert would be a bug, a pass would hide it.
- **The tool itself.** A pass means Halmos 0.3.3's EVM model and its SMT solver found no failing
  assertion. The result relies on that model being correct.
