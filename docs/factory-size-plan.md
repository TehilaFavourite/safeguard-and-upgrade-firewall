# Factory Size Plan

**Status:** implemented 2026-12-22 (owner), after Phase 5, when the factory's headroom was 5,283 B
and Phase 5 alone had used about 3.2 KB. Result: `GuardFactory` runtime 19,293 B → 1,820 B, init
code 19,891 B. Decisions taken when the plan was implemented:
- **`predict(config, initCode)`** (option A below). ADR 0007 is unchanged.
- **CREATE2 by inline assembly**, as the third assembly exception (ADR 0005,
  `docs/engineering-principles.md`): one `create2`, `memory-safe`, no `mstore`, after the hash
  and idempotence checks; a zero result reverts with `GuardDeployFailed`.
- **Hash source: an immutable computed in the factory constructor** from
  `keccak256(type(SafeFirewallGuard).creationCode)`. This departs from the "pinned at build time"
  wording in step 1. That wording was there to keep the guard's code out of the factory's
  **runtime**. Code referenced only in the constructor lands in the factory's **init** code, which
  EIP-3860 limits to 49,152 B, so the concern doesn't apply (measured: runtime 1,820 B). A literal
  constant would break the coverage gate: `forge coverage` builds without the optimizer, so the
  creation code and its hash differ, and every factory deploy in the tests would revert. A
  constructor argument would make the hash a deployer's choice. The test
  `test_Factory_InitCodeHashMatchesGuardCreationCode` checks the value.
- **Guard size gate: 24,000 B** (576 B under EIP-170).

The original plan follows.

## Problem

`GuardFactory` uses `new SafeFirewallGuard{salt: ...}(config)`, so its runtime embeds the guard's
full creation code. That makes the factory, not the guard, the first contract to hit EIP-170
(24,576 B): its size is roughly the guard's init code plus about 1.3 KB. The guard is held to
22,000 B only because of this.

## Plan

1. **The factory stores only `GUARD_INITCODE_HASH`**, the `keccak256` of the guard's creation code
   **without** constructor arguments. It is pinned at build time, not computed from
   `type(SafeFirewallGuard).creationCode` inside the factory, which would embed the code again. A
   test asserts `GUARD_INITCODE_HASH == keccak256(type(SafeFirewallGuard).creationCode)`; the test
   contract embeds the code, the factory doesn't. The deploy script asserts the same value.
2. **`deploy(config, initCode)`:**
   - reverts with `InitCodeMismatch` unless `keccak256(initCode) == GUARD_INITCODE_HASH`;
   - computes `salt = keccak256(abi.encode(config.safe, VERSION))`, unchanged (ADR 0007);
   - CREATE2s `initCode ++ abi.encode(config)`;
   - reverts if CREATE2 returns 0, and emits `GuardDeployed` as now.
3. **The guard gets the full budget:** EIP-170 (24,576 B runtime) and EIP-3860 (49,152 B init
   code). The guard's size gate rises from 22,000 B to 24,576 B, minus whatever margin the owner
   picks.

## Effect on `predict()`

**The current signature `predict(config)` can't be kept with this plan as written.** The CREATE2
address depends on `keccak256(initCode ++ abi.encode(config))`, and that can't be derived from
`keccak256(initCode)`. Options, for the owner to decide when the trigger fires:

- **A. `predict(config, initCode)`.** The caller supplies the init code and the factory verifies
  its hash first. Simple. The cost is that every caller (deploy script, install batch builder, alert
  bot) needs the init code, about 14 KB.
- **B. Move the config out of the init code.** The init code takes no constructor arguments, so
  its hash is the CREATE2 init-code hash; `GUARD_INITCODE_HASH` is then enough, and
  `predict(config)` stays. The config goes into the salt
  (`salt = keccak256(abi.encode(config.safe, VERSION, keccak256(abi.encode(config))))`), so the
  address still commits to the full config (ADR 0007). The guard's constructor reads the config back
  from the factory: the factory holds it in transient storage for the duration of `deploy`, and the
  constructor STATICCALLs `msg.sender`. This is the Uniswap v3 pool-deployer pattern.
  - (−) The constructor trusts `msg.sender` to be the real factory. A deployment through any other
    deployer gets a different address, so it can't impersonate the predicted guard. But the deploy
    script and I4.20 have to keep checking the codehash, not just the address.
  - (−) Amends ADR 0007 (salt contents) and the "constructor-only config" wording, though the
    config is still fixed at construction with no initializer.
- **C. Off-chain prediction only.** `predict` is removed and tooling computes the address.
  (−) Loses the on-chain view that the install batch and tests rely on.

## Permissionless and idempotent deploy rules (ADR 0007), under the plan

- **Permissionless:** anyone may call `deploy(config, initCode)`. A front-runner can only deploy
  the identical guard: the hash check pins the code, and the salt and arguments pin the config.
- **Idempotent:** if code already exists at the predicted address, return it without redeploying
  or emitting. For option A, the hash check runs **before** the early return, so a wrong
  `initCode` always reverts, even for an existing guard. That keeps the return value a function of
  `config` alone.
- **Escape replacements** are still deployed outside the Safe (ADR 0014). I4.20 still binds the
  replacement by address and `extcodehash`, so nothing in the escape path changes.

## Costs

- Calldata: about 14 KB of init code per `deploy` call. That is roughly 230k gas at 16 gas per
  non-zero byte, more under the EIP-7623 calldata floor. It is paid once per Safe at install, and
  once per replacement guard.
- The install batch (spec, Install step 0) carries the init code inside a `MultiSendCallOnly`
  entry. The batch decoder bounds (ADR 0003) don't limit entry size, so no change is needed there.

## Not changing

The guard's code, its storage, and the escape path and its binding checks.
