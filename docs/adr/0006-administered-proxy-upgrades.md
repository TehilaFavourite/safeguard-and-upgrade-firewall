# ADR 0006: Administered proxy upgrades are in scope, with a user-exit delay

- Status: Accepted (open questions below)
- Date: 2026-10-09

## Context

A Safe often holds the admin role for upgradeable proxies (protocol contracts). Downstream users
deposit funds behind those proxies. A malicious upgrade therefore harms third parties who never
signed anything. That is higher severity than a loss of the Safe's own funds (threat model A2).

## Options

### A. In scope, with an upgrade delay sized for user exit
- (+) Users get a guaranteed window to see a queued upgrade and leave.
- (−) Slower legitimate upgrades, including emergency fixes.

### B. In scope, with the same delay as guard config changes
- (+) One delay to reason about.
- (−) A delay sized for detection may be too short for users to exit.

### C. Out of scope (the guard protects only the Safe)
- (−) Ignores the highest-severity asset.

## Decision

**Option A.** Administered proxies are in scope.

- Queued upgrades emit public events.
- The proxy-upgrade delay must be at least as long as users need to exit, so it may be longer
  than the delay for config changes.

Owner's reasoning: downstream protocol users depend on the Safe, so a malicious upgrade of an
administered proxy is a third-party threat with higher severity.

## Consequences

- "Upgrade" must cover every way of changing what code runs, or who controls that:
  - `upgradeTo` and `upgradeToAndCall` (UUPS and transparent), including initializer calldata;
  - ProxyAdmin `upgrade` and `upgradeAndCall`;
  - beacon `upgradeTo`, which affects every proxy behind the beacon;
  - admin or ownership handover (`changeAdmin`, `transferOwnership` on a ProxyAdmin, role grants
    such as `DEFAULT_ADMIN_ROLE` / `UPGRADER_ROLE`). These are upgrades by proxy and need the
    same delay.
- The guard must know which (target, selector) pairs are upgrade-class. This is part of the
  allowlist entry, not inferred.
- The delay is per proxy, or at least bounded below by the longest exit time of the proxy's own
  mechanics (withdrawal queues, unbonding periods).
- Storage-layout collision checks (off-chain, with an on-chain approved layout hash) attach to
  the queued upgrade.

## Resolved questions (owner, 2026-10-09)

1. **No emergency upgrade path.** Only power-reducing actions are fast (P1).
2. **A queued upgrade binds** the implementation address, its `extcodehash` and the hash of the
   initializer calldata. All three are re-checked at execute.
3. **The delay is at least the proxy's own withdrawal period.**
4. **Admin transfers, beacon upgrades and role grants count as upgrades.**

## Amendment (owner, 2026-12-22; ADR 0026 G.Q2, G.Q3)

- **Where the upgrade class comes from.** This replaces "part of the allowlist entry, not
  inferred". A **registry of upgrade authorities** plus a **fixed selector table** in GuardPolicy
  decide it, never an allowlist flag. On a registered target, the table's selectors run only as
  matured exact-call items (ADR 0026). **Table selectors on unregistered targets are rejected even
  if allowlisted** (fail closed), so a missing registration can't make an upgrade immediate.
- **Every upgrade authority is registered:** a proxy, a ProxyAdmin, a beacon or an AccessControl
  contract. Each is registered with the longest exit window it controls, and the delay is looked
  up by the call's target. **Every `grantRole` on a registered authority is upgrade-class.**
- The queued call binds the implementation address and the initializer calldata (they are inside
  the exact calldata). The implementation's `extcodehash` is bound in the payload and re-checked at
  execute (resolved question 2, unchanged).

## Amendment (owner, 2026-12-22; Phase 8, 8.Q2-8.Q5)

**8.Q2 (A): the payload shape for each class.** The EXACT_CALL payload depends on the class:
- self-call: `abi.encode(SAFE, Call, data)`, unchanged from Phase 5;
- upgrade class: `abi.encode(target, Call, data, bytes32 implCodehash)`, with `implCodehash == 0`
  for T selectors that have no implementation argument;
- migration: see ADR 0015.

The call hash is still `keccak256(abi.encode(target, operation, data))` (G.Q1), now computed
separately from the payload hash. **The initializer-calldata binding (resolved question 2) needs no
field of its own:** the exact `data`, initializer included, is inside the call hash, so any other
initializer is a different call with no matured item. The upgrade `data` must be canonical:
- the exact length for fixed-argument selectors;
- a clean address word at every address argument;
- for `upgradeToAndCall` and `upgradeAndCall`, a standard dynamic `bytes` encoding: the offset
  word is the head size, the length is exact, and the padding is zero.

**8.Q3 (B, plus the two renounces): the upgrade-class table T.** `renounceOwnership` and
`renounceRole` are included because both remove upgrade control irreversibly (threat model A2).
That harms downstream users as much as a handover does, so they aren't treated as fast
power-reducing actions. Every selector was checked with `cast sig` (cast 1.8.5):

```
$ cast sig "upgradeTo(address)"
0x3659cfe6
$ cast sig "upgradeToAndCall(address,bytes)"
0x4f1ef286
$ cast sig "upgrade(address,address)"
0x99a88ec4
$ cast sig "upgradeAndCall(address,address,bytes)"
0x9623609d
$ cast sig "changeAdmin(address)"
0x8f283970
$ cast sig "changeProxyAdmin(address,address)"
0x7eff275e
$ cast sig "transferOwnership(address)"
0xf2fde38b
$ cast sig "grantRole(bytes32,address)"
0x2f2ff15d
$ cast sig "beginDefaultAdminTransfer(address)"
0x634e93da
$ cast sig "renounceOwnership()"
0x715018a6
$ cast sig "renounceRole(bytes32,address)"
0x36568abe
```

The implementation argument is word 0 of `upgradeTo` and `upgradeToAndCall` (UUPS, transparent and
beacon) and word 1 of `upgrade` and `upgradeAndCall` (ProxyAdmin). The other nine selectors have no
implementation, so their binding word is 0.

**8.Q4 (A): the implementation must exist at queue time and again at execute.** At both points:
- `extcodehash(impl)` must equal the bound `implCodehash`;
- the code must be non-empty;
- the code must not be an EIP-7702 delegation designator (prefix `0xef0100`), because then the
  bound hash would cover the 23-byte designator, not the behaviour.

Requiring it at queue time means the code reviewed during the delay is the code that runs.
**Scope of A13:** A13 says "no allowlist decision depends on the target's code" (ADR 0025). It
covers allowlist decisions about call targets only. Pinning an implementation is deliberately
code-based and is not an allowlist decision.

**8.Q5 (A): the registry kind.** It is `AUTHORITY` (ADR 0025 Phase 8 amendment). An ALLOW_ENTRY
for a T selector reverts `SelectorReserved`, so an allowlist entry can never stand for an upgrade.
