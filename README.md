# Safeguard and Upgrade Firewall

A transaction guard and module guard for Safe v1.5.0 that blocks the kind of attack that drained the Bybit cold wallet in February 2025.

> **Status: work in progress (v1, phase 5 of 13).** Not audited and not ready to deploy. The allowlist, outflow caps and upgrade rules are not in place yet. See [Progress](#progress).

## The problem

On 21 February 2025 the Bybit cold wallet, a Safe with 6 owners and a threshold of 3, signed a transaction that looked routine. It was a `delegatecall` to an attacker's contract, and that call overwrote storage slot 0, the Safe's singleton (master copy) pointer. Once the singleton was swapped, the attacker controlled the wallet and moved about 401,000 ETH out.

The signers' approval was real. What failed was that nothing on chain checked what the transaction would actually do to the Safe before or after it ran. The on-chain evidence, with the commands to reproduce each fact from an archive node, is in [`docs/bybit-incident.md`](docs/bybit-incident.md).

## What the firewall does

One guard is deployed per Safe through a factory, with the Safe address fixed at deploy time. It hooks both the signed transaction path and the module path and applies the same checks to both.

Two rules shape everything:

- **P1:** an action is fast only if it reduces power and cannot stop the signers from reaching the threshold. Everything else goes through a timelock.
- **P2:** deny by default.

What it enforces:

- **Delegatecall restriction.** On the signed path, only the pinned `MultiSendCallOnly` contract. Modules can never delegatecall. This alone stops the Bybit payload.
- **Protected state check.** Before each transaction the guard snapshots the singleton, guard, module guard, fallback handler, module list, owners and threshold. After it runs, any change that a matured timelock item did not authorise reverts the transaction. This stops the Bybit payload independently of the delegatecall rule.
- **Strict batch decoding.** `MultiSendCallOnly` batches are parsed strictly (canonical encoding, every length in bounds, no trailing bytes), and every inner call gets the same checks as a top-level call.
- **Timelocked config.** Config changes are queued, wait out a delay (48h for config, 72h for the escape path), then execute. A guardian can cancel most items. Signers can cancel anything.
- **Escape path.** Signers can always remove or replace the guard after 72h, so a bug in the guard cannot lock the Safe forever.
- **Refund ban.** Gas refund fields must be zero, which closes a known way to pull funds through the refund mechanism.
- **Call allowlist.** Deny by default. Every ordinary call needs a timelocked entry for its target and selector, with optional exact-word constraints, and ETH to an address with no calldata needs a value-recipient entry.
- **Outflow caps.** ETH and each capped ERC-20 token have a token bucket that refills linearly over 24 hours. `transfer`, `transferFrom`, `approve` and `increaseAllowance` count against it, and approvals also need a timelocked spender entry. Unlimited approvals, Permit2 approvals and `setApprovalForAll(_, true)` are rejected. Exact revocations always pass. Caps can be lowered immediately with `lowerCaps`.
- **Planned:** timelocked proxy upgrades bound to the new implementation's code hash.

The full design is in [`docs/v1-spec.md`](docs/v1-spec.md), with the reasoning behind each decision in [`docs/adr/`](docs/adr/) and the threats it covers in [`docs/threat-model.md`](docs/threat-model.md).

## Progress

| Phase | Scope | Status |
|---|---|---|
| 0 | Traceability: every requirement mapped to a test | Done |
| 1 | Skeleton, factory, test harness for local and forked Safes | Done |
| 2 | Bybit stopper: delegatecall policy, refund ban, protected state check | Done |
| 3 | Strict MultiSend decoder with fuzzing and a differential test | Done |
| 4 | Timelock queue, escape path, guardian | Done |
| 5 | Self-call policy (owners, threshold, modules, guard changes) | Done |
| 6 | Target and selector allowlist | Done |
| 7 | Outflow caps (ETH and ERC-20, approvals) | Done |
| 8 | Timelocked proxy upgrades | Planned |
| 9 | Install script and atomic install batch | Planned |
| 10 | Stateful invariant suite | Planned |
| 11 | Mainnet fork demo replaying the Bybit payload | Planned |
| 12 | Alert bot (Rust, alloy) | Planned |
| 13 | Final review and docs | Planned |

Details for each phase are in [`docs/build-plan.md`](docs/build-plan.md).

## Repository layout

```
src/
  SafeFirewallGuard.sol     the guard: hooks, policy, timelock, config
  GuardFactory.sol          CREATE2 deploy, one guard per Safe
  libraries/                MultiSend decoder, Safe slot helpers, bounds-checked memory reads
test/
  base/                     shared base; every test runs against a local Safe and a forked mainnet Safe
  unit/                     unit and fuzz tests, including BybitStopper.t.sol
  fork/                     fork infrastructure tests
  fixtures/                 the Bybit payload
script/                     CI gates: coverage, contract size, Slither, opcode checks
docs/                       spec, threat model, ADRs, test plan, findings, runbook
```

## Running the tests

Requires [Foundry](https://book.getfoundry.sh/). The toolchain is pinned to solc 0.8.28 (see ADR 0022).

```sh
git clone --recursive https://github.com/TehilaFavourite/safeguard-and-upgrade-firewall
cd safeguard-and-upgrade-firewall
forge build
forge test
```

Fork tests need a mainnet archive RPC endpoint:

```sh
echo "ETH_RPC_URL=<your archive node url>" > .env
forge test -j 1
```

## CI

Two jobs run in GitHub Actions:

- **unit:** format check, build, unit tests, coverage, gas snapshot check and Slither, on every push.
- **fork:** the full suite against forked mainnet Safes.

## Operations: reading the guard's settings

To save bytecode, the guard has no getters for its fixed settings (ADR 0026, lever 2). Only `SAFE()`, `getItem(id)` and `supportsInterface` remain. The values can still be read:

| Value | Where it lives | How to read it |
|---|---|---|
| Guardian | storage slot 1 | `cast storage <guard> 1`; changes emit `GuardianChanged(previous, current)` |
| Expected singleton | storage slot 0 | `cast storage <guard> 0` |
| `MultiSendCallOnly`, Permit2, GuardPolicy | immutables in the runtime code, not in storage | the `FirewallConfig` in the factory's `deploy` calldata; check it against the `configHash` in `GuardDeployed(safe, guard, configHash)` (`keccak256(abi.encode(config))`), and the guard address commits to it through CREATE2 |
| Delays (72h escape, 48h config and guardian, 14-day expiry) | constants in the code (ADR 0011) | every queued item's `Queued` event carries its `eta` and `expiresAt` |
| Key epochs | storage slot 4 (a mapping) | `cast storage <guard> $(cast index bytes32 <key> 4)`; changes emit `KeyEpochAdvanced(key, epoch)` |

The slot numbers come from `forge inspect SafeFirewallGuard storageLayout`. Re-check them after any change to the guard's storage.

## Known limitations

- Targets Safe v1.5.0 on Ethereum mainnet, with ETH and ERC-20 only.
- Not audited. Do not use it to protect real funds.
- Until phase 8 is done, upgrades of proxies the Safe administers are not timelocked separately.
- **Counted token calls must use exact canonical calldata.** `transfer`, `transferFrom`, `approve`, `increaseAllowance` and `setApprovalForAll` are accepted only at their exact ABI length (68 or 100 bytes) with clean address words. A wallet that appends bytes to calldata (for example attribution or tracking suffixes) must not do so for these calls, or the guard rejects them with `OutflowNotCanonical`.

## License

MIT. See [LICENSE](LICENSE).

## Notice

Four interface files in `src/interfaces/` declare types and function signatures that match
[Safe smart account](https://github.com/safe-global/safe-smart-account) v1.5.0, which is licensed
LGPL-3.0-only. They match so that the guard is ABI-compatible with the Safe. The files are
licensed MIT; no Safe implementation code is included.

- `ISafeGuards.sol`: `ITransactionGuard` and `IModuleGuard`, matching
  `contracts/base/GuardManager.sol:13-50` and `contracts/base/ModuleManager.sol:13-39`.
- `ISafe.sol`: a subset of the Safe's external functions, matching the signatures in
  `contracts/interfaces/` at the lines cited in the file.
- `Enum.sol`: `Enum.Operation`, matching `contracts/libraries/Enum.sol:9-12`.
- `IERC165.sol`: `supportsInterface`, matching `contracts/interfaces/IERC165.sol:14` (EIP-165).
