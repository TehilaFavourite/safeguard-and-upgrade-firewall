# ADR 0020: How the protected-state check reads and compares the Safe

- Status: Accepted
- Date: 2026-10-14

## Context

The post-check compares the protected fields against a pre-check snapshot (spec Post-check;
ADR 0001):

- singleton;
- guard and module guard;
- fallback handler;
- module list;
- owners;
- threshold.

The guard can't read another contract's storage directly, so it has to ask the Safe. After a
Bybit-style attack, though, **every** view call to the Safe executes the attacker's replacement
singleton, including `getStorageAt`, `getOwners`, `getThreshold` and `getModulesPaginated`. Such a
singleton can return the original values and pass a naive comparison.

## Decisions (owner, 2026-10-14)

1. **Trust order.** The singleton is read through the proxy's own `masterCopy()` shortcut, which
   the proxy bytecode answers from slot 0 without delegating:
   - `lib/safe-smart-account/contracts/proxies/SafeProxy.sol:42-45` (v1.5.0);
   - `git show v1.1.1:contracts/proxies/Proxy.sol` lines 34-38.

   The singleton is compared **first**. The other fields are read through the Safe's getters only
   after the singleton is confirmed unchanged, because only then does the code answering those
   getters belong to the singleton we trust.
2. **Encoding.**
   - The singleton is compared as `bytes32(uint256(uint160(a)))`, read from `masterCopy()`.
   - Slot-backed fields (guard, module guard, fallback handler) are compared as the raw 32-byte
     slot word. For a clean address that equals the same encoding, and it is stricter: any change
     to the slot is caught.
   - The module list and owner list are compared as `keccak256(abi.encode(list))`.
   - The threshold is compared as `bytes32(threshold)`.
   - A difference reverts with `ProtectedStateChanged(field, beforeValue, afterValue)`.
3. **R2 cancellation skips the comparison** (D2). The exact cancellation sets a transient marker.
   The post-hook skips the comparison but still clears the path. The marker exists only for that
   execution. The cancellation reaches only the Safe's `receive()`, so nothing protected can
   change, and skipping keeps R2 independent of any bug in the comparison code.
4. **Module list bound** (D3): `MAX_MODULES = 16`.
   - The list is read with `getModulesPaginated(SENTINEL_MODULES, MAX_MODULES + 1)`, which bounds
     the Safe's loop at 17 iterations (`ModuleManager.sol:212`).
   - 17 entries returned: over the limit, **or a cycle**. This reverts with `TooManyModules(16)`.
     The read is bounded, so a cycle cannot run out of gas.
   - Fewer entries but `next != SENTINEL_MODULES`: the list ended at `address(0)` without reaching
     the sentinel (`ModuleManager.sol:226-227`). This reverts with
     `ModuleListNotTerminated(next)`.
   - **The state is prevented, not only detected:**
     - the install checker rejects Safes with more than 16 modules (Phase 9);
     - queueing an `enableModule` that would exceed 16 is rejected (Phase 5).
   - Escape (R1) and cancellation (R2) return **before** the module read, so even a Safe over the
     limit can't be permanently frozen.
5. **Test seams** (D1). `_checkOperation` and `_compareProtectedState` are `internal virtual`, so
   test-only subclasses can disable one half and prove the other half alone stops a Bybit-shaped
   payload.
   - **Nothing in `src/` may override them.** `script/check-seam-overrides.sh` fails if anything
     does, or if either seam isn't defined exactly once. It runs in CI.
   - **Amended by ADR 0024 (2026-10-22):** in Phase 5, `_checkOperation(to, operation, path)` widens
     to `_checkCall(to, value, data, operation, path)`, covering the delegatecall and self-call
     rules. The seam check follows the new name.

6. **Expected singleton** (I2.23; owner, 2026-10-14).
   - The guard records an expected singleton: a constructor argument, checked during install
     (Phase 9), and updated only when an ADR 0015 migration item executes (Phase 8).
   - Every pre-hook requires `masterCopy() == expectedSingleton`, or reverts with
     `UnexpectedSingleton(actual, expected)`.
   - **Placement:** after step 7 and before the snapshot. Escape (R1) and cancellation (R2) return
     earlier, so they still work on an already-compromised Safe.
   - **Reason:** the comparison only catches changes made *during* a transaction. This check
     catches a Safe that was *already* wrong.
   - The post-check compares `masterCopy()` against the expected singleton. No separate snapshot
     is needed.

7. **The guard only reads the Safe, through STATICCALL** (verified 2026-10-14).
   - **The concern:** `_exit` clears the path *before* `_compareProtectedState` makes external calls
     to the Safe, and in the attack case those calls could reach attacker code.
   - **Every read compiles to STATICCALL.** All five reads are declared `view`:
     `ISafeProxyMasterCopy.masterCopy` (`src/libraries/SafeSlots.sol`), and in the Safe interfaces
     `IStorageAccessible.getStorageAt` (`:15`), `IModuleManager.getModulesPaginated` (`:81`),
     `IOwnerManager.getThreshold` (`:50`) and `IOwnerManager.getOwners` (`:62`).
   - **Bytecode evidence:** the runtime code (8,039 bytes) contains **5 STATICCALL and no CALL,
     DELEGATECALL or CALLCODE** before the metadata at offset `0x1f32`. One `0xff` byte at
     `0x1f3d` disassembles as SELFDESTRUCT but lies inside the CBOR metadata hash, so it is data.
     `script/check-guard-opcodes.sh` enforces this in CI.
   - **Trace evidence:** every guard read appears as `SafeProxy::fallback() [staticcall]`.
   - **Consequences:**
     1. **In production, attacker getters never run inside the hooks.** Step 8 and the post-check
        compare the singleton first, through the proxy's own `masterCopy()`, and revert before any
        getter is called. Test: `test_PostCheck_AttackerGetterNeverCalled` (exactly one
        `getOwners()` call, the pre-check's honest read).
     2. **Even if one did run, it couldn't change state.** In a static context, any storage write
        fails. That includes re-entering `execTransaction`, whose `nonce++` is a write. Tests (on a
        test-only guard that skips the singleton check):
        - `test_StaticRead_ReentryFromAttackerGetterFails`: delegatecall re-entry into the original
          singleton's `execTransaction`;
        - `test_StaticRead_GetterStorageWriteFails`: a direct `sstore`;
        - plus a control showing the re-entry calldata is valid outside a static context.
     3. **Mutation-tested.** Replacing the owner read with a non-static CALL makes both static tests
        fail. The re-entry case then fails with `UnexpectedSingleton` instead: the inner
        `execTransaction` reaches step 8, which is an independent second layer. Reordering the
        post-check to read owners before the singleton makes `AttackerGetterNeverCalled` fail.
   - Clearing the path before the comparison is therefore safe. The comparison can't re-enter in
     any way that changes state.

## Consequences

- **Gas:** every guarded execution reads the owner and module lists twice, once in the pre-check
  and once in the post-check. The cost is measured in the Phase 2 report.
- **Corrupted lists fail closed, with pinned errors** (owner, 2026-10-14):

  | Corruption | Result |
  |---|---|
  | Module list cycle | `TooManyModules(16)`, from the bounded read |
  | Module list not terminated by the sentinel | `ModuleListNotTerminated(next)` |
  | Owner list not terminated | The Safe's own `getOwners()` reverts. It has no bound and writes past its array (`OwnerManager.sol:135-144`). The revert data **differs by variant, deterministically** |

  The owner-list revert data, by variant:
  - **Local build (solc 0.8.28):** `Panic(0x32)`, array index out of bounds.
  - **Mainnet singleton (solc 0.7.6):** the `invalid` opcode, with **empty** revert data. It also
    consumes the gas forwarded to that call.

  Each case has a paired control test: the same transaction writing the current value succeeds.

## Amendment (owner, 2026-12-22, Phase 6, 6.Q2): `_checkCall` takes a `CallView`

- `_checkCall(to, value, CallView memory data, operation, path)`, with
  `struct CallView { bytes buf; uint256 offset; uint256 length; }`. A top-level call passes its own
  calldata with offset 0 and its full length. A batch entry passes the batch buffer with the entry's
  data offset and length, so nothing is copied.
- Every policy read goes through **one helper** that checks bounds against `view.length` (and
  `offset + length <= buf.length`, without overflow) and then delegates to `MemoryReader`. Policy
  code never reads `buf` directly. The helper's bounds are fuzzed the same way as `MemoryReader`'s.
- Rejected: copying the entry into a new `bytes`. That needs either a byte-by-byte copy (the ~9x cost
  behind the MemoryReader exception, ADR 0005) or an `mstore` loop, which is outside the exception.
- `script/check-seam-overrides.sh` and the test guards (`test/harness/SeamGuards.sol`) follow the
  new signature. This replaces the Phase 5 `_entryPrefix` copy of the first 4 bytes.
