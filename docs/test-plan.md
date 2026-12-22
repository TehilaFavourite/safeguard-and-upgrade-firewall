# Test Plan (v1)

This plan maps every requirement in `docs/v1-spec.md` and every mitigation in
`docs/threat-model.md` to planned tests.

## Conventions

- **Variants.** Every test is written once against `FirewallTestBase` and runs in two variants
  (ADR 0013):
  - `*UnitTest`: the local 0.8.28 Safe build;
  - `*ForkTest`: the mainnet v1.5.0 singleton at a pinned block.

  Tests marked **(fork only)** need mainnet state.
- **Names:**

  | Kind | Pattern |
  |---|---|
  | Unit | `test_<Area>_<Behaviour>` |
  | Fuzz | `testFuzz_<Area>_<Behaviour>` |
  | Stateful | `invariant_<Property>` |
- **Statuses:**

  | Status | Meaning |
  |---|---|
  | ⏸ | Blocked on an open v1 item; the test exists in the plan but its expected behaviour is not decided yet |
  | ⚠️ | No on-chain test is possible. Covered by a characterization test, process or trust assumption, as stated |

## Phase 1: skeleton, harness, hook prefix

| ID | Requirement | Source | Tests |
|---|---|---|---|
| H1 | All four hooks revert unless `msg.sender == SAFE` | spec Hooks; ADR 0007; I1.1 | `testFuzz_Hooks_CheckTransactionRevertsForNonSafe`, `testFuzz_Hooks_CheckAfterExecutionRevertsForNonSafe`, `testFuzz_Hooks_CheckModuleTransactionRevertsForNonSafe`, `testFuzz_Hooks_CheckAfterModuleExecutionRevertsForNonSafe` |
| H2 | Reentrancy flag shared by all four hooks | ADR 0005 | `test_Reentrancy_NestedExecTransactionReverts`, `test_Reentrancy_ModuleTxInsideSignedTxReverts`, `test_Reentrancy_SignedTxInsideModuleTxReverts` |
| H3 | Flag cleared after every outcome | ADR 0005, 0014 | `test_Reentrancy_TwoSequentialExecutionsInOneTxPass`, `test_Reentrancy_FlagNotStuckAfterBlockedTx`, `test_Reentrancy_FlagNotStuckAfterInnerCallFailure` |
| H4 | Path flag recorded (signed, module, none) | ADR 0007; I1.8 | `test_Path_SignedPathRecorded`, `test_Path_ModulePathRecorded`, `test_Path_NoneOutsideExecution` |
| H5 | ERC-165 for both guard interfaces; the Safe accepts the guard in both slots | ADR 0001; I1.2, I1.3 | `test_ERC165_SupportsTransactionGuard`, `test_ERC165_SupportsModuleGuard`, `test_ERC165_SupportsIERC165`, `test_ERC165_RejectsInvalidId`, `testFuzz_ERC165_RejectsOtherIds`, `test_Install_SetGuardAndSetModuleGuardAccepted` |
| H6 | Factory: permissionless and idempotent; the address commits to (safe, version, constructor args) | ADR 0007; I1.5 | `testFuzz_Factory_AnyoneCanDeploy`, `test_Factory_DeploysAtPredictedAddress`, `testFuzz_Factory_DifferentConfigDifferentAddress`, `test_Factory_GuardBoundToSafe`, `test_Factory_EmitsGuardDeployed`, `test_Factory_DeployFromSafeTransaction`, `test_Factory_DeployTwiceReturnsSameAddress`, `test_Factory_SecondDeployEmitsNothing`, `test_Factory_ThirdPartyPreDeployDoesNotBreakSafeDeploy`; init code supplied by the caller (`docs/factory-size-plan.md`): `test_Factory_InitCodeHashMatchesGuardCreationCode`, `test_Factory_RuntimeDoesNotEmbedGuardCode`, `testFuzz_Factory_DeployWrongInitCodeReverts`, `test_Factory_PredictWrongInitCodeReverts`, `test_Factory_WrongInitCodeRevertsEvenWhenGuardExists`, `test_Factory_ConstructorRevertGivesGuardDeployFailed`, `test_Factory_DeployedCodeMatchesDirectDeployment`. Phase 9: `test_InstallBatch_SucceedsAfterThirdPartyPreDeploy` |
| H7 | Canonical addresses are constructor immutables | ADR 0013; I1.4 | `test_Constructor_StoresCanonicalAddresses`, `test_Constructor_RevertsOnZeroSafe`, `test_Constructor_RevertsOnZeroMultiSendCallOnly`, `test_Constructor_RevertsOnZeroPermit2` |
| H7b | Fork variant: real mainnet code at `ForkBlocks.FEATURE`; reverts on a non-mainnet chain; skips visibly without RPC | ADR 0013; I1.10 | `test_ForkInfra_CanonicalContractsHaveCode`, `test_ForkInfra_ProxyRunsSafeV150` (fork only) |
| H7c | Phase 1 skeleton allows ordinary calls (scaffolding, deleted in Phase 2) | I1.11 | `test_Skeleton_AllowsOrdinaryCall` |
| H8 | Deploy script verifies `extcodehash` of canonical addresses | ADR 0013 | `test_DeployScript_RevertsOnCodehashMismatch` (fork only), `test_DeployScript_SucceedsOnMainnetAddresses` (fork only) |
| H9 | Hook order: refund check before R1 and R2 | ADR 0014 | `test_HookOrder_EscapeTxWithRefundFieldsReverts`, `test_HookOrder_CancellationWithRefundFieldsReverts` |
| H10 | Post-hook reverts unless a matching pre-hook is active on the same path (defence in depth) | ADR 0018; I1.9 | `test_PostHook_SignedWithoutPreHookReverts`, `test_PostHook_ModuleWithoutPreHookReverts`, `test_PostHook_PathMismatchReverts` |
| H11 | `to == GUARD` rejected except config and escape selectors; hook selectors always rejected | ADR 0018; I1.12 | Phase 1 (top-level, every selector): `test_GuardCall_SignedHookSelectorsRevert`, `testFuzz_GuardCall_SignedAnySelectorReverts`, `test_GuardCall_SignedEmptyCalldataReverts`, `test_GuardCall_SignedDelegatecallToGuardReverts`, `test_GuardCall_ModuleCallReverts`. Phase 3: `test_Batch_InnerCallToGuardHookReverts`. Phase 4: `test_GuardCall_PermittedSelectorListMatchesConfigAbi`, `test_Config_GuardNeverAllowlistable` |

## Phase 2: Bybit stopper

Every test runs in the unit and fork variants unless marked **(fork only)**. Test-only seam guards
(`test/harness/SeamGuards.sol`, ADR 0020 D1) isolate the pre-check and the post-check.

| ID | Requirement | Source | Tests |
|---|---|---|---|
| I2.1 | Refund fields zero on every signed transaction | ADR 0010 | `test_Refunds_GasPriceNonZeroReverts`, `test_Refunds_GasTokenNonZeroReverts`, `test_Refunds_RefundReceiverNonZeroReverts`, `testFuzz_Refunds_AnyNonZeroFieldReverts` |
| I2.2 | Refund check (step 4) runs before R2 and before step 7 | ADR 0014 | `test_HookOrder_GuardCallWithRefundRevertsWithRefundError`, `test_HookOrder_CancellationShapedWithRefundRevertsWithRefundError` |
| I2.3 | `baseGas` and `safeTxGas` unrestricted (regression) | ADR 0010 | `test_Refunds_BaseGasAndSafeTxGasAllowed` |
| I2.4 | Exact cancellation passes, uses up the nonce, kills a blocked signed transaction; its marker doesn't leak | threat model R2; ADR 0020 D2 | `test_Cancellation_PassesAndConsumesNonce`, `test_Cancellation_KillsBlockedSignedTx`, `test_Cancellation_MarkerDoesNotLeakToNextExecution` |
| I2.5 | R2 doesn't depend on policy | threat model R2 | `test_Cancellation_PassesWhenPolicyAlwaysReverts`, plus sanity check `test_HostileGuard_BlocksOrdinaryCall` |
| I2.6 | Exact-shape tests for R2 | deferred to Phase 6 | (none until the allowlist can tell a near-cancellation from a pass) |
| I2.7 | Signed `DelegateCall` only to `MULTISEND_CALL_ONLY` | ADR 0003 | `testFuzz_Delegatecall_SignedNonAllowlistedTargetReverts`, `test_Delegatecall_SignedToSafeItselfReverts` |
| I2.8 | `MULTISEND_CALL_ONLY` passes the pre-check (interim, regression) | ADR 0003; build plan warning | `test_Delegatecall_SignedToMultiSendCallOnlyPasses`, `test_Delegatecall_InterimBatchInnerCallCaughtOnlyByPostCheck` |
| I2.9 | Plain `MultiSend` rejected | ADR 0003 | `test_Delegatecall_SignedPlainMultiSendReverts` |
| I2.10 | Module path never delegatecalls | threat model §3.3 | `testFuzz_Delegatecall_ModuleAnyTargetReverts`, `test_Delegatecall_ModuleToMultiSendCallOnlyReverts` |
| I2.11 | `Call` unaffected (regression) | spec pipeline 2 | `test_Delegatecall_SignedCallUnaffected`, `test_Delegatecall_ModuleCallUnaffected` |
| I2.12 / I2.15 | Every protected field change is caught: valid setters, and raw scalar writes with exact values | spec Post-check; ADR 0020 | `test_PostCheck_{Guard,ModuleGuard}SlotChangeReverts`, `test_PostCheck_FallbackHandlerChangeReverts`, `test_PostCheck_ModuleListChangeReverts`, `test_PostCheck_OwnersChangeReverts`, `test_PostCheck_ThresholdChangeReverts`, `testFuzz_PostCheck_RawScalarSlotWriteReverts`, `test_PostCheck_NoProtectedChangePasses` (regression) |
| I2.12b | Corrupted linked lists fail closed with pinned errors, each with a passing control | ADR 0020 | `test_PostCheck_ModuleListCycleRevertsTooManyModules` + `…CycleControlPasses`; `test_PostCheck_ModuleListUnterminatedReverts` + `…UnterminatedControlPasses`; `test_PostCheck_OwnerListUnterminatedReverts` (`Panic(0x32)` on unit, empty revert data on fork) + `test_PostCheck_OwnerListControlPasses` |
| I2.24 | Guard reads only through STATICCALL; attacker getters never run in the hooks, and couldn't change state if they did | ADR 0020 decision 7 | `test_PostCheck_AttackerGetterNeverCalled`, `test_StaticRead_ReentryFromAttackerGetterFails`, `test_StaticRead_GetterStorageWriteFails`, `test_StaticRead_ReentryCalldataValidOutsideStaticContext` (control); `script/check-guard-opcodes.sh` (CI). Mutation-tested (ADR 0020) |
| I2.23 | Expected singleton checked in every pre-hook, after step 7 and before the snapshot | ADR 0020 | `test_ExpectedSingleton_AlreadySwappedBlocksSignedTx`, `…BlocksModuleTx`, `…CancellationStillPasses`, `…GuardCallRejectedFirst` (order), `…ControlCorrectSingletonPasses`, `test_Constructor_RevertsOnZeroSingleton`; escape-shaped transactions in Phase 4 |
| I2.13 | **Singleton read via `masterCopy()` first; a lying singleton is caught** | ADR 0020 | Control (passes on any code): `test_LyingSingleton_GettersReturnOriginalsOnlyMasterCopyDiffers`. Property: `test_PostCheck_LyingSingletonCaughtViaMasterCopy` |
| I2.14 | Comparison runs when `success == false`, on both paths | spec Post-check | `test_PostCheck_RunsWhenSignedInnerCallFails`, `test_PostCheck_RunsWhenModuleInnerCallFails` |
| I2.16 | Module path compared too | ADR 0001 | `test_PostCheck_ModulePathFallbackHandlerChangeReverts` |
| I2.17 | Slot constants match the Safe source and the live layout | engineering standard | `test_SafeSlots_ConstantsMatchSafeSource` |
| I2.18 | `MAX_MODULES = 16`; R2 still passes over the limit | ADR 0020 D3 | `test_ModuleLimit_AtMaxPasses`, `test_ModuleLimit_OverMaxSignedReverts`, `test_ModuleLimit_OverMaxModulePathReverts`, `test_ModuleLimit_CancellationStillPassesOverMax` |
| I2.19 | Pre-check alone stops the Bybit payload | build plan Phase 2 | `test_Bybit_PreCheckAloneBlocksPayload` (delegate never reached: `expectCall` count 0, which counts delegatecalls) |
| I2.20 | Post-check alone stops the Bybit payload | build plan Phase 2 | `test_Bybit_PostCheckAloneBlocksPayload` (delegate reached: `expectCall` count 1) |
| I2.21 | Full guard stops it at the pre-check | build plan Phase 2 | `test_Bybit_FullGuardBlocksPayloadAtPreCheck` |
| I2.21b | Unit mock matches the real attacker contract | fixture fidelity | `test_Bybit_MockMatchesRealAttackerContract` (fork only) |
| I2.22 | Module transaction hash | **rejected** (ADR 0019) | none |
| D1 | No `src/` override of the seams | ADR 0020 | `script/check-seam-overrides.sh` (CI) |

**Phase 2 red check** (2026-10-14, Phase 1 code plus empty seams, both variants, `-j 1`): 87 tests, **66 failed** as required.
- 21 passed, all expected. These are the liveness and regression tests I2.3, I2.8, I2.11, `PassesAndConsumesNonce`, `NoProtectedChangePasses`, `AtMaxPasses`, `CancellationStillPassesOverMax` and `PassesWhenPolicyAlwaysReverts` (its paired sanity test fails). The constants test passes too.
- Two guard-independent tests also passed: the fidelity test and the lying-singleton control.

## Phase 3: MultiSend decoder

Principle (ADR 0003): one accepted encoding per batch.

**Decoder alone** (`MultiSendDecoder.t.sol`, pure, no variants):

| ID | Requirement | Tests |
|---|---|---|
| I3.1 | Outer selector `multiSend(bytes)` | `test_Decoder_WrongSelectorReverts`, `test_Decoder_ShorterThanSelectorReverts` |
| I3.2 | Canonical ABI wrapper; padding zero (D3) | `test_Decoder_TruncatedWrapperReverts`, `test_Decoder_NonCanonicalOffsetReverts`, `test_Decoder_ExtraWordAfterBatchReverts`, `test_Decoder_DeclaredLengthPastDataReverts`, `testFuzz_Decoder_NonZeroPaddingReverts` |
| I3.3 | No empty batch | `test_Decoder_EmptyBatchReverts` |
| I3.4 | Strict tiling | `testFuzz_Decoder_TrailingBytesReverts` (1-84), `test_Decoder_TrailingBytesBoundaries` (1, 32, 33, 84), `test_Decoder_TruncatedHeaderReverts`, `test_Decoder_DataLengthPastBufferReverts`, `test_Decoder_HugeDataLengthRevertsMalformed`, `test_Decoder_MalformedSecondEntryReportsItsOffset` |
| I3.5 | Operation byte rejected by the guard (1 explicitly, 2-255 fuzzed) | `test_Decoder_InnerDelegateCallRejectedByGuard`, `testFuzz_Decoder_NonZeroOperationReverts`, `test_Decoder_OperationErrorReportsEntryIndex` |
| I3.6 | `to == 0` normalized to the Safe | `test_Decoder_ZeroToNormalizedToSafe` |
| I3.7 | At most 32 inner calls (D1) | `test_Decoder_MaxBatchCallsAccepted`, `test_Decoder_TooManyBatchCallsReverts` |
| I3.8 | Every rejection is a decoder custom error (never a Panic or out-of-gas) | `testFuzz_Decoder_RandomBytesOnlyKnownErrors`, `testFuzz_Decoder_RandomPayloadOnlyKnownErrors`, `testFuzz_Decoder_RandomEntriesOnlyKnownErrors` |
| happy path | Entries decoded in order with offsets into `data` | `test_Decoder_DecodesSingleEntry`, `test_Decoder_DecodesMultipleEntriesInOrder` |

**Through the guard** (`BatchPolicy.t.sol`, both variants):

| ID | Requirement | Tests |
|---|---|---|
| I3.9 | Inner calls go through the pipeline; inner `to == GUARD` rejected (closes the ADR 0018 batch gap) | `testFuzz_Batch_InnerCallToGuardAnySelectorReverts`, `test_Batch_InnerCallToGuardShortCalldataReportsPaddedSelector` (empty and 2-byte calldata report a zero-padded selector, same as top level), `test_Batch_OneBadEntryRevertsWholeBatch` |
| I3.10 | **Flip:** inner GUARD hook, Phase 2 `NoActiveExecution(SIGNED, NONE)` (post) → Phase 3 `GuardCallRejected` (pre) | `test_Batch_InnerCallToGuardHookRevertsAtPreCheck`. The `setFallbackHandler` interim test stays post-check-caught until **Phase 5** |
| I3.11 | Regression: well-formed transfers pass | `test_Batch_WellFormedTransfersPass` |
| D2 | Outer delegatecall value must be zero | `test_Batch_OuterValueNonZeroReverts` |
| D4 | No nested batches | `test_Batch_NestedBatchReverts` |
| I3.5 / I3.3 / I3.4 | Decoder errors surface through the guard | `test_Batch_InnerDelegateCallRejectedByGuardNotMultiSend`, `test_Batch_EmptyBatchRejectedByGuard`, `test_Batch_TrailingBytesRejectedByGuard` |
| no fast path | A cancellation-shaped inner entry sets no marker, and the post-check runs | `test_Batch_CancellationShapedEntryGetsNoFastPath`, `test_Batch_ZeroToCancellationShapedEntryGetsNoFastPath`, regression `test_Batch_OnlyCancellationShapedEntryPasses`. **Escape-shaped inner entries get the same test in Phase 4** |

**Equivalence** (`BatchDifferential.t.sol`; unit variant against local `MultiSendCallOnly`, fork variant against the canonical 0.7.6 bytecode):

| ID | Requirement | Tests |
|---|---|---|
| I3.12 | Every accepted batch executes exactly as decoded | `testFuzz_Differential_WellFormedBatchesExecuteAsDecoded`, `testFuzz_Differential_MutatedBatches` (truncate, extend, alter dataLength) |
| I3.13 | Why strictness matters: `MultiSendCallOnly` ignores up to 32 trailing bytes and reads past its buffer | `test_Differential_MultiSendIgnoresTrailingBytesDecoderRejects`, `test_Differential_MultiSendReadsPastBufferDecoderRejects` |

**MemoryReader** (`MemoryReader.t.sol`; exception approved 2026-10-15):
- every reader is fuzzed against a byte-by-byte reference;
- exact `MemoryReadOutOfBounds` errors, including an empty buffer;
- **condition 1:** `testFuzz_MemoryReader_FieldEndingAtLastByteIgnoresTrailingMemory`. Every width
  ends exactly at the last byte, with `0xff` memory beyond the buffer;
- **condition 2:** `testFuzz_MemoryReader_OffsetNearMaxRevertsOutOfBounds` (offsets within 64 of
  2^256, every width) and `test_MemoryReader_HugeOffsetRevertsOutOfBounds`.

**Phase 3 red check** (2026-10-14, Phase 2 code plus compile-only stubs, both variants, `-j 1`): 64 tests.
- **53 failed** as required. The flip shows exactly `NoActiveExecution(1, 0) != GuardCallRejected(0x93271368)`.
- **11 passed**, all by design:
  - the no-fast-path regressions (Phase 2 already sets the marker only at top level);
  - `OnlyCancellationShapedEntryPasses` and `WellFormedTransfersPass`;
  - the three "only known errors" fuzzers, which a never-rejecting stub passes trivially. They guard the real decoder against a Panic or out-of-gas.
- A first run of `WellFormedTransfersPass` failed on the fork only. `makeAddr("alice")` has EIP-7702 delegation code on mainnet that forwards ETH. Fixed with the `_eoa(label)` fixture helper (namespaced label, must have no code).

## Phase 4: timelock, escape path, guardian (ADR 0023)

All suites run in both variants. CONFIG items are queued through the test harness, because their
executors arrive in Phases 6-7. The guardian change is the real end-to-end executor.

| ID | Requirement | Tests |
|---|---|---|
| I4.1 | Only the Safe on the signed path queues | `testFuzz_Queue_DirectCallFromNonSafeReverts`, `test_Queue_SafeOutsideSignedExecutionReverts` (`NotSignedPath(NONE)`), `test_Queue_ModulePathRejected` |
| I4.2 | ETA = queue time + class delay; immutable constants | `test_Delays_Constants`, `test_Queue_GuardianChangeEtaAndEvent`, `test_Queue_ConfigItemUsesConfigDelay`, `test_Escape_QueueSetsEta72hAndPending` |
| I4.3 | Executable only while `eta <= now < eta + 14d` | `testFuzz_Timelock_MaturityAndExpiryBoundaries`, `test_Timelock_ExactBoundaries`, `test_Escape_BeforeDelayReverts`, `test_Escape_AfterExpiryReverts` |
| I4.4 | At most once; re-queue gets a new id (D1) | `test_Timelock_ExecuteTwiceReverts`, `test_Timelock_CancelledItemCannotExecute`, `test_Timelock_ReQueueAfterCancelGetsNewId`, `test_Timelock_ExpiredCannotExecuteEvenIfNotMarked`, `test_Escape_OnePendingPerTarget` |
| I4.5 | Events for queue, execute, cancel and expiry | `test_Queue_GuardianChangeEtaAndEvent`, `test_Events_ExecutedAndCancelled`, `test_MarkExpired_AnyoneAfterExpiryAndIdempotent` |
| D4 | `markExpired`: only after expiry, idempotent | `test_MarkExpired_BeforeExpiryReverts`, `test_MarkExpired_AnyoneAfterExpiryAndIdempotent`, `test_MarkExpired_ExecutedItemReverts` |
| I4.6 | R1 only for exact shapes | `test_Escape_QueueInsideBatchRejected`, `test_Escape_QueueAsDelegatecallRejected`, `test_Escape_QueueWithValueRejected`, `test_Escape_QueueWithRefundFieldRejected` |
| I4.7 | Codehash bound at queue and at execute | `test_Escape_CodehashMismatchAtQueueReverts`, `test_Escape_CodehashChangedBeforeExecuteReverts`, `test_Escape_ReplacementDeployedByThirdPartyAccepted` |
| I4.8 | `setModuleGuard(x)` before `setGuard(x)` | `test_Escape_SetGuardBeforeModuleGuardReverts`, `test_Escape_ReplacementSucceedsAfterDelay`, `test_Escape_RemovalSucceedsAfterDelay` |
| I4.9 | R1 independent of policy, the module limit and the expected singleton | `test_Escape_WorksWhenPolicyAlwaysReverts`, `test_Escape_CancelWorksWhenPolicyAlwaysReverts`, `test_Escape_WorksOverModuleLimitAndWithUnexpectedSingleton` |
| I4.10 | The R1 marker doesn't leak | `test_Escape_FastReturnMarkerDoesNotLeak` |
| I4.11 | Consumed only on `success == true` (D7) | `test_Escape_NotConsumedWhenSetGuardFails` |
| I4.12 | The module path can't queue, cancel or execute escape items | `test_Escape_ModulePathCannotQueue`, `test_Escape_ModulePathCannotExecuteMaturedItem`, `test_GuardCall_ModulePathRejectsPermittedSelectors` |
| I4.13 | Escape-shaped batch entries get no fast path | `test_Escape_ShapedInnerBatchEntryGetsNoFastPath`, `test_Escape_QueueInsideBatchRejected` |
| I4.14 | The guardian can only cancel | `test_Guardian_CancelsConfigItem`, `testFuzz_Guardian_NonGuardianCannotCancel`, `test_Guardian_CannotQueueOrExecute` |
| I4.15 | The guardian can't cancel escape or guardian-change items | `test_Guardian_CannotCancelEscapeItem`, `test_Guardian_CannotCancelGuardianChange` |
| I4.16 | Signers cancel everything; escape through R1 | `test_Escape_SignersCancelEscape`, `test_Escape_CancelRequiresCancelEscape`, `test_Signers_CancelGuardianChange`, `test_Signers_CancelConfigItem` |
| I4.17 | Guardian replacement (48h); the old guardian loses rights immediately | `test_GuardianChange_OldGuardianLosesRightsImmediately`, `testFuzz_GuardianChange_DirectExecuteReverts` (D2), `test_GuardianChange_WrongKindRejected` |
| D5 | Guardian required, not the guard itself, replace-only | `test_Guardian_StoredAtConstruction`, `test_Guardian_ZeroRejectedAtConstruction`, `test_Guardian_SelfRejectedAtConstruction`, `test_GuardianChange_ZeroRejected`, `test_GuardianChange_SelfRejected`, `test_Constructor_StoresGuardian` |
| I4.18 | Key epochs supersede pending items for that key only (D6) | `test_KeyEpoch_AdvanceSupersedesPendingItemsForThatKeyOnly`. Real reductions are wired in Phases 7 and 8 |
| I4.19 | The closed list of Safe-callable guard selectors | `test_GuardCall_NonPermittedGuardFunctionsRejected`, `test_GuardCall_PermittedSelectorPassesStep7`, `testFuzz_GuardCall_SignedAnySelectorReverts` (excludes the 5 permitted) |
| **I4.20** | **The escape target is bound to this Safe**, at queue and at execute; removal always works | `test_Escape_TargetBoundToOtherSafeRejectedAtQueue`, `test_Escape_TargetWithoutGuardInterfacesRejectedAtQueue`, `test_Escape_TargetWithoutCodeRejectedAtQueue`, `test_Escape_TargetStopsMatchingRejectedAtExecute`, `test_Escape_RemovalSucceedsAfterDelay`. Documented exception: `test_Escape_WrongExpectedSingletonReplacementIsRecoverable` |

**Phase 4 red check** (2026-10-15, Phase 3 code plus compile-only stubs, optimizer on, both
variants): 170 tests.
- **114 failed**, every Phase 4 property.
- **56 passed**: the Phase 1-3 regressions in `Construction` and `GuardCall`, and the near-miss
  rejections that already hold because Phase 3 rejects every call to GUARD (escape queuing through
  a batch, a delegatecall, value or a refund field; the module path; non-permitted selectors). They
  make sure Phase 4 doesn't widen those.

## Phase 5: self-call policy and module parity

Invariants approved 2026-12-22 and listed in ADR 0024. All suites run in both variants. The S-rows
of the earlier plan are mapped in the Trace column. Tests are in `test/unit/SelfCall.t.sol` unless a
file is named.

| ID | Requirement | Trace | Tests |
|---|---|---|---|
| I5.1 | Timelocked self-calls pass only with a matured item matching `keccak256(data)` | ADR 0024 5.1; S1 | Per function: `test_SelfCall_<Fn>_RevertsWithoutItem` for `EnableModule`, `SetFallbackHandler`, `ChangeThresholdRaise`, `ChangeThresholdLower`, `AddOwnerWithThreshold`, `RemoveOwner`, `SwapOwner`; `test_SelfCall_NotMaturedReverts`, `test_SelfCall_ExpiredReverts`, `test_SelfCall_OtherCalldataThanItemReverts` |
| I5.2 | Top-level signed `Call`, value 0; consumed only on success | 5.1; S1 | Per function: `test_SelfCall_<Fn>_SucceedsWithMaturedItem` (same seven); `test_SelfCall_ExecuteTwiceReverts`, `test_SelfCall_StalePrevFailsAndStaysQueued`, `test_SelfCall_StalePrevWithZeroSafeTxGasReverts`, `test_SelfCall_DelegatecallWithMaturedItemRejected`, `test_SelfCall_ValueWithMaturedItemRejected` |
| I5.3 | `queueSelfCall` signed path only, permitted at step 7; one pending item per calldata | 5.1 | `test_QueueSelfCall_QueuesWithEvent`, `test_QueueSelfCall_OnePendingPerCalldata`, `test_QueueSelfCall_AgainAfterCancelGetsNewId`, `test_QueueSelfCall_AgainAfterExpiryGetsNewId`, `testFuzz_QueueSelfCall_DirectCallFromNonSafeReverts`, `test_QueueSelfCall_InsideBatchRejected`; `GuardCall.t.sol`: closed list now six selectors |
| I5.4 | 72h class; signers and guardian cancel | 5.1; S2b | `test_Delays_SelfCallsUseEscapeClass72h`, `test_SelfCall_SignersCancel`, `test_SelfCall_GuardianCancels` |
| I5.5 | Field mask | 5.2; S3 | `test_PostCheck_AuthorizedOwnerChangeAccepted`; `test_PostCheck_ChangeBeyondItemReverts_<Fn>` for `EnableModule`, `ChangeThreshold`, `AddOwnerWithThreshold`, `RemoveOwner`, `SwapOwner`, `SetFallbackHandler` (the foreign change is simulated with `vm.mockCalls`, because no real v1.5.0 setter changes a second field; `vm.expectCall` pins one read per hook); failure rule (ADR 0024 5.9): `test_PostCheck_FailedItemRequiresFullComparison` |
| I5.6 | `disableModule` immediate, canonical, exact after-values on success, full comparison on failure | 5.2, 5.4, 5.9, 5.10; S2 | `test_SelfCall_DisableModuleImmediate`, `test_PostCheck_DisableModuleAcceptsExactRemoval`, `test_PostCheck_DisableHeadModuleAcceptsExactRemoval` (prev = sentinel), `test_PostCheck_DisableModulePlusOtherListChangeReverts` (`vm.mockCalls` and `vm.expectCall`, as I5.5), `test_PostCheck_FailedDisableModuleRequiresFullComparison`, `test_SelfCall_DisableModuleDirtyModuleRejected`, `test_SelfCall_DisableModuleDirtyPrevRejected`, `test_SelfCall_DisableModuleWrongLengthRejected` |
| I5.7 | Every self-call in a batch rejected; `to == 0` counts | 5.1, 5.6 | `SelfCallBatch*`: `test_Batch_SelfCallEntryRejected`, `test_Batch_ZeroToSelfCallEntryRejected`, `test_Batch_MaturedItemEntryRejected`, `test_Batch_DisableModuleEntryRejected`, `test_Batch_ValueToSafeEntryRejected`; flipped: `test_Batch_OnlyCancellationShapedEntryRejected`, `test_Delegatecall_BatchInnerSelfCallRejectedAtPreCheck`, `test_Escape_ShapedInnerBatchEntryRejectedAtPreCheck` |
| I5.8 | `setGuard` / `setModuleGuard` without a pending escape rejected at the pre-check | Consequences; ADR 0014 | `test_SelfCall_SetGuardWithoutEscapeRejected`, `test_SelfCall_SetModuleGuardWithoutEscapeRejected`; flipped: `test_Escape_MarkExpiredClearsPendingTarget`, `test_Escape_DirtyAddressArgumentRejectedAtPreCheck` |
| I5.9 | Every other self-call rejected; any `value > 0` to `SAFE` rejected | 5.3 | `testFuzz_SelfCall_OtherSelectorRejected`, `test_SelfCall_ListedSafeFunctionsRejected` (`setup`, `simulateAndRevert`, `approveHash`, `execTransaction`, a view), `test_SelfCall_ShortCalldataRejected`, `testFuzz_SelfCall_ValueToSafeRejected`, `test_SelfCall_EmptyValueZeroStillCancels` |
| I5.10 | `count + 1 <= 16` at queue and at execute | 5.5 | `SelfCallModuleLimit*`: `test_QueueSelfCall_EnableModuleAtMaxRejected`, `test_SelfCall_SecondEnableModuleOverMaxRejectedAtExecute` |
| I5.11 | Module parity; `disableModule` exception | 5.4; S4 | `test_ModulePath_SamePolicyOutcomeAsSigned` (table-driven), `test_ModulePath_DisableModuleRejected`. ⏸ `test_ModulePath_SharesOutflowBucket` waits for Phase 7 (no buckets yet) |
| I5.12 | Modules can't queue, cancel or execute self-call items | 5.1; ADR 0023 D2 | `test_ModulePath_CannotQueueSelfCall`, `test_ModulePath_CannotCancelSelfCallItem`, `test_ModulePath_CannotExecuteMaturedSelfCallItem` |
| I5.13 | A module can't clear the module guard | S5; ADR 0001 | `test_ModulePath_SetModuleGuardZeroRejected`; flipped: `test_Escape_ModulePathCannotExecuteMaturedItem` |
| I5.14 | Threshold-raise freeze prevented | S2c; threat model §3.5 | `test_SelfCall_ThresholdRaiseToNofNIsTimelocked`, `test_Guardian_CancelsQueuedThresholdRaise` |
| I5.15 | `_checkCall` seam on top-level calls and every batch entry | 5.6 | `SelfCallSeam*`: `test_Seam_PostCheckOnlyGuardSkipsSelfCallRule`, `test_Seam_BatchEntriesUseTheSeam`; `script/check-seam-overrides.sh` checks `_checkCall`. Moved to `PostCheckOnlyGuard` suites: see the Phase 5 red check |
| I5.16 | Canonical encoding at queue | 5.1 | `InterfaceIds.t.sol`: `test_InterfaceIds_SelfCallSelectorsMatchSafe`; `test_QueueSelfCall_SelectorNotTimelockedRejected`, `test_QueueSelfCall_WrongLengthRejected`, `testFuzz_QueueSelfCall_DirtyAddressWordRejected`, `test_SelfCall_DirtyCalldataDoesNotMatchCleanItem`, `test_SelfCall_DirtyAddressWordBehaviourBySafeBuild` (characterization: the mainnet v1.5.0 singleton truncates, the local build rejects) |
| I5.17 | A successful `disableModule(m)` supersedes a pending `enableModule(m)`; a failed one advances nothing | 5.7, 5.8; ADR 0023 D6 | `test_SelfCall_DisableModuleSupersedesPendingEnableModule`, `test_SelfCall_DisableModuleLeavesOtherModulesItems`, `test_SelfCall_FailedDisableModuleDoesNotAdvanceEpoch` |

**Phase 5 red check** (2026-12-22, forge 1.8.5, Phase 4 code plus compile-only stubs: the interface
additions, `queueSelfCall` reverting, `pendingSelfCall` returning zero, and the seam renamed to
`_checkCall` with its Phase 4 body; both variants with `-j 1`): unit 293 tests, 226 passed and 67
failed; fork 256 tests, 189 passed and 67 failed; 0 skipped. Every test outside the Phase 5 set passes.
- **67 failed in each variant**: 60 new Phase 5 tests, 6 flipped tests and 1 new GuardCall test. The
  failure reasons are the missing behaviour: `GuardCallRejected(queueSelfCall)`, a post-check
  `ProtectedStateChanged` instead of the pre-check error, the stub's empty revert, or no revert.
- **7 new tests pass** on Phase 4. They are regressions and near-misses that already hold:
  `test_QueueSelfCall_InsideBatchRejected`, `test_ModulePath_CannotQueueSelfCall`,
  `test_ModulePath_SamePolicyOutcomeAsSigned`, `test_SelfCall_EmptyValueZeroStillCancels`,
  `test_SelfCall_DirtyAddressWordBehaviourBySafeBuild` (characterization), and the two
  `SelfCallSeam` tests.
- **Flipped from post-check to pre-check** (6): `test_Batch_OnlyCancellationShapedEntryPasses` →
  `test_Batch_OnlyCancellationShapedEntryRejected`; `test_Delegatecall_InterimBatchInnerCallCaughtOnlyByPostCheck`
  → `test_Delegatecall_BatchInnerSelfCallRejectedAtPreCheck`; `test_Escape_MarkExpiredClearsPendingTarget`;
  `test_Escape_DirtyAddressArgumentGetsNoFastPath` → `test_Escape_DirtyAddressArgumentRejectedAtPreCheck`;
  `test_Escape_ModulePathCannotExecuteMaturedItem`; `test_Escape_ShapedInnerBatchEntryGetsNoFastPath` →
  `test_Escape_ShapedInnerBatchEntryRejectedAtPreCheck`.
- **Moved to `PostCheckOnlyGuard`** (11, unchanged and passing): from `ProtectedStateTest` to
  `ProtectedStatePostOnlyTest`: `test_PostCheck_GuardSlotChangeReverts`,
  `test_PostCheck_ModuleGuardSlotChangeReverts`, `test_PostCheck_FallbackHandlerChangeReverts`,
  `test_PostCheck_ModuleListChangeReverts`, `test_PostCheck_OwnersChangeReverts`,
  `test_PostCheck_ThresholdChangeReverts`, `test_PostCheck_ModulePathFallbackHandlerChangeReverts`;
  to the new `BatchPolicyPostOnlyTest`: `test_Batch_CancellationShapedEntryGetsNoFastPath`,
  `test_Batch_ZeroToCancellationShapedEntryGetsNoFastPath`; to the new `CancellationPostOnlyTest`:
  `test_Cancellation_MarkerDoesNotLeakToNextExecution`; to the new `EscapePostOnlyTest`:
  `test_Escape_FastReturnMarkerDoesNotLeak`.

## GuardPolicy split (ADR 0026)

| ID | Requirement | Source | Tests |
|---|---|---|---|
| GP1 | The policy has exactly the reviewed code: `codehash == keccak256(type(GuardPolicy).runtimeCode)`, checked in the guard's constructor; GuardPolicy has no immutables | ADR 0026 P.Q2 | `test_Policy_CodehashMatchesRuntimeCode`, `test_Constructor_StoresPolicy`, `test_Constructor_RevertsOnPolicyWithoutCode`, `test_Constructor_RevertsOnPolicyWithOtherCode` |
| GP2 | Plain signed and module transactions, the escape path and the cancellation never call the policy | ADR 0026 P.Q1 | `test_Policy_NotCalledBySignedTransfer`, `test_Policy_NotCalledByModuleTransaction`, `test_Policy_NotCalledByCancellation`, `test_Policy_NotCalledByEscapePath`, `test_Policy_NotCalledByCancelEscape`; control `test_Policy_CalledOnceByBatch` |
| GP3 | With a policy that always reverts, escape, cancelEscape, cancellation and plain transfers still work, and batches fail closed | ADR 0026; I4.9 | `test_RevertingPolicy_EscapeStillWorks`, `test_RevertingPolicy_CancelEscapeStillWorks`, `test_RevertingPolicy_CancellationStillWorks`, `test_RevertingPolicy_PlainTransfersStillWork`, `test_RevertingPolicy_BatchFailsClosed` |
| GP4 | GuardPolicy is inert: no calls, storage, transient storage, CREATE or SELFDESTRUCT | ADR 0026 | `script/check-guard-opcodes.sh` |
| GP5 | Behaviour is unchanged: every Phase 1-5 test passes unchanged against the split | ADR 0026 | full suite, both variants |

## Phase 6: allowlist

| ID | Requirement | Source | Tests |
|---|---|---|---|
| A1 | Deny by default | P2; spec pipeline 5 | `test_Allowlist_UnlistedTargetReverts`, `test_Allowlist_UnlistedSelectorReverts`, `testFuzz_Allowlist_DenyByDefault` |
| A2 | Parameter constraints | spec pipeline 5; threat model §3.1 | `test_Allowlist_FixedRecipientEnforced`, `test_Allowlist_RecipientMismatchReverts` |
| A3 | Adding is timelocked; removing is immediate | P1; ADR 0002 | `test_Allowlist_AddIsTimelocked`, `test_Allowlist_RemoveIsImmediate` |
| A4 | Selector entries (target, selector, allowValue) for calldata of 4 bytes or more; `valueRecipient[target]` for empty calldata | ADR 0017 | `test_Allowlist_EthToValueRecipientPasses`, `test_Allowlist_EthToNonRecipientReverts`, `test_Allowlist_ValueWithoutAllowValueReverts`, `test_Allowlist_EmptyCalldataWithoutRecipientReverts`, `test_Outflow_ValueWithCalldataDebitsEthBucket` |
| A5 | Calldata of 1–3 bytes rejected | ADR 0017 | `testFuzz_Allowlist_CalldataOneToThreeBytesReverts` |
| A6 | Real `0x00000000` selector is an ordinary entry, and a value recipient doesn't allowlist it | ADR 0017 | `test_Allowlist_ZeroSelectorNeedsOwnEntry`, `test_Allowlist_ValueRecipientDoesNotAllowZeroSelector` |

## Phase 7: outflows

| ID | Requirement | Source | Tests |
|---|---|---|---|
| O1 | Unconfigured token has cap 0 | P2; ADR 0012 | `test_Outflow_UnconfiguredTokenTransferReverts` |
| O2 | ETH `value` counts | spec pipeline 7 | `test_Outflow_EthValueDebited`, `test_Outflow_EthOverCapReverts` |
| O3 | Approvals count in full; unlimited rejected; spender allowlisted | ADR 0004 | `test_Approval_CountsFullAmount`, `test_IncreaseAllowance_CountsIncrement`, `test_Approval_MaxUintReverts`, `test_Approval_UnlistedSpenderReverts` |
| O4 | Permit2 never allowlisted | ADR 0004 | `test_Approval_Permit2SpenderReverts`, `test_Config_AllowlistingPermit2Reverts` |
| O5 | Exact revocations always pass and are not counted | ADR 0004 | `test_Revocation_ApproveZeroPassesUnderHostileConfig`, `test_Revocation_NotDebited`, `test_Revocation_WithValueGoesThroughPipeline` |
| O6 | `setApprovalForAll(true)` hard reject; `(false)` passes | ADR 0004, 0009 | `test_SetApprovalForAll_TrueReverts`, `test_SetApprovalForAll_FalsePasses` |
| O7 | Token bucket mechanics | ADR 0012 | `test_Bucket_RefillsLinearly`, `test_Bucket_NeverExceedsCapacity`, `test_Bucket_DebitOnlyOnSuccess` (with `safeTxGas > 0` and a failing inner call) |
| O8 | Bounds: ≤ cap per transaction, ≤ 2× cap per 24h | spec Post-check; ADR 0012 | `testFuzz_Bucket_PerTxNeverExceedsCap`, `testFuzz_Bucket_Any24hWindowAtMost2xCap` |
| O9 | Cap changes | ADR 0012 | `test_Bucket_SettlesAtOldRateBeforeCapChange`, `test_Bucket_RaiseKeepsLevel`, `test_Bucket_RaiseIsTimelocked`, `test_Bucket_LowerClampsLevel`, `test_Bucket_LowerIsImmediate` |
| O10 | Batch accumulation | ADR 0003 item 6 | `test_Batch_OutflowAccumulatesAcrossInnerCalls` |
| O11 | Transient map: ≤ 8 tokens; the only assembly; no collisions | ADR 0005 | `test_TransientMap_EightTokensAccepted`, `test_TransientMap_NinthTokenRevertsTooManyTokens`, `test_TransientMap_EthCountsAsToken`, `test_TransientMap_NoCollisionWithTypedTransientVars`, `testFuzz_TransientMap_AddAndReadBack`, `test_TransientMap_ClearedAfterPostCheck` |
| O12 | Non-standard tokens | build plan Phase 7 | `test_WeirdToken_NoReturnValueTransferCounted`, `test_WeirdToken_FeeOnTransferCountsRequestedAmount`, `test_WeirdToken_RevertOnZeroApproveRevokedWithOne` |
| O12b | `approve(_, 0)` and `approve(_, 1)` skip the spender allowlist; 1 counts | ADR 0004 item 7 | `test_Approval_OneToUnlistedSpenderPassesAndCountsOne`, `test_Approval_TwoToUnlistedSpenderReverts`, `test_Approval_OneOnZeroDecimalTokenCountsAgainstCap`, `test_Approval_OneToPermit2Reverts`, `testFuzz_Approval_AnyNonZeroToPermit2Reverts`, `test_Revocation_ApproveZeroToPermit2Passes` |
| O13 | A transaction blocked by the cap becomes valid after refill (runbook) | ADR 0012; runbook | `test_Bucket_BlockedTxBecomesValidAfterRefill` (characterization) |

## Phase 8: proxy upgrades and singleton migration

| ID | Requirement | Source | Tests |
|---|---|---|---|
| P1 | Upgrade-class calls only as matured items | spec pipeline 6; ADR 0006 | `test_ProxyUpgrade_<Kind>_RevertsWithoutItem` and `_SucceedsWithMaturedItem`, for `UpgradeTo`, `UpgradeToAndCall`, `ProxyAdminUpgrade`, `ProxyAdminUpgradeAndCall`, `BeaconUpgradeTo`, `ChangeAdmin`, `TransferOwnership`, `GrantAdminRole`, `GrantUpgraderRole` |
| P2 | Binding re-checked at execute | ADR 0006 | `test_ProxyUpgrade_ImplAddressMismatchReverts`, `test_ProxyUpgrade_ImplCodehashChangedReverts` (metamorphic mock), `test_ProxyUpgrade_InitCalldataMismatchReverts` |
| P3 | Delay = max(7d, withdrawal period + 24h) | ADR 0011 | `testFuzz_ProxyUpgrade_DelayIsMaxOf7dAndWithdrawalPlus24h` |
| P4 | Withdrawal period rules | ADR 0011 | `test_WithdrawalPeriod_RaiseIs48h`, `test_WithdrawalPeriod_LowerWaitsCurrentUpgradeDelay`, `test_WithdrawalPeriod_RaiseCancelsPendingLowering` |
| P5 | Public event for queued upgrades | ADR 0006 | `test_Events_ProxyUpgradeQueued` |
| P7 | Only an executed migration item can write `_expectedSingleton` | ADR 0015, ADR 0020 decision 6 | `test_ExpectedSingleton_OnlyExecutedMigrationItemWrites` (no other code path changes it, through a storage-diff check on every config and hook path), `invariant_ExpectedSingletonChangesOnlyViaMigration` (Phase 10) |
| P6 | Singleton migration item, bound per item | ADR 0015 | `test_Migration_SucceedsAfter72hWithBoundSingleton`, `test_Migration_BeforeDelayReverts`, `test_Migration_UnboundMigrationContractReverts`, `test_Migration_MigrationContractCodehashChangedReverts`, `test_Migration_CalldataMismatchReverts`, `test_Migration_ResultingSingletonMismatchReverts`, `test_Migration_SingletonCodehashChangedReverts`, `test_Migration_RevertsIfGuardSlotsChanged`, `test_Migration_WithFallbackHandlerSelectorReverts`, `test_Migration_InsideBatchReverts` |

## Phase 9: install

| ID | Requirement | Source | Tests |
|---|---|---|---|
| I1 | Module-list hash checker | spec Install; deployment notes | `test_InstallChecker_PassesOnMatch`, `test_InstallChecker_RevertsOnMismatch`, `test_InstallChecker_RevertsWhenListLongerThanPage`, `test_InstallChecker_OrderSensitiveHash` |
| I2 | Revoke the scanned pairs, including Permit2 on every held token | ADR 0004 item 6 | `test_InstallBatch_RevokesScannedPairs`, `test_InstallBatch_RevokesPermit2OnEveryHeldToken` |
| I3 | Atomic batch | spec Install | `test_InstallBatch_CheckerFailureLeavesNothingInstalled`, `test_InstallBatch_RevokeFailureLeavesNothingInstalled` |
| I4 | Migration is a separate transaction | deployment notes; open item 9 (resolved) | `test_InstallBatch_DelegatecallInsideBatchReverts` |
| I5 | The install transaction gets no guard post-check | ADR 0001 | `test_Install_InstallTxNotPostChecked` (characterization) |
| I6 | Approval scan script | ADR 0004 items 6–7 | Script test on fixture logs: `scan_FindsAllApprovalPairs`, `scan_DeduplicatesPairs`, `scan_DryRunSwitchesToApproveOneOnZeroRevert`; fork: `test_Fork_BnbApproveZeroBehaviour` (fork only; open item 2) |

## Phase 10: stateful invariants

A handler mixes signed transactions, module transactions, batches, config changes and time warps.

| ID | Invariant | Source |
|---|---|---|
| V1 | `invariant_ProtectedSlotsChangeOnlyWithMaturedItem` | spec Post-check |
| V2 | `invariant_OutflowPerTokenWithinDocumentedBound` | ADR 0012 |
| V3 | `invariant_EscapeExecutableAfterDelay` | threat model R1 |
| V4 | `invariant_CancellationAlwaysPasses` | threat model R2 |
| V5 | `invariant_GuardianCannotBlockEscapeOrOwnRemoval` | ADR 0008 |
| V6 | `invariant_TransientStateClearBetweenExecutions` | ADR 0005 |
| V7 | `invariant_NoPermit2AllowanceEverGranted` | ADR 0004 |

## Phase 11: fork demo

| ID | Requirement | Tests |
|---|---|---|
| F1 | Bybit's Safe version and pre-hack state at `ForkBlocks.BYBIT_PRE_HACK` (verified manually 2026-10-14: v1.1.1, 3 of 6, nonce 71) | `test_Fork_BybitSafeVersionAndState` (fork only) |
| F1b | The pre-hack fork has no canonical v1.5.0 code, so the demo deploys its own | `test_Fork_BybitDemoDeploysOwnV150` (fork only) |
| F2 | Migrate → install → replay the decoded payload (ADR 0013), which reverts | `test_Fork_BybitPayloadReverts` (fork only) |
| F3 | A legitimate proxy upgrade through the timelock succeeds | `test_Fork_LegitProxyUpgradeViaTimelock` (fork only) |

**Phase 11 notes** (owner, 2026-10-14; not built yet; evidence in `docs/bybit-incident.md`):
- **Migration from 1.1.1.** Check whether the canonical `SafeMigration` works when delegatecalled
  from a v1.1.1 Safe. If it doesn't, the demo sets slot 0 directly in fork setup (`vm.store`), and
  the README says so explicitly. Test: `test_Fork_SafeMigrationFrom111` records which path was
  taken.
- **Real owners, not test keys.** The demo uses the real Bybit owners. It `vm.prank`s three actual
  owners (threshold 3, `docs/bybit-incident.md` §2) calling `approveHash` on the replayed payload's
  transaction hash, instead of replacing the owners with test keys.

## Phase 12: alert bot (Rust)

| ID | Requirement | Tests |
|---|---|---|
| K1 | Decode every guard custom error from revert data | `decodes_every_guard_error` (generated from the ABI, so a new error without a decoder fails the test) |
| K2 | Failed-transaction source: re-run at the parent block | `replays_failed_tx_and_decodes` (fork dry run) |
| K3 | Alerts | `alerts_on_queued_with_countdown`, `alerts_on_guardian_action`, `alerts_on_expiry`, `alerts_on_cap_near_exhaustion` |
| K4 | Configuration and dry-run mode | `config_from_env`, `dry_run_against_fork` |

## Threat-model mitigations (§7) → tests

| Attack path | Tests |
|---|---|
| Batch inner calls skip the pre-check | D1–D7, O10 |
| Blocked transaction stays signed | B4 `test_Cancellation_ConsumesNonceAndKillsBlockedTx`, O13 |
| Deferred outflows via approvals | O3–O6, I2, V7 |
| Nested execution vs. caps | H2, H3, V6 |
| Gas refunds as an outflow | B3, H9 |
| Threshold raise freezes the Safe | S2c |
| Direct writes to guard slots via delegatecall | B7, B8, B10 |
| Anyone calls the hooks directly | H1 |

## ⚠️ Requirements with no on-chain test

| Item | Source | How it's covered instead |
|---|---|---|
| Monitoring: the bot runs and the guardian responds within the delay | threat model §6 | Trust assumption. Bot tests (K1–K4) cover detection only |
| Allowlist review for free parameters and hidden approvals | threat model §6; ADR 0004 | Process. Documented review checklist |
| Allowances on tokens that don't emit `Approval` | threat model §6 | Trust assumption. `scan_` tests show what the scan does find |
| Off-chain EIP-1271 signatures other than Permit2 | threat model §8 | Limitation. Characterization test `test_Limitation_Eip1271SignatureValidWithoutGuard` documents it |
| Cap-rate drain by a trusted module | threat model §8 | Limitation. Characterization test `test_Limitation_ModuleDrainsAtCapRate` |
| Allowlisted routes with free parameters | threat model §8 | Limitation. Covered by A2 for constrained routes |
| Behaviour of a future singleton, and arbitrary storage writes by the migration contract | ADR 0015 | Trust assumption: review of the bound code during the 72h delay |
| Factory and deployed bytecode are the reviewed versions | threat model §6 | Process. H8 checks canonical dependencies, not our own bytecode |

## Red-before-green rule

- Every Phase 2 test is run once against the **Phase 1 skeleton** (invariant I1.11, which allows by
  default) and **must fail** there. The run is recorded in the Phase 2 report. A Phase 2 test that
  passes on the skeleton isn't testing real policy.
- The same rule applies to each later phase, run against the previous phase's code.

## Tooling gates (not tests, checked every phase)

- **Coverage filter:** use `--no-match-coverage '^(test|lib|script)/'`. The unanchored
  `'(test|lib|script)'` also matches `src/libraries/`, which silently dropped `SafeSlots.sol` from
  the Phase 2 reports. It was at 100% when re-measured in Phase 3.

- `forge fmt --check`
- Slither, with findings in `docs/slither-triage.md`
- coverage on `src/`: 100% lines and at least 95% branches, with 100% for the transient map library
- `forge snapshot`
