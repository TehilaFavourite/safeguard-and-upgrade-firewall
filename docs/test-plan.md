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
| I2.6 | Exact-shape tests for R2: each near-cancellation (one field off) gets the ordinary decision | threat model R2; delivered in Phase 6 | `Allowlist.t.sol`: `test_Cancellation_NonZeroValueIsNotCancellation`, `testFuzz_Cancellation_NonEmptyDataIsNotCancellation`, `test_Cancellation_DelegateCallIsNotCancellation`, `test_Cancellation_OtherTargetIsNotCancellation` |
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
| I5.1 | Timelocked self-calls pass only with a matured item matching the call hash `keccak256(abi.encode(SAFE, Call, data))` (ADR 0026 G.Q1) | ADR 0024 5.1; S1 | Per function: `test_SelfCall_<Fn>_RevertsWithoutItem` for `EnableModule`, `SetFallbackHandler`, `ChangeThresholdRaise`, `ChangeThresholdLower`, `AddOwnerWithThreshold`, `RemoveOwner`, `SwapOwner`; `test_SelfCall_NotMaturedReverts`, `test_SelfCall_ExpiredReverts`, `test_SelfCall_OtherCalldataThanItemReverts` |
| I5.2 | Top-level signed `Call`, value 0; consumed only on success | 5.1; S1 | Per function: `test_SelfCall_<Fn>_SucceedsWithMaturedItem` (same seven); `test_SelfCall_ExecuteTwiceReverts`, `test_SelfCall_StalePrevFailsAndStaysQueued`, `test_SelfCall_StalePrevWithZeroSafeTxGasReverts`, `test_SelfCall_DelegatecallWithMaturedItemRejected`, `test_SelfCall_ValueWithMaturedItemRejected` |
| I5.3 | `queue(EXACT_CALL, abi.encode(SAFE, Call, data))` (was `queueSelfCall`) signed path only, permitted at step 7; one pending item per exact call | 5.1 | `test_QueueSelfCall_QueuesWithEvent`, `test_QueueSelfCall_OnePendingPerCalldata`, `test_QueueSelfCall_AgainAfterCancelGetsNewId`, `test_QueueSelfCall_AgainAfterExpiryGetsNewId`, `testFuzz_QueueSelfCall_DirectCallFromNonSafeReverts`, `test_QueueSelfCall_InsideBatchRejected`; `GuardCall.t.sol`: closed list now five selectors (ADR 0026 S.Q1) |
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

## Generic queue and exact-call items (ADR 0026 S.Q1, S.Q2, G.Q1-G.Q5)

The tests are in `test/unit/GenericQueue.t.sol`, and they run in both variants.

| ID | Requirement | Source | Tests |
|---|---|---|---|
| GQ1 | `queue` accepts only kinds with a queue path. ESCAPE uses `queueEscape` (R1) | S.Q1 | `test_Queue_EscapeKindRejected`, `test_Queue_ConfigKindRejected` |
| GQ2 | `execute` runs only GUARDIAN_CHANGE. ESCAPE and EXACT_CALL execute as their own transaction (D2) | S.Q1; ADR 0023 D2 | `test_Execute_EscapeKindRejected`, `test_Execute_ExactCallKindRejected`, `test_GuardianChange_WrongKindRejected` |
| GQ3 | A GUARDIAN_CHANGE payload is exactly one clean address word | S.Q1 | `testFuzz_GuardianPayload_WrongLengthRejected`, `testFuzz_GuardianPayload_DirtyAddressWordRejected`, `test_GuardianPayload_StoredAsGiven` |
| GQ4 | An EXACT_CALL payload is the one canonical `abi.encode(target, operation, data)`: clean target, `operation <= 1`, offset `0x60`, padded length exact, zero padding | S.Q1; G.Q1 | `test_ExactPayload_ShortRejectedThroughGuard`, `testFuzz_ExactPayload_ShorterThanHeadRejected`, `testFuzz_ExactPayload_DirtyTargetWordRejected`, `testFuzz_ExactPayload_OperationAboveOneRejected`, `testFuzz_ExactPayload_WrongDataOffsetRejected`, `testFuzz_ExactPayload_DataLengthPastEndRejected`, `test_ExactPayload_LengthMismatchRejected`, `test_ExactPayload_TrailingWordRejected`, `testFuzz_ExactPayload_PartialTrailingWordRejected`, `testFuzz_ExactPayload_DirtyPaddingRejected`, `testFuzz_ExactPayload_CanonicalAccepted` |
| GQ5 | An accepted EXACT_CALL payload's hash is its call hash, so the queue-side key equals the hook-side `keccak256(abi.encode(SAFE, Call, data))` | G.Q1 | `testFuzz_ExactPayload_AcceptedHashIsCallHash` (one byte of a canonical payload flipped; any accepted mutant must still hash to its own call hash) |
| GQ6 | Before Phase 8, only a Safe self-call (`Call`) has a delay class; DelegateCall is reserved for migration | G.Q1; ADR 0024 amendment | `testFuzz_ExactPayload_OtherTargetNotTimelocked`, `test_ExactPayload_DelegateCallNotTimelocked` |
| GQ7 | The merged `cancel` checks the Safe first (signed path), so a guardian that is the Safe has only the Safe's powers; a guardian cancel clears the pending call | S.Q1 (minor choice approved in S.Q2) | `test_Cancel_SafeOutsideSignedPathReverts`, `test_Cancel_GuardianThatIsTheSafeHasOnlySafePowers`, `test_Cancel_GuardianClearsPendingCall` |

**Red check (mutation, 2026-12-22, forge 1.8.5).** There is no old implementation to run the new
tests against, so each new check was removed on a scratch copy and the GenericQueue suite was run.
Every mutant was caught:
- no padding loop (fails `DirtyPadding` and `AcceptedHashIsCallHash`);
- no offset check (`WrongDataOffset`);
- no `operation` check in the delay class (`DelegateCallNotTimelocked`);
- guardian checked before the Safe (`GuardianThatIsTheSafeHasOnlySafePowers`);
- `cancel` not clearing the pending call (`GuardianClearsPendingCall`);
- a dirty guardian word accepted (`DirtyAddressWord`);
- no padded-length check (`TrailingWord`);
- no whole-word tail check (`PartialTrailingWord`). The first run missed this mutant, so that test
  was added.

**Phase 1-5 test migration.** The changes are mechanical: the new ABI, the call-hash convention,
and the harness getters `exposedPendingEscape` and `exposedPendingCall` in place of the removed
views. No assertion was weakened, and I5.1-I5.17 hold in both variants. These assertions changed
meaning:
1. `testFuzz_Guardian_NonGuardianCannotCancel` now also excludes the Safe from the fuzzed callers.
   The merged `cancel` has two authorised callers. The Safe's case is pinned by
   `test_Cancel_SafeOutsideSignedPathReverts` and the signed-cancel tests.
2. `test_GuardianChange_WrongKindRejected` expects `KindNotExecutable(id, CONFIG)` in place of
   `WrongItemKind(id, GUARDIAN_CHANGE, CONFIG)`. It is the same rejection: `execute` serves more
   than one kind, so it reports only the actual kind.
3. `test_QueueSelfCall_QueuesWithEvent` expects the `Queued` payload and `payloadHash` to be the
   exact-call payload `abi.encode(SAFE, Call, data)` and its hash, no longer the raw calldata.
4. Every `CallNotQueued` and `CallAlreadyPending` argument is the call hash in place of
   `keccak256(data)`. The same item is identified under the new convention.
5. `GuardCall.t.sol`: the closed list has five selectors (`queueEscape`, `cancelEscape`, `queue`,
   `execute`, `cancel`). In the rejected list, `POLICY` replaces the removed `guardianCancel`. The
   step-7 probe is `queue(EXACT_CALL, abi.encode(SAFE, Call, hex"01"))`, which expects
   `CallNotTimelocked(SAFE, 0, 0x01000000)` in place of `SelfCallNotTimelocked(0x01000000)`.

## Phase 6: allowlist

Invariants approved 2026-12-22 (ADR 0025 with its Phase 6 amendment, ADR 0023 D6 amendment, ADR 0018).
All suites run in both variants. Tests are in `test/unit/Allowlist.t.sol` unless another file is
named. The I1.11 scaffolding (anything else passes until the allowlist exists) ends here: suites
that make ordinary calls add value recipients and entries in `setUp`, through the real timelock.

| ID | Requirement | Source | Tests |
|---|---|---|---|
| A1 | Deny by default, for top-level calls, every batch entry and both paths | P2; spec pipeline 5 | `test_Allowlist_UnlistedTargetReverts`, `test_Allowlist_UnlistedSelectorReverts`, `testFuzz_Allowlist_DenyByDefault`, `test_Allowlist_ListedCallPasses`, `test_Allowlist_BatchEntryDeniedByDefault`, `test_Allowlist_BatchEntryListedPasses` |
| A2 | At most 4 constraints, compared as raw head words; calldata too short for the highest index is rejected; a dirty word fails | ADR 0025 §1 | `test_Allowlist_FixedRecipientEnforced`, `test_Allowlist_RecipientMismatchReverts`, `test_Allowlist_DirtyWordFailsConstraint`, `test_Allowlist_ShortCalldataForConstraintReverts`, `test_Allowlist_FourConstraintsAllChecked` |
| A3 | Adding or replacing is a timelocked whole-entry replacement (`queue` → 48h → `execute`); the payload is canonical | ADR 0025 §2, amendment | `test_Allowlist_AddIsTimelocked`, `test_Allowlist_ReplacementIsWholeEntry`, `test_Allowlist_RecipientAddIsTimelocked`, `testFuzz_EntryPayload_*`, `testFuzz_RecipientPayload_*` |
| A3b | `remove` is immediate, signed path only, never the module path or the guardian; it deletes the entry and advances the key's epoch (pending items for the key are superseded); removing a missing entry doesn't revert and still emits `KeyEpochAdvanced`; non-removable kinds revert `KindNotRemovable` | ADR 0025 §2, amendment (6.Q5) | `test_Allowlist_RemoveIsImmediate`, `test_Allowlist_RemoveRecipientIsImmediate`, `test_Allowlist_RemoveSupersedesPendingAdd`, `test_Allowlist_RemoveMissingEntryAdvancesEpochAndEmits`, `test_Remove_KindNotRemovable`, `test_Remove_ModulePathRejected`, `testFuzz_Remove_DirectCallFromNonSafeReverts`, `testFuzz_RemovalPayload_*` |
| A3c | A replacement queued after a removal survives it | ADR 0025 §2 | `test_Allowlist_ReplacementQueuedAfterRemovalSurvives` |
| A4 | `value > 0` needs `allowValue`; empty calldata needs the target to be a value recipient, whatever the value | ADR 0017 | `test_Allowlist_EthToValueRecipientPasses`, `test_Allowlist_EthToNonRecipientReverts`, `test_Allowlist_ValueWithoutAllowValueReverts`, `test_Allowlist_ValueWithAllowValuePasses`, `test_Allowlist_EmptyCalldataWithoutRecipientReverts`. ⏸ `test_Outflow_ValueWithCalldataDebitsEthBucket` waits for Phase 7 |
| A5 | Calldata of 1-3 bytes rejected | ADR 0017 | `testFuzz_Allowlist_CalldataOneToThreeBytesReverts` |
| A6 | The real `0x00000000` selector needs its own entry, and a value recipient doesn't allow it | ADR 0017 | `test_Allowlist_ZeroSelectorNeedsOwnEntry`, `test_Allowlist_ValueRecipientDoesNotAllowZeroSelector` |
| A7 | `SAFE`, `GUARD`, `address(0)`, `MULTISEND_CALL_ONLY` and `PERMIT2` are rejected at queue time, as entry targets and as value recipients | ADR 0025 §3 | `test_Queue_ForbiddenEntryTargetsRejected`, `test_Queue_ForbiddenRecipientsRejected` |
| A8 | Policy reads go through the bounds-checked `CallView`; a batch entry's constraint never reads past the entry | ADR 0020 amendment (6.Q2) | `CallViewReader.t.sol`: `testFuzz_CallView_InBoundsMatchesMemoryReader`, `testFuzz_CallView_ReadPastViewReverts`, `testFuzz_CallView_ViewPastBufferReverts`; `test_Allowlist_BatchEntryConstraintCannotReadNextEntry` |
| A9 | The module path makes the same allowlist decisions | I5.11 | `test_Allowlist_ModulePathDeniedByDefault`, `test_Allowlist_ModulePathListedPasses`, `test_Allowlist_ModulePathConstraintEnforced` |
| A10 | Keys are `keccak256(abi.encode(family, fields...))` for every family; families never collide | ADR 0023 D6 amendment (6.Q7) | `Keys.t.sol`: `test_Keys_EscapeAndGuardian`, `test_Keys_ExactCallAndModule`, `test_Keys_EntryAndRecipient`, `test_Keys_RecipientRemovalLeavesOtherFamilies` |
| A11 | R1 and R2 unchanged: escape and cancellation need no entries and never reach step 5 | ADR 0014; GP2, GP3 | `test_Allowlist_EscapeAndCancellationNeedNoEntries`; GP2 and GP3 tests |
| A12 | `to == GUARD` rule unchanged; the closed list adds `remove` | ADR 0018 amendment | `GuardCall.t.sol`: closed list of six; `test_GuardCall_RemovePassesStep7` |
| A13 | No allowlist decision depends on the target's code, code size or code hash (EIP-7702) | ADR 0025 amendment; threat model | `test_Allowlist_Eip7702DelegationChangesNothing` (`vm.etch` of `0xef0100 ‖ delegate`). Scope: allowlist target decisions only. Pinning an implementation (P8.13) is deliberately code-based (8.Q4) |
| A14 | Entries authorise only `Call`; a DelegateCall to a listed target is rejected | ADR 0025 amendment; ADR 0003 | `test_Allowlist_DelegateCallToListedTargetRejected`, `test_Allowlist_ModuleDelegateCallToListedTargetRejected` |

**Phase 6 red check (forge 1.8.5, 2026-12-22).** Against the stubs, the unit variant ran 416 tests:
354 passed and 62 failed, all in the new or changed set (Allowlist 53, CallViewReader 3,
GenericQueue 1, GuardCall 1, Keys 4). Two new tests passed on the stubs and are kept as regression
guards for behaviour that already held: `test_Allowlist_EscapeAndCancellationNeedNoEntries` and
`test_Remove_ModulePathRejected`. The I2.6 tests are regression guards in the same way. Each was
red-checked by removing one clause of `_isCancellation`, and each removal was caught.

**Mutation check** (scratch copy, one mutant at a time). Every mutant was caught:

| Mutant | Caught by |
|---|---|
| M1: value check removed | A4 tests |
| M2: constraint comparison removed | `test_Allowlist_RecipientMismatchReverts`, `_DirtyWordFailsConstraint`, `_FourConstraintsAllChecked`, `_ModulePathConstraintEnforced`, `_ReplacementIsWholeEntry` |
| M3: batch entry view runs to the end of the buffer | A8 tests |
| M4: module path skips the allowlist | A9 tests |
| M5: `remove` doesn't advance the epoch | A3b tests |
| M6: PERMIT2 not forbidden | A7 tests |
| M7: value-recipient key untagged | A10 tests (`Keys.t.sol`) |
| M8: CallView view-in-buffer check removed | A8 tests (`CallViewReader.t.sol`; caught on the revert data) |
| M9: short calldata accepted for a constraint | A2 tests |
| R2a-d: one `_isCancellation` clause removed | the matching I2.6 test |

**I1.11 flip.** Suites that make ordinary calls now allowlist them in `setUp` through the real
timelock: DelegatecallPolicy, RefundBan, ExpectedSingleton, BatchPolicy, PathAndPostHook,
Construction, ProtectedState, GuardPolicy and Reentrancy. `test_Skeleton_AllowsOrdinaryCall`
(GuardCall.t.sol) was deleted, as its own NatSpec said it would be.

**Assertions whose meaning changed** (Phase 6 migration):
- `test_Queue_ConfigKindRejected` became `test_Queue_AllowEntryPayloadMustBeCanonical`. CONFIG no
  longer exists; ALLOW_ENTRY is queueable, so the test now checks that its payload must be canonical.
- `test_GuardianChange_WrongKindRejected` executes an ESCAPE item. The config kind it used before
  is now executable.
- `testFuzz_ExactPayload_CanonicalAccepted` asserts the family-tagged key instead of `module == 0`.
- `CompareSpyGuard` gained `arm()`. ProtectedState arms it after its allowlist fixtures, so that
  setting up the fixtures doesn't trip the spy.
- Reentrancy's reverter is created in `setUp`, so that it can be allowlisted there.

## Phase 7: outflows

Invariants approved 2026-12-22, O1-O18 (ADR 0004, 0005, 0012, 0018, 0023 D3 and 0025 Phase 7
amendments). Tests are in `test/unit/Outflow.t.sol` (both variants) unless another file is named.
`OutflowMap.t.sol` tests the transient map library, and `BucketMath.t.sol` tests the bucket
arithmetic, both directly through small library harnesses. Each `OutflowMap` scenario runs in one
harness call, because forge doesn't keep transient storage across test-level calls. After 7.Q5 A
the arithmetic is the internal `BucketMath` library, not GuardPolicy functions.

| ID | Requirement | Source | Tests |
|---|---|---|---|
| O1 | An unconfigured token has cap 0: a counted selector on it is rejected, even for amount 0 (ERC-721 and selector collisions included) | P2; ADR 0012; ADR 0004 amendment | `test_Outflow_UnconfiguredTokenTransferReverts`, `test_Outflow_UncappedZeroAmountTransferReverts`, `test_Outflow_Erc721TransferFromOnUncappedReverts` |
| O2 | ETH `value` counts against the `address(0)` bucket | spec pipeline 7 | `test_Outflow_EthValueDebited`, `test_Outflow_EthOverCapReverts`, `test_Outflow_EthWithoutCapReverts` |
| O3 | Counted selectors: `transfer`, every `transferFrom`, `approve` in full, `increaseAllowance` by increment; unlimited rejected; spender must be a SPENDER item; transfers need an entry and the cap; canonical calldata; `decreaseAllowance` is ordinary | ADR 0004 and its amendment (7.Q1, 7.Q2) | `test_Outflow_TransferNeedsEntryAndCap`, `test_TransferFrom_AnyFromCounted`, `test_Approval_CountsFullAmount`, `test_IncreaseAllowance_CountsIncrement`, `test_Approval_MaxUintReverts`, `test_IncreaseAllowance_MaxUintReverts`, `test_Approval_UnlistedSpenderReverts`, `test_Approval_ListedSpenderPasses`, `test_Approval_RemovedSpenderReverts`, `test_DecreaseAllowance_IsOrdinaryCall`, `test_Outflow_NonCanonicalTransferReverts`, `test_Approval_WithValueReverts` |
| O4 | Permit2 never a spender | ADR 0004 | `test_Approval_Permit2SpenderReverts`, `test_Config_AllowlistingPermit2Reverts`, `test_Config_ForbiddenSpendersRejected` |
| O5 | Exact revocations pass under any config and are not counted; anything else goes through the pipeline | ADR 0004 item 2; 7.Q4 | `test_Revocation_ApproveZeroPassesUnderHostileConfig`, `test_Revocation_NotDebited`, `test_Revocation_WithValueGoesThroughPipeline`, `test_Revocation_NonCanonicalIsNotRevocation` |
| O6 | `setApprovalForAll(true)` hard reject; `(false)` passes; a dirty bool is rejected | ADR 0004, 0009 | `test_SetApprovalForAll_TrueReverts`, `test_SetApprovalForAll_FalsePasses`, `test_SetApprovalForAll_DirtyBoolReverts` |
| O7 | Token bucket mechanics | ADR 0012 | `test_Bucket_RefillsLinearly`, `test_Bucket_NeverExceedsCapacity`, `test_Bucket_DebitOnlyOnSuccess` (with `safeTxGas > 0` and a failing inner call), `test_Bucket_DebitEmitsEvent` |
| O8 | Bounds: ≤ cap per transaction, ≤ 2× cap per 24h; small caps still refill | spec Post-check; ADR 0012 amendment | `BucketMath.t.sol`: `testFuzz_Bucket_PerTxNeverExceedsCap`, `testFuzz_Bucket_Any24hWindowAtMost2xCap`, `testFuzz_Bucket_SmallCapStillRefills`, `test_Bucket_DebitOnUncappedReverts`, `test_Bucket_DebitAboveLevelReverts`, `test_Bucket_FullAfterADay` |
| O9 | Cap changes: settle at the old rate, raise keeps the level and is timelocked, lowering clamps, the first cap starts empty, carried time is discarded on a change | ADR 0012 and its amendment | `test_Bucket_SettlesAtOldRateBeforeCapChange`, `test_Bucket_RaiseKeepsLevel`, `test_Bucket_RaiseIsTimelocked`, `test_Bucket_LowerClampsLevel`, `test_Bucket_LowerIsImmediate`, `test_Bucket_FirstCapStartsEmpty`, `test_Config_CapTooLargeRejected`, `test_Config_CapNotRemovable`; `BucketMath.t.sol`: `test_Bucket_CapChangeDiscardsCarriedTime` |
| O10 | Batch accumulation | ADR 0003 item 6 | `test_Batch_OutflowAccumulatesAcrossInnerCalls`, `test_Batch_AccumulatedOverCapReverts` |
| O11 | Transient map: ≤ 8 tokens; the only assembly is `tload`/`tstore`; no collisions; cleared | ADR 0005 and its note | `OutflowMap.t.sol`: `test_TransientMap_EightTokensAccepted`, `test_TransientMap_NinthTokenRevertsTooManyTokens`, `test_TransientMap_EthCountsAsToken`, `test_TransientMap_NoCollisionWithTypedTransientVars`, `test_TransientMap_DoesNotWriteLowSlots`, `testFuzz_TransientMap_AddAndReadBack`; `Outflow.t.sol`: `test_TransientMap_ClearedAfterPostCheck`, `test_TransientMap_ClearedAfterModulePostCheck`, `test_Outflow_NinthTokenInBatchReverts`; the totals never overflow: `test_Batch_TwoMaxSizeTransfersGiveNamedError` (`AmountTooLarge`, never a Panic), `test_Batch_TwoUint192MaxTransfersSumWithoutOverflow`, `testFuzz_Outflow_AmountAbove192BitsRejected` |
| O12 | Non-standard tokens | build plan Phase 7 | `test_WeirdToken_NoReturnValueTransferCounted`, `test_WeirdToken_FeeOnTransferCountsRequestedAmount`, `test_WeirdToken_RevertOnZeroApproveRevokedWithOne` |
| O12b | `approve(_, 0)` and `approve(_, 1)` skip the SPENDER check; 1 counts | ADR 0004 item 7 | `test_Approval_OneToUnlistedSpenderPassesAndCountsOne`, `test_Approval_TwoToUnlistedSpenderReverts`, `test_Approval_OneOnZeroDecimalTokenCountsAgainstCap`, `test_Approval_OneToPermit2Reverts`, `testFuzz_Approval_AnyNonZeroToPermit2Reverts`, `test_Revocation_ApproveZeroToPermit2Passes` |
| O13 | A transaction blocked by the cap becomes valid after refill (runbook) | ADR 0012; runbook | `test_Bucket_BlockedTxBecomesValidAfterRefill` (characterization) |
| O14 | `lowerCaps`: signed path only, never raises, settles then clamps, advances each token's epoch (supersedes pending CAP items), 1-32 items; `remove` takes 1-32 items | ADR 0012, 0023 D3 and 0025 amendments | `test_LowerCaps_NotCallableDirectly`, `test_LowerCaps_ModulePathRejected`, `test_LowerCaps_RaiseRejected`, `test_LowerCaps_ZeroToZeroAllowed`, `test_LowerCaps_SettlesThenClamps`, `test_LowerCaps_SupersedesPendingRaise`, `test_LowerCaps_ManyTokensOneCall`, `test_LowerCaps_ArrayLengthRules`; `Allowlist.t.sol`: `test_Remove_ArrayPayloadRemovesAll`, `test_Remove_ArrayLengthRules`, `testFuzz_RemovalPayload_*`; `GuardCall.t.sol`: closed list of seven, `test_GuardCall_LowerCapsPassesStep7`; `Keys.t.sol`: `test_Keys_SpenderAndCap`. Payloads: `testFuzz_SpenderPayload_NonCanonicalRejected`, `testFuzz_CapPayload_NonCanonicalRejected`, `test_CapPayload_Words` |
| O15 | Approvals, revocations and counting are the same on the module path and in batches | I5.11; ADR 0003 | `test_Outflow_ModulePathCounted`, `test_Approval_ModulePathSpenderRequired`, `test_Revocation_InBatchAndModulePath`, `test_Approval_BatchEntrySpenderRequired` |
| O16 | An ALLOW_ENTRY for an approval selector is rejected at queue time | ADR 0025 Phase 7 amendment | `test_Config_ApprovalSelectorEntryRejected` |
| O17 | `approve(spender, 1)` skips the SPENDER check, counts 1 against the cap, and is rejected for PERMIT2 | ADR 0004 item 7; 7.Q4 | the O12b tests, plus `test_Approval_OneOnUncappedTokenReverts` |
| O18 | `success == false` debits nothing, on both paths | ADR 0005; ADR 0012 amendment | O7 `test_Bucket_DebitOnlyOnSuccess`, plus `test_Bucket_ModuleFailureDebitsNothing` |

### Phase 7 red check and mutation check (2026-12-22, forge 1.8.5)

**Red check** (on stubs that compile but implement nothing new): 98 failures, all in new or changed
suites. Four new tests passed on the stubs:
- `test_Config_CapNotRemovable` and `test_LowerCaps_ModulePathRejected` are correctly green: the
  Phase 6 code already rejects these.
- `test_TransientMap_DoesNotWriteLowSlots` and `testFuzz_Bucket_Any24hWindowAtMost2xCap` passed
  vacuously on the stubs. Both were mutation-checked below (M7.1, M7.2) and both catch their mutant.

**Mutation check.** Each mutant was applied alone to `src/`, the unit variant was run, and the
change was reverted. All 17 are caught.

| # | Mutant | Caught by |
|---|---|---|
| M7.1 | `OutflowMap.BASE = 0` | `test_TransientMap_DoesNotWriteLowSlots`, `test_TransientMap_NoCollisionWithTypedTransientVars`, and 55 more |
| M7.2 | refill doesn't advance the clock (`updatedAt + used` → `updatedAt`) | `testFuzz_Bucket_Any24hWindowAtMost2xCap` |
| M7.3 | refill rate doubled | `test_Bucket_RefillsLinearly`, `test_Bucket_FullAfterADay`, and 5 more |
| M7.4 | `AmountTooLarge` check removed (gives a Panic) | `test_Batch_TwoMaxSizeTransfersGiveNamedError`, `testFuzz_Outflow_AmountAbove192BitsRejected` |
| M7.5 | revocation falls through to the allowlist | 5 `test_Revocation_*` / `test_SetApprovalForAll_FalsePasses` |
| M7.6 | SPENDER check removed | 5 `test_Approval_*SpenderRequired/Reverts` |
| M7.7 | cap-0 check removed | 6 tests (O1, `test_Bucket_DebitOnUncappedReverts`, ...) |
| M7.8 | signed-path `OutflowMap.clear()` removed | `test_TransientMap_ClearedAfterPostCheck` |
| M7.9 | module-path `OutflowMap.clear()` removed | `test_TransientMap_ClearedAfterModulePostCheck`. **Survived until this test was added**: the first run had no module-path twin of M7.8's test |
| M7.10 | `lowerCaps` may raise | `test_LowerCaps_RaiseRejected` |
| M7.11 | cap change keeps carried time | `test_Bucket_CapChangeDiscardsCarriedTime` |
| M7.12 | `lowerCaps` doesn't advance the CAP epoch | `test_LowerCaps_SupersedesPendingRaise`, and 2 more |
| M7.13 | Permit2 approvals allowed | `test_Approval_Permit2SpenderReverts`, `test_Approval_OneToPermit2Reverts`, `testFuzz_Approval_AnyNonZeroToPermit2Reverts` |
| M7.14 | ETH `value` not counted | `test_Outflow_EthValueDebited`, and 3 more |
| M7.15 | signed path debits on failure | `test_Bucket_DebitOnlyOnSuccess`, `test_TransientMap_ClearedAfterPostCheck` |
| M7.16 | module path debits on failure | `test_Bucket_ModuleFailureDebitsNothing` |
| M7.17 | `approve(_, 1)` treated as an ordinary approval | 4 O12b/O17 tests |

**Assertions whose meaning changed in Phase 7** (G.Q5 rule: none weakened):
- `testFuzz_Allowlist_DenyByDefault` now assumes the fuzzed selector isn't one of the five token
  selectors. Those are no longer "ordinary calls": they are classified first (O3) and tested under
  O1-O6.
- Removal payloads moved from one item to arrays (`remove(kind, abi.encode(items[]))`, 7.Q3):
  `_removeEntry`, VALUE_RECIPIENT removal and the `testFuzz_RemovalPayload_*` tests encode arrays,
  and `removalKey` became `removalKeys`. `test_Remove_KindNotRemovable` now also covers CAP.
- ETH value now counts (O2). Suites that send ETH (RefundBan, DelegatecallPolicy, ProtectedState,
  GuardPolicy, ExpectedSingleton, BatchPolicy, Reentrancy, Allowlist) cap ETH in setup with
  `_capEth()`. Their assertions are unchanged.
- Lever 2: the removed getters are re-exposed by `SafeFirewallGuardHarness` under the same names.
  The delay constants are read through `exposedDelays()`. `GuardCall.t.sol` still lists the
  `POLICY` and `guardian` selectors as rejected at step 7, now taken from the harness, because a
  selector the guard lacks must still be rejected.

## Phase 8: proxy upgrades and singleton migration

Invariants from G.Q1-G.Q5 (ADR 0026), ADR 0006, ADR 0011 and ADR 0015, as amended. 8.Q1-8.Q5 are resolved (`docs/v1-spec.md`). Terms:
- **T** is the upgrade-class selector table (8.Q3): `upgradeTo`, `upgradeToAndCall`, `upgrade`,
  `upgradeAndCall`, `changeAdmin`, `changeProxyAdmin`, `transferOwnership`, `grantRole`,
  `beginDefaultAdminTransfer`, `renounceOwnership`, `renounceRole`;
- an **authority** is a target registered with a withdrawal period `wp` (AUTHORITY kind);
- **upgradeDelay(wp)** is `max(7 days, wp + 24 hours)`.

Tests are in `test/unit/ProxyUpgrade.t.sol` and `test/unit/Migration.t.sol` (both variants) unless
another file is named.

| ID | Requirement | Source | Tests |
|---|---|---|---|
| P8.1 | A T selector on a registered authority runs **only** as a matured EXACT_CALL item for the exact `(target, Call, data)`: signed path, top level, `value == 0`. Without a matured item it reverts `CallNotQueued`. The item is consumed on success only | ADR 0006 amendment (G.Q2); ADR 0023 S.Q1 amendment; ADR 0024 5.1 | `test_ProxyUpgrade_EachTableSelectorRevertsWithoutItem` and `test_ProxyUpgrade_EachTableSelectorSucceedsWithMaturedItem` (table-driven over all 11 T selectors); `test_ProxyUpgrade_BeforeDelayReverts`; `test_ProxyUpgrade_ItemConsumedOnSuccessOnly`; `test_ProxyUpgrade_InBatchRejected`; `test_ProxyUpgrade_ModulePathRejected`; `test_ProxyUpgrade_WithValueRejected` |
| P8.2 | A T selector on an **unregistered** target is rejected, even if allowlisted (fail closed). An ALLOW_ENTRY never makes a T selector immediate | G.Q2 | `test_ProxyUpgrade_UnregisteredTargetRejectedEvenIfAllowlisted`, `testFuzz_ProxyUpgrade_TableSelectorOnUnregisteredRejected`, `test_ProxyUpgrade_DeregisteredTargetRejected`, `test_ProxyUpgrade_TableSelectorOnSafeNotTimelocked`; `test_Config_TableSelectorEntryRejected` (`SelectorReserved`) |
| P8.3 | Every `grantRole(role, account)` on a registered authority is upgrade-class, for any `role` | G.Q3 | `testFuzz_ProxyUpgrade_AnyGrantRoleIsUpgradeClass` |
| P8.4 | Queueing an upgrade needs the target registered. ETA = queuedAt + upgradeDelay(wp at queue). The item records `queuedAt` | ADR 0011; G.Q4 | `testFuzz_ProxyUpgrade_DelayIsMaxOf7dAndWithdrawalPlus24h`, `test_ProxyUpgrade_QueueOnUnregisteredRejected`, `test_ProxyUpgrade_ItemRecordsQueuedAt`; T is one shared library: `test_UpgradeSelectors_EveryTableSelectorPrefilteredAndClassified`, `test_UpgradeSelectors_MatchSignatures`, `testFuzz_UpgradeSelectors_OtherSelectorsNotUpgradeClass` (`UpgradeSelectors.t.sol`, 8.Q6) |
| P8.5 | Execute needs `now >= max(eta, queuedAt + upgradeDelay(wp now))` **and** the target still registered. Raising `wp` after queueing extends the wait without a re-queue. Deregistering kills pending upgrades. Expiry stays `eta + 14 days` | G.Q4 (ADR 0011 amendment) | `test_ProxyUpgrade_RaisedPeriodExtendsPendingUpgrade`, `test_ProxyUpgrade_AtExtendedBoundaryMinusOneReverts`, `test_ProxyUpgrade_DeregisteredTargetKillsPendingUpgrade`, `test_ProxyUpgrade_ExtendedPastExpiryIsDead` |
| P8.6 | Binding: the exact calldata binds the implementation address and the initializer calldata. The implementation's `extcodehash` is bound in the payload and re-checked at execute (pre-check) | ADR 0006 resolved q2 and amendment | `test_ProxyUpgrade_ImplAddressMismatchReverts`, `test_ProxyUpgrade_ImplCodehashChangedReverts` (`vm.etch` stands in for a metamorphic redeploy. Since Cancun (EIP-6780), SELFDESTRUCT clears code only in its creating transaction, so code present at queue can't be swapped on mainnet; the execute-time check is defence in depth), `test_ProxyUpgrade_InitCalldataMismatchReverts` (the initializer is bound because the exact data is in the call hash, 8.Q2) |
| P8.7 | Withdrawal period: registering is 48h. Raising is 48h and at execute advances the AUTHORITY key epoch, cancelling pending lowerings. Lowering waits upgradeDelay(current wp). Deregistering is immediate (P1) | ADR 0011 | `test_WithdrawalPeriod_RegisterIs48h`, `test_WithdrawalPeriod_RaiseIs48h`, `test_WithdrawalPeriod_LowerWaitsCurrentUpgradeDelay`, `test_WithdrawalPeriod_RaiseCancelsPendingLowering`, `test_Deregister_IsImmediate` |
| P8.8 | A queued upgrade emits `Queued` with the full payload: target, data and binding, decodable from events alone | ADR 0006 | `test_Events_ProxyUpgradeQueued` |
| P8.9 | Payloads are canonical per class: self-calls are unchanged, upgrades are `(target, Call, data, implCodehash)` with 0 for selectors with no implementation, and migration is `(target, DelegateCall, data, migCodehash, singleton, singletonCodehash)`. The data is canonical: exact length for fixed arguments, clean address words, and standard dynamic `bytes` for `*AndCall`. The call hash stays `keccak256(abi.encode(target, operation, data))` | G.Q1, G.Q5; 8.Q2 | `testFuzz_UpgradePayload_NonCanonicalRejected`, `test_UpgradePayload_DirtyImplWordRejected`, `test_UpgradePayload_NonZeroBindingForNoImplSelectorRejected`, `testFuzz_UpgradeData_AndCallNonCanonicalBytesRejected`, `test_UpgradeData_WrongFixedLengthRejected`, `testFuzz_MigrationPayload_NonCanonicalRejected`, `test_UpgradePayload_ZeroImplRejected`, `test_UpgradePayload_WrongHeadShapeRejected`; self-call shape unchanged: `testFuzz_ExactPayload_CanonicalAccepted` and `test_ExactPayload_SelfCallWithUpgradeHeadRejected` (`GenericQueue.t.sol`) |
| P8.10 | Only an executed migration item can write `_expectedSingleton`. If migration moves to v2 (B.Q1), **nothing** can write it after install | ADR 0015; ADR 0020 decision 6 | `test_ExpectedSingleton_OnlyExecutedMigrationItemWrites` (a storage-diff check on every config and hook path), or `test_ExpectedSingleton_NeverWrittenAfterInstall` if migration moves to v2; `invariant_ExpectedSingletonChangesOnlyViaMigration` (Phase 10) |
| P8.11 | Migration item (if kept): exactly one top-level DelegateCall to the bound migration contract with data `migrateSingleton()` (`lib/safe-smart-account/contracts/libraries/SafeMigration.sol:71-74`); bound migration-contract codehash, expected singleton and its codehash; 72h; the post-check accepts a slot 0 change only to the bound singleton, whose codehash is re-checked, and only if both guard slots still point at this guard | ADR 0015 and its amendment | `test_Migration_SucceedsAfter72hWithBoundSingleton`, `test_Migration_BeforeDelayReverts`, `test_Migration_UnboundMigrationContractReverts`, `test_Migration_MigrationContractCodehashChangedReverts`, `test_Migration_CalldataMismatchReverts`, `test_Migration_ResultingSingletonMismatchReverts`, `test_Migration_SingletonCodehashChangedReverts`, `test_Migration_RevertsIfGuardSlotsChanged`, `test_Migration_RevertsIfModuleGuardNotThisGuard`, `test_Migration_WithFallbackHandlerSelectorReverts`, `test_Migration_InsideBatchReverts`, `test_Migration_ModulePathRejected` |
| P8.13 | The implementation (and the migration contract) must have non-empty code whose `extcodehash` equals the bound hash, and that code must not be an EIP-7702 designator (`0xef0100` prefix). Checked at queue time **and** at execute | 8.Q4 (ADR 0006 amendment) | `test_ProxyUpgrade_QueueWithUndeployedImplRejected`, `test_ProxyUpgrade_QueueWithEmptyCodeHashRejected`, `test_ProxyUpgrade_QueueWithWrongHashRejected`, `test_ProxyUpgrade_QueueWith7702ImplRejected`, `test_ProxyUpgrade_ExecuteAfterImplBecomes7702Rejected` (etched after queueing), `test_Migration_QueueWithUndeployedContractRejected`, `test_Migration_QueueWithUndeployedSingletonRejected` |
| P8.14 | Deregister and re-register: deregistering keeps the period; re-registering lower waits `upgradeDelay(kept)`, while equal or higher is a 48h raise; deregistering advances the UPGRADE epoch, so pending upgrades never come back; T selectors on a deregistered target are rejected | 8.Q1 (ADR 0011 amendment; findings #5) | `test_Deregister_ThenReregisterLowerWaitsOldUpgradeDelay`, `test_Deregister_ThenReregisterHigherIs48h`, `test_Deregister_ReregisterDoesNotRevivePendingUpgrade`, `test_Deregister_KeepsPeriod`, `test_Remove_AuthorityArrayDeregistersAll` |
| P8.15 | AUTHORITY payload: canonical `(authority, withdrawalPeriod)`, the forbidden targets rejected, and a period over 365 days reverts `PeriodTooLarge` | 8.Q5 (ADR 0025 amendment) | `testFuzz_AuthorityPayload_NonCanonicalRejected`, `test_Config_ForbiddenAuthoritiesRejected`, `test_Config_PeriodTooLargeRejected`, `test_Config_Period365DaysAccepted` |
| P8.12 | Phase 5-7 behaviour is unchanged: I5.1-I5.17, A1-A14 and O1-O18 pass, and a self-call payload keeps its shape | G.Q5 | the existing suites, unchanged |

### Phase 8 red check and mutation check (2026-12-22, forge 1.8.5)

**Red check** (on the Phase 7 code with the Phase 8 interface, errors and stubs): 519 passed, 18
failed.
- `ProxyUpgradeUnit` failed in `setUp` (`KindNotQueueable(7)`: AUTHORITY wasn't queueable), so the
  whole suite was red.
- `Migration`: 15 of 16 failed. `testFuzz_MigrationPayload_NonCanonicalRejected` passed vacuously.
  It is mutation-checked below (M8.31, M8.34).
- `test_UpgradeSelectors_MatchSignatures` and `testFuzz_UpgradeSelectors_OtherSelectorsNotUpgradeClass`
  passed correctly: the library is real code at the red check.
- Every earlier suite passed.

**Mutation check.** Each mutant was applied alone on a scratch copy, the unit variant was run, and
the change was reverted. All 35 are caught.

| # | Mutant | Caught by |
|---|---|---|
| M8.1 | T pre-filter removed | 22 tests (`EachTableSelectorRevertsWithoutItem`, ...) |
| M8.2 | registration check removed | 6 P8.2/P8.4/P8.5 tests |
| M8.3-M8.5 | path, batch or value check removed | `ModulePathRejected`, `InBatchRejected`, `WithValueRejected` |
| M8.6 | `readyAt` check removed | `AtExtendedBoundaryMinusOneReverts`, `RaisedPeriodExtendsPendingUpgrade` |
| M8.7 | bound code not checked at queue | 5 `QueueWith*Rejected` tests |
| M8.8 | bound code not checked at execute | `ImplCodehashChangedReverts`, `ExecuteAfterImplBecomes7702Rejected` |
| M8.9 | 7702 check removed | `QueueWith7702ImplRejected` |
| M8.10 | deregistration doesn't advance the UPGRADE epoch | `ReregisterDoesNotRevivePendingUpgrade` |
| M8.11 | deregistration deletes the period | 3 P8.14 tests |
| M8.12 | a raise doesn't advance the AUTHORITY epoch | `RaiseCancelsPendingLowering` |
| M8.13 | a lowering waits 48h | `LowerWaitsCurrentUpgradeDelay`, `ThenReregisterLowerWaitsOldUpgradeDelay` |
| M8.14-M8.18 | migration: singleton not compared, singleton code not re-checked, module-guard check removed, `_expectedSingleton` not written, migration-contract code not checked at execute | the matching `test_Migration_*` and `test_ExpectedSingleton_*` tests |
| M8.19-M8.20 | queue delay ignores the period; delay without the 24h margin | `DelayIsMaxOf7dAndWithdrawalPlus24h`, and 1-4 more |
| M8.21-M8.26 | binding-zero rule, exact length, clean address words, zero impl, `*AndCall` offset and padding | `NonZeroBindingForNoImplSelectorRejected`, `WrongFixedLengthRejected`, `DirtyImplWordRejected`, `ZeroImplRejected`, `AndCallNonCanonicalBytesRejected` |
| M8.27-M8.28 | `PeriodTooLarge`, `SelectorReserved` for T removed | `PeriodTooLargeRejected`, `TableSelectorEntryRejected` |
| M8.29-M8.31 | per-class head checks (upgrade, self-call, migration) removed | `WrongHeadShapeRejected`, `SelfCallWithUpgradeHeadRejected`, `testFuzz_MigrationPayload_NonCanonicalRejected` |
| M8.32 | the UPGRADE class accepts the Safe as target | `test_ProxyUpgrade_TableSelectorOnSafeNotTimelocked`. **Survived until this test was added**: the guard still failed closed (the Safe is a forbidden authority, so the queue reverted `UpgradeTargetNotRegistered`), but nothing pinned the policy's own rejection |
| M8.33 | authority forbidden-target check removed | `ForbiddenAuthoritiesRejected` |
| M8.34 | payload padding check removed (generic) | both property fuzzers `testFuzz_UpgradePayload_NonCanonicalRejected` and `testFuzz_MigrationPayload_NonCanonicalRejected`, and 2 more. So neither fuzzer is vacuous |
| M8.35 | payload clean-target check removed (generic) | `testFuzz_ExactPayload_DirtyTargetWordRejected` |

**Assertions whose meaning changed in Phase 8** (G.Q5 rule: none weakened):
- `testFuzz_ExactPayload_CanonicalAccepted` reads the 4-value `decodeExactCall` return. It now also
  asserts the SELF_CALL class and that `words[0]` is the payload hash.
- The per-kind upgrade tests named in the first draft of P8.1 are table-driven
  (`EachTableSelector*` over all 11 selectors); P8.6 uses `vm.etch` instead of a metamorphic mock.
- Tests added beyond the draft rows: `test_ProxyUpgrade_QueueWithEmptyCodeHashRejected`,
  `test_Migration_RevertsIfModuleGuardNotThisGuard`, `test_Migration_QueueWithUndeployedSingletonRejected`,
  `test_ExactPayload_SelfCallWithUpgradeHeadRejected` (the one uncovered GuardPolicy branch),
  `test_ProxyUpgrade_TableSelectorOnSafeNotTimelocked` (M8.32).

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
