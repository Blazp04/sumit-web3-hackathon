# Testing

```bash
(cd contracts && forge test)            # 137 passed, 0 failed, 4 skipped
(cd zk && cargo test --release)         # 41 passed
scripts/local/run-all.sh                # end-to-end on a fresh local chain
```

## Which tests use what

No test in the default run verifies a real cryptographic proof, because none has been generated
yet (see [zk-proof-generation.md](zk-proof-generation.md#hardware)). The table says exactly what
each suite exercises.

| Suite | Verifier | Proofs | Says something about |
|---|---|---|---|
| `zk/lib/tests/statement.rs` (24) and unit tests (4) | none | none | the statement: what the guest accepts and rejects |
| `zk/script/tests/cli.rs` (12) and unit test (1) | SP1 executor; `sp1-verifier` for one test | mock; one **forged** Groth16 proof that must be rejected | the CLI contract, the real guest ELF, honesty of the artifacts |
| `AuditEscrow.lifecycle.t.sol` (35) | `LocalMockVerifier` | mock seals | escrow rules up to the base fee |
| `AuditEscrow.findings.t.sol` (34) | `LocalMockVerifier` | mock seals | disclosure, submission checks, challenge, settlement |
| `AuditEscrow.hardening.t.sol` (13) | `LocalMockVerifier` | mock seals | one regression test per issue found in the independent review |
| `AuditEscrow.fuzz.t.sol` (6) | `LocalMockVerifier` | mock seals | money properties over random inputs |
| `AuditEscrow.invariant.t.sol` (6 invariants + 1) | `LocalMockVerifier` | mock seals | accounting and lifecycle over random call sequences |
| `AuditEscrow.reentrancy.t.sol` (4) | `LocalMockVerifier` | mock seals | reentrancy guard on every payout path |
| `ProofTypes.t.sol` (10) | none | none | Rust and Solidity produce identical hashes and encodings |
| `DemoVault.t.sol` (10) | none | none | Foundry's EVM and the guest's revm agree on the demo scenario |
| `RustIntegration.t.sol` (7) | `LocalMockVerifier` | mock artifacts **made by `bzprove`** | the Rust output plugs into the escrow unchanged |
| `Verifiers.t.sol` (16) | **real `SP1VerifierGroth16`** and mocks | forged and random proofs that must be rejected | verifier configuration; the real verifier's rejection behaviour |
| `Groth16Fixture.t.sol` (4, **skipped** without a fixture) | **real `SP1VerifierGroth16`** | a **real** Groth16 proof | the accepting path with real cryptography |

To run the last suite, generate the fixture on proving hardware:

```bash
scripts/local/groth16-fixture.sh
(cd contracts && forge test --match-contract Groth16FixtureTest -vv)
```

Without the fixture the four tests report `[SKIP]`, never `[PASS]`.

## Requirement to test map

### ZK

| Requirement | Test |
|---|---|
| Deterministic execution; same inputs reproduce the same execution | `execution_is_deterministic_and_matches_the_reference_vectors`; `execute_runs_the_guest_and_reproduces_the_same_public_values` (identical public values **and** cycle count across runs, native equals zkVM) |
| Correct initial invariant evaluation | `every_registered_invariant_holds_after_setup`; `pact_reports_the_hashes_the_escrow_registers`; `test_Replay_AllInvariantsHoldAfterSetup` |
| Correct final invariant evaluation | `solvency_scenario_…`, `fee_recipient_scenario_…`; `test_Replay_SolvencyScenarioBreaksInvariant0`, `…FeeRecipientScenarioBreaksInvariant1` |
| Incorrect setup rejection | `rejects_an_incorrect_setup`; `a_different_setup_gives_a_different_setup_hash_even_when_it_runs`; `setup_hash_covers_every_environment_parameter`; `test_SubmitFinding_RejectsWrongSetupHash`; `test_ArtifactAgainstADifferentPactIsRejected` |
| Incorrect invariant rejection | `rejects_a_scenario_that_does_not_violate_the_invariant`; `rejects_an_invariant_that_is_not_registered_or_not_evaluable`; `rejects_an_incomplete_scenario`; `the_guest_itself_rejects_…` (the SP1 guest panics); `test_SubmitFinding_RejectsWrongInvariantsHash`, `…RejectsUnknownInvariant` |
| Wrong code hash rejection | `target_code_hash_comes_from_the_state_not_from_the_input`; `test_Replay_AddressesAndCodeHashMatchTheGuest`; `test_SubmitFinding_RejectsWrongTargetCodeHash`; `test_ArtifactForAPatchedTargetIsRejected` |
| Wrong chain ID rejection | `public_values_bind_chain_escrow_request_and_claimant`; `test_SubmitFinding_RejectsWrongChainId`; `tampered_artifacts_are_rejected` |
| Wrong request ID rejection | same Rust test; `test_SubmitFinding_RejectsWrongRequestId`; `test_SubmitFinding_CommitmentCannotBeReusedInAnotherRequest` |
| Wrong claimant rejection | same Rust test; `test_SubmitFinding_RejectsWrongClaimant`; `test_SubmitFinding_RelayerCannotRedirectTheReward`; `test_ArtifactWithAnotherClaimantRegisteredIsRejected` |
| Invalid proof rejection | `the_real_groth16_verifier_rejects_a_forged_proof` (real pairing check, off-chain); `test_Groth16_RejectsAForgedProof`, `testFuzz_Groth16_RejectsRandomProofs`, `test_Groth16_RejectsAMockSeal`, `test_EscrowWithRealVerifier_RejectsMockAndForgedProofs` (real verifier, on-chain); `test_SubmitFinding_RejectsInvalidProof` |
| Invalid public values rejection | `tampered_artifacts_are_rejected` (short, dirty padding); `test_SubmitFinding_RejectsMalformedPublicValues`; `testFuzz_DecodePublicValues_RejectsWrongLength`; `testFuzz_SubmitFinding_AnyAlteredPublicValueIsRejected` |
| Commitment verification | `commitment_opens_with_salt_and_transactions_only` (manual ABI re-derivation); `a_fresh_salt_hides_the_same_scenario`; `a_fresh_salt_is_drawn_and_kept_private`; `test_ScenarioCommitment_MatchesRust` |
| Mock and real are distinguishable; no silent fallback | `mock_artifacts_are_labelled_and_never_pass_as_cryptographic`; `groth16_mode_fails_loudly_instead_of_falling_back_to_mock`; `tampered_artifacts_are_rejected` (a relabelled mock) |

### Escrow

| Requirement | Test |
|---|---|
| Request creation | `test_CreateRequest_SnapshotsTerms`, `…RejectsInvalidTerms`, `test_TermsNeverChange_…`, `invariant_TermsNeverChange` |
| Funding | `test_Donate_Erc20_…`, `test_Donate_NativeToken`, `…EnforcesMinimum`, `…Erc20RequestRejectsNativeValue`, `test_Sponsor_…` |
| Matching contributions | `test_Matching_OneToOneUpToPerAddressCapAndPool`, `…RequesterControllerAndSponsorAreNeverMatched`, `…AMatchedDonorCannotBecomeController`, `…OnlyTheDesignatedSponsorOpensThePool`, `…DesignationRules`, `…FirstOpenNeedsARealPoolAndTheCapNeverShrinks`, `…UnusedPoolReturnsToTheSponsor`, `testFuzz_Matching_RespectsCapAndPool` |
| Funding deadline | `test_Donate_ClosedAfterFundingDeadline`, `test_FundingDeadline_MissedGoalFailsAndRefundsInFull` |
| Failed funding refunds | same; `test_FundedButNeverStarted_FailsAfterStartWindow`; `testFuzz_FailedRequest_RefundsExactly`; `test_Liveness_NoDeliveryMeansFullRefundAtLock` |
| Controller authorization | `test_SetController_OnlyOperator`, `…FrozenOncePactIsRegistered`, `test_Acknowledge_OnlyControllerStartsTheEmbargo` |
| Pact registration | `test_RegisterPact_OnlyControllerAndOnlyOnce`, `…RejectsInvalidPact`, `…NotAfterTheAuditStarted`, `test_StartAudit_NeedsControllerPactAndOperator` |
| Report commitment | `test_CommitReport_StoresCommitmentsOnly`, `…SameArtifactShapeForCleanAndNonCleanAudits`, `…TooLateToCompleteBeforeLock`, `test_RevealReport_AnyoneWithThePreimageOnce` |
| Acknowledgement | `test_Acknowledge_…`, `test_BaseFee_SilenceIsConsentAfterAckWindow`, `test_LateAcknowledge_CountsFromTheDeadlineSoFindingsStillFit`, `testFuzz_Acknowledge_NeverMovesDisclosurePastTheReservedWindow`, `test_SilentController_NoExtraTransactionNeededToMoveOn` |
| Base fee release | `test_BaseFee_ReleasedOnceAfterAcknowledgement`, `…NotBeforeDelivery`, `…IsAShareOfCollectedNotOfGoal`, `…CanStillBeReleasedAfterSettlement`, `test_UnpayableTreasury_OnlyDelaysItsOwnFee`, `invariant_BaseFeeIsNeverPaidWithoutADeliveredReport` |
| Disclosure restrictions | `test_Disclosure_NothingBeforeTheDisclosureDate`, `…NotBeforeAcknowledgement`, `test_Registry_ReturnsOnlyDisclosedFindings` |
| ZK proof submission | `test_SubmitFinding_RegistersOnceWithTierFromPact` and the fourteen rejection tests; `test_BzproveArtifactsAreAcceptedAndPaid` |
| Duplicate finding rejection | `test_SubmitFinding_RejectsDuplicates`, `…OneRewardPerInvariant`, `…CommitmentCannotBeReusedInAnotherRequest` |
| Duplicate reward rejection | `test_Settle_PaysTierRewardsAndProRataLeftover` (`RewardAlreadyPaid`, `RefundAlreadyClaimed`) |
| Challenge period | `test_Challenge_ArbiterRejectsWithinWindow`, `…ArbiterCanOnlyLowerATier`, `…WindowBoundaries` |
| Finding finalization | `test_Challenge_WindowBoundaries`, `test_Settle_PendingFindingAtLockCanStillBeFinalizedFirst` |
| Reward withdrawal | `test_Settle_PaysTierRewardsAndProRataLeftover`, `test_Settle_ScalesRewardsWhenTheyExceedTheBonusPool`, `testFuzz_Rewards_NeverExceedBonusPool` |
| Pro-rata refunds | `test_Settle_CleanAuditReturnsTheWholeBonusPool`, `testFuzz_CleanAudit_ProRataRefunds`, `test_Settle_FixBountyPolicySendsLeftoverToController` |
| Settlement | `test_Settle_*`, `test_Liveness_EverythingAfterDeliveryWorksWithoutTheOperator`, `test_OperatorCannotSettleBeforeFindingsHadTheirWindow`, `invariant_SettledRequestsSplitTheBonusPoolExactly` |
| Reentrancy protection | `AuditEscrow.reentrancy.t.sol` |
| Mock verifier restricted to 31337 | `test_Mock_CannotBeDeployedOffTheLocalChain`, `…RefusesToVerifyOffTheLocalChain`, `test_Escrow_AcceptsMockOnlyOnTheLocalChain`, `…RejectsPermissiveMockOffTheLocalChain` |
| Verifier and vkey immutable | `test_Escrow_ConfigurationIsImmutable` |

## Regression tests from the independent review

`AuditEscrow.hardening.t.sol` holds one test per issue an independent review found in the first
version of the escrow. Each one replays the scenario that used to go wrong:

| Issue | Fix | Test |
|---|---|---|
| A late `acknowledge` could move the disclosure date to the lock deadline, so no finding could be submitted | the embargo never starts later than `ackDeadline` | `test_LateAcknowledge_…`, `testFuzz_Acknowledge_…` |
| A treasury that could not be paid froze settlement and refunds | the base fee is pulled; nothing else waits for it; a lapsed acknowledgement needs no transaction | `test_UnpayableTreasury_OnlyDelaysItsOwnFee`, `test_SilentController_…` |
| Anyone could take the single sponsor slot with a dust pool; a sponsor could cut the cap with a top-up | designated sponsor, minimum pool, cap never shrinks | `test_Matching_DustPoolCannotTakeTheSponsorSlot`, `…SponsorCannotCutTheAdvertisedCap` |
| The first caller of `revealReport` chose the recorded link | the reveal carries no link; the operator publishes the location | `test_Reveal_FrontRunnerCannotAttachALink` |
| With an absurd goal the reward sum overflowed and blocked settlement | goal capped at `type(uint120).max`; lock deadline capped at 730 days | `test_Goal_IsBoundedSoRewardSumsCannotOverflow`, `test_LockDeadline_IsBounded` |
| The operator could settle in the second submissions opened | early settlement only one challenge window after disclosure | `test_OperatorCannotSettleBeforeFindingsHadTheirWindow` |
| Nothing on-chain tied the pact to the declared target | checked when the target is a contract on this chain | `test_RegisterPact_MustNameTheDeclaredTargetsBytecode` |

One finding was not changed on purpose: a scenario committed against two invariants with the same
salt can only be submitted once. That is the intended rule (one scenario, one reward) and
`test_OneScenarioAgainstTwoInvariants_IsPaidOnce` pins it.

On the Rust side the review led to `guest_entry_point_accepts_exactly_one_encoding_per_input`,
the scenario gas bound in `enforces_structural_limits`, and the private-file checks in
`a_fresh_salt_is_drawn_and_kept_private`.

## Stateful invariants

`AuditEscrow.invariant.t.sol` runs 64 sequences of 128 random calls over up to three requests
(donations, matching, clock changes, failures, audits, deliveries, findings, adjudication,
settlement, every payout). After each call:

- the escrow's token balance equals the sum over requests of `collected - paidOut + matchPool`;
- no request has paid out more than it collected;
- a settled request's reward budget and leftover add up to exactly its bonus pool;
- no base fee without a delivered report, none on a failed request;
- phases never move backwards; terms never change.

`test_Driver_ReachesSettlementAndPayouts` shows the handler really reaches settlement and payouts.

## Cross-language vectors

`scripts/local/fixtures.sh` writes `zk/fixtures/` (requests with fixed salts, mock artifacts,
`vectors.json`). Rust asserts its results equal `vectors.json`; Solidity recomputes every value
from the request files and asserts the same. Run the script after changing the demo contracts,
the compiler settings or the guest (which changes the vkey):

```bash
scripts/local/fixtures.sh && (cd zk && cargo test --release) && (cd contracts && forge test)
```

Two tests tell you when fixtures are stale: `vkey_matches_the_fixtures_and_the_solidity_constants`
and `test_Replay_RequestCarriesTheCurrentSetupBytecode`.

## End-to-end

`scripts/local/demo.sh` is itself a test: it asserts the expected reverts (submission before the
disclosure date, a duplicate finding, a reward withdrawn twice) and that both requests end in
`Settled`. Expected last lines on a fresh environment:

```
==> rewards paid to the claimant: 550.00 mUSDC (critical 400 + high 150)
==> request 1 leftover refund to donorA: 52.50 mUSDC
==> request 1 leftover refund to donorB: 30.00 mUSDC
==> request 1 leftover refund to sponsor: 67.50 mUSDC
==> request 2 (clean audit) refund to donorA: 0.420000000000000000 ETH
==> request 2 (clean audit) refund to donorB: 0.280000000000000000 ETH
==> done: both requests settled. Disclosed findings on request 1: 2, on request 2: 0
```
