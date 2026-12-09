// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AuditEscrow} from "../src/AuditEscrow.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {LocalMockVerifier} from "../src/verifiers/LocalMockVerifier.sol";
import {EscrowTestBase} from "./utils/EscrowTestBase.sol";

/// @notice Disclosure rules, finding submission, challenge period, settlement and payouts.
/// @dev MOCK verifier: these tests check the escrow's own rules, not cryptography.
contract AuditEscrowFindingsTest is EscrowTestBase {
    bytes32[] internal leaves;
    uint256 internal id;

    function setUp() public override {
        super.setUp();
        leaves = _standardLeaves(5);
        id = _toDisclosure(address(usdc), _root(leaves));
    }

    function _key(uint256 index) private pure returns (bytes32) {
        return _commitment(index);
    }

    // ------------------------------------------------------------------ disclosure restrictions

    function test_Disclosure_NothingBeforeTheDisclosureDate() public {
        uint256 early = _toAcknowledged(address(usdc), _root(leaves));
        uint64 disclosureAt = escrow.getRequest(early).disclosureAt;
        vm.warp(disclosureAt - 1);

        ProofTypes.PublicValues memory pv = _pv(early, _commitment(100), 0);
        bytes memory publicValues = abi.encode(pv);
        bytes memory proof = verifier.mockProof(VKEY, publicValues);
        vm.expectRevert(AuditEscrow.DisclosureNotReached.selector);
        escrow.submitFinding(early, publicValues, proof, new bytes32[](0));

        vm.expectRevert(AuditEscrow.DisclosureNotReached.selector);
        _reveal(early);

        // Not even the operator can settle (and so reveal "clean vs not clean") early.
        vm.expectRevert(AuditEscrow.SettlementNotAllowed.selector);
        vm.prank(operator);
        escrow.settle(early);

        assertEq(escrow.findingCount(early), 0);
        assertEq(escrow.findingsOfRequest(early).length, 0);
    }

    function test_Disclosure_NotBeforeAcknowledgement() public {
        uint256 delivered = _toAuditing(address(usdc));
        _deliver(delivered, _root(leaves));
        vm.warp(block.timestamp + 3 days);
        bytes memory publicValues = abi.encode(_pv(delivered, _commitment(0), 0));
        bytes memory proof = verifier.mockProof(VKEY, publicValues);
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.WrongPhase.selector, AuditEscrow.Phase.Delivered));
        escrow.submitFinding(delivered, publicValues, proof, _merkleProof(leaves, 0));
    }

    function test_Registry_ReturnsOnlyDisclosedFindings() public {
        assertEq(escrow.findingsOf(target).length, 0);
        _submitStandard(id, leaves, 1);

        AuditEscrow.DisclosedFinding[] memory byTarget = escrow.findingsOf(target);
        assertEq(byTarget.length, 1);
        assertEq(byTarget[0].requestId, id);
        assertEq(byTarget[0].key, _key(1));
        assertEq(byTarget[0].finding.invariantId, 1);
        assertEq(byTarget[0].finding.tier, 3);
        assertEq(byTarget[0].finding.claimant, claimant);
        // The four committed-but-unsubmitted findings stay invisible.
        assertEq(escrow.findingCount(id), 1);
        assertEq(uint8(escrow.getFinding(id, _key(0)).status), uint8(AuditEscrow.FindingStatus.None));
    }

    function test_RevealReport_AnyoneWithThePreimageOnce() public {
        vm.expectRevert(AuditEscrow.ReportMismatch.selector);
        escrow.revealReport(id, keccak256("other"), keccak256("technical"), keccak256("report-salt"));

        vm.expectEmit(true, false, false, true);
        emit AuditEscrow.ReportRevealed(id, keccak256("summary"), keccak256("technical"));
        vm.prank(stranger);
        _reveal(id);
        assertTrue(escrow.getRequest(id).reportRevealed);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Disclosed));

        vm.expectRevert(AuditEscrow.ReportAlreadyRevealed.selector);
        _reveal(id);
    }

    function test_ReportLocation_ComesOnlyFromTheOperatorAfterTheReveal() public {
        // The reveal itself carries no link, so whoever sends it first cannot attach one.
        vm.expectRevert(AuditEscrow.ReportNotRevealed.selector);
        vm.prank(operator);
        escrow.publishReportURI(id, "ipfs://report");

        vm.prank(stranger);
        _reveal(id);
        vm.expectRevert(AuditEscrow.NotOperator.selector);
        vm.prank(stranger);
        escrow.publishReportURI(id, "https://example.invalid/not-the-report");

        vm.expectEmit(true, false, false, true);
        emit AuditEscrow.ReportURIPublished(id, "ipfs://report");
        vm.prank(operator);
        escrow.publishReportURI(id, "ipfs://report");
    }

    // ------------------------------------------------------------------ submission: accepted

    function test_SubmitFinding_RegistersOnceWithTierFromPact() public {
        uint64 challengeEnd = uint64(block.timestamp + 3 days);
        vm.expectEmit(true, false, false, false);
        emit AuditEscrow.DisclosureOpened(id);
        vm.expectEmit(true, true, true, true);
        emit AuditEscrow.FindingSubmitted(id, _key(0), 0, 4, claimant, challengeEnd);
        _submitStandard(id, leaves, 0);

        AuditEscrow.Finding memory f = escrow.getFinding(id, _key(0));
        assertEq(uint8(f.status), uint8(AuditEscrow.FindingStatus.Pending));
        assertEq(f.tier, 4, "critical: read from the pact, not from the proof");
        assertEq(f.claimant, claimant);
        assertEq(f.challengeEnd, challengeEnd);
        assertEq(f.nominal, 0);
        assertFalse(f.paid);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Disclosed));
        assertEq(escrow.getRequest(id).pendingFindings, 1);
        assertTrue(escrow.commitmentUsed(_key(0)));
        assertTrue(escrow.invariantClaimed(id, 0));
    }

    function test_SubmitFinding_RelayerCannotRedirectTheReward() public {
        // Submitted by a stranger; the recipient is still the claimant committed in the proof.
        _submitAs(stranger, id, _pv(id, _commitment(0), 0), _merkleProof(leaves, 0));
        assertEq(escrow.getFinding(id, _key(0)).claimant, claimant);

        _passChallengeWindow(id);
        _finalize(id, 0);
        vm.prank(operator);
        escrow.settle(id);
        vm.prank(stranger);
        escrow.withdrawReward(id, _key(0));
        assertEq(usdc.balanceOf(claimant), 400 * USDC);
        assertEq(usdc.balanceOf(stranger), 0);
    }

    // ------------------------------------------------------------------ submission: rejected

    function _expectSubmitRevert(ProofTypes.PublicValues memory pv, bytes32[] memory merkleProof, bytes4 selector)
        private
    {
        bytes memory publicValues = abi.encode(pv);
        bytes memory proof = verifier.mockProof(VKEY, publicValues);
        vm.expectRevert(selector);
        escrow.submitFinding(id, publicValues, proof, merkleProof);
    }

    function test_SubmitFinding_RejectsWrongChainId() public {
        ProofTypes.PublicValues memory pv = _pv(id, _commitment(0), 0);
        pv.chainId = 8453;
        _expectSubmitRevert(pv, _merkleProof(leaves, 0), AuditEscrow.WrongChain.selector);
    }

    function test_SubmitFinding_RejectsWrongEscrow() public {
        ProofTypes.PublicValues memory pv = _pv(id, _commitment(0), 0);
        pv.escrow = address(0xE5C);
        _expectSubmitRevert(pv, _merkleProof(leaves, 0), AuditEscrow.WrongEscrow.selector);
    }

    function test_SubmitFinding_RejectsWrongRequestId() public {
        ProofTypes.PublicValues memory pv = _pv(id, _commitment(0), 0);
        pv.requestId = id + 1;
        _expectSubmitRevert(pv, _merkleProof(leaves, 0), AuditEscrow.WrongRequest.selector);
    }

    function test_SubmitFinding_RejectsWrongTargetCodeHash() public {
        ProofTypes.PublicValues memory pv = _pv(id, _commitment(0), 0);
        pv.targetCodeHash = keccak256("patched bytecode");
        _expectSubmitRevert(pv, _merkleProof(leaves, 0), AuditEscrow.WrongTargetCodeHash.selector);
    }

    function test_SubmitFinding_RejectsWrongSetupHash() public {
        ProofTypes.PublicValues memory pv = _pv(id, _commitment(0), 0);
        pv.setupHash = keccak256("a friendlier setup");
        _expectSubmitRevert(pv, _merkleProof(leaves, 0), AuditEscrow.WrongSetupHash.selector);
    }

    function test_SubmitFinding_RejectsWrongInvariantsHash() public {
        // Same selectors, but every invariant promoted to critical: a different hash.
        ProofTypes.InvariantSpec[] memory inflated = _specs();
        for (uint256 i = 0; i < inflated.length; ++i) {
            inflated[i].tier = 4;
        }
        ProofTypes.PublicValues memory pv = _pv(id, _commitment(3), 3);
        pv.invariantsHash = ProofTypes.invariantsHash(inflated);
        _expectSubmitRevert(pv, _merkleProof(leaves, 3), AuditEscrow.WrongInvariantsHash.selector);
    }

    function test_SubmitFinding_RejectsUnknownInvariant() public {
        _expectSubmitRevert(_pv(id, _commitment(0), 5), _merkleProof(leaves, 0), AuditEscrow.UnknownInvariant.selector);
    }

    function test_SubmitFinding_RejectsWrongClaimant() public {
        ProofTypes.PublicValues memory pv = _pv(id, _commitment(0), 0);
        pv.claimant = stranger;
        // Even with a seal that matches the altered values (a mock seal is forgeable by design),
        // the escrow only pays the claimant fixed when the audit started.
        _expectSubmitRevert(pv, _merkleProof(leaves, 0), AuditEscrow.WrongClaimant.selector);
    }

    function test_SubmitFinding_RejectsInvalidProof() public {
        bytes memory publicValues = abi.encode(_pv(id, _commitment(0), 0));
        bytes32[] memory path = _merkleProof(leaves, 0);

        // Not a mock seal at all.
        vm.expectRevert(LocalMockVerifier.NotAMockProof.selector);
        escrow.submitFinding(id, publicValues, hex"", path);
        vm.expectRevert(LocalMockVerifier.NotAMockProof.selector);
        escrow.submitFinding(id, publicValues, abi.encodePacked(bytes4(0x4388a21c), new bytes(352)), path);

        // A seal made for other public values.
        bytes memory other = verifier.mockProof(VKEY, abi.encode(_pv(id, _commitment(1), 1)));
        vm.expectRevert(LocalMockVerifier.MockProofMismatch.selector);
        escrow.submitFinding(id, publicValues, other, path);

        // A seal made for another program.
        bytes memory otherProgram = verifier.mockProof(keccak256("another program"), publicValues);
        vm.expectRevert(LocalMockVerifier.MockProofMismatch.selector);
        escrow.submitFinding(id, publicValues, otherProgram, path);

        // Public values altered after sealing.
        bytes memory seal = verifier.mockProof(VKEY, publicValues);
        ProofTypes.PublicValues memory altered = _pv(id, _commitment(0), 0);
        altered.exploitCommitment = _commitment(1);
        vm.expectRevert(LocalMockVerifier.MockProofMismatch.selector);
        escrow.submitFinding(id, abi.encode(altered), seal, path);
    }

    function test_SubmitFinding_RejectsMalformedPublicValues() public {
        bytes memory publicValues = abi.encode(_pv(id, _commitment(0), 0));
        bytes32[] memory path = _merkleProof(leaves, 0);

        // Proofs are computed first: `vm.expectRevert` applies to the very next call.
        bytes memory tooLong = bytes.concat(publicValues, bytes32(0));
        bytes memory proof = verifier.mockProof(VKEY, tooLong);
        vm.expectRevert(abi.encodeWithSelector(ProofTypes.InvalidPublicValuesLength.selector, 320));
        escrow.submitFinding(id, tooLong, proof, path);

        bytes memory tooShort = new bytes(287);
        proof = verifier.mockProof(VKEY, tooShort);
        vm.expectRevert(abi.encodeWithSelector(ProofTypes.InvalidPublicValuesLength.selector, 287));
        escrow.submitFinding(id, tooShort, proof, path);

        // Dirty upper bytes in the escrow address word: not a canonical encoding.
        bytes memory dirty = bytes.concat(publicValues);
        dirty[32] = 0xff;
        proof = verifier.mockProof(VKEY, dirty);
        vm.expectRevert();
        escrow.submitFinding(id, dirty, proof, path);

        // Dirty upper bytes in the uint32 invariant id word.
        dirty = bytes.concat(publicValues);
        dirty[6 * 32] = 0x01;
        proof = verifier.mockProof(VKEY, dirty);
        vm.expectRevert();
        escrow.submitFinding(id, dirty, proof, path);
    }

    function test_SubmitFinding_RejectsFindingsThatWereNotCommitted() public {
        // A commitment that is not in the tree.
        _expectSubmitRevert(_pv(id, _commitment(99), 0), _merkleProof(leaves, 0), AuditEscrow.NotInFindingsTree.selector);
        // A committed finding claimed against a better-paid invariant: the leaf binds the id.
        _expectSubmitRevert(_pv(id, _commitment(3), 0), _merkleProof(leaves, 3), AuditEscrow.NotInFindingsTree.selector);
        // The right finding with the wrong path.
        _expectSubmitRevert(_pv(id, _commitment(0), 0), _merkleProof(leaves, 1), AuditEscrow.NotInFindingsTree.selector);
        // A padding leaf is not a finding.
        _expectSubmitRevert(_pv(id, leaves[7], 0), _merkleProof(leaves, 7), AuditEscrow.NotInFindingsTree.selector);
    }

    function test_SubmitFinding_RejectsDuplicates() public {
        _submitStandard(id, leaves, 0);
        _expectSubmitRevert(_pv(id, _commitment(0), 0), _merkleProof(leaves, 0), AuditEscrow.CommitmentAlreadyUsed.selector);
    }

    function test_SubmitFinding_OneRewardPerInvariant() public {
        // Two different scenarios committed against the same invariant are one finding.
        bytes32[] memory commitments = new bytes32[](2);
        uint32[] memory ids = new uint32[](2);
        commitments[0] = _commitment(10);
        commitments[1] = _commitment(11);
        bytes32[] memory twins = _leaves(commitments, ids);
        uint256 other = _toDisclosure(address(usdc), _root(twins));

        _submitAs(relayer, other, _pv(other, _commitment(10), 0), _merkleProof(twins, 0));
        bytes memory publicValues = abi.encode(_pv(other, _commitment(11), 0));
        bytes memory proof = verifier.mockProof(VKEY, publicValues);
        vm.expectRevert(AuditEscrow.InvariantAlreadyClaimed.selector);
        escrow.submitFinding(other, publicValues, proof, _merkleProof(twins, 1));
    }

    function test_SubmitFinding_CommitmentCannotBeReusedInAnotherRequest() public {
        _submitStandard(id, leaves, 0);
        // A second request that committed the very same finding.
        uint256 other = _toDisclosure(address(usdc), _root(leaves));
        bytes memory publicValues = abi.encode(_pv(other, _commitment(0), 0));
        bytes memory proof = verifier.mockProof(VKEY, publicValues);
        vm.expectRevert(AuditEscrow.CommitmentAlreadyUsed.selector);
        escrow.submitFinding(other, publicValues, proof, _merkleProof(leaves, 0));
    }

    function test_SubmitFinding_ClosedAtLockDeadline() public {
        vm.warp(escrow.getTerms(id).lockDeadline);
        _expectSubmitRevert(_pv(id, _commitment(0), 0), _merkleProof(leaves, 0), AuditEscrow.SubmissionsClosed.selector);
    }

    // ------------------------------------------------------------------ challenge period

    function test_Challenge_ArbiterRejectsWithinWindow() public {
        _submitStandard(id, leaves, 0);

        vm.expectRevert(AuditEscrow.NotArbiter.selector);
        vm.prank(operator);
        escrow.adjudicate(id, _key(0), 0, true);

        vm.expectEmit(true, true, false, true);
        emit AuditEscrow.FindingAdjusted(id, _key(0), 4, true);
        vm.prank(arbiter);
        escrow.adjudicate(id, _key(0), 0, true);
        assertEq(uint8(escrow.getFinding(id, _key(0)).status), uint8(AuditEscrow.FindingStatus.Rejected));
        assertEq(escrow.getRequest(id).pendingFindings, 0);

        // A rejected finding can be neither finalized nor resubmitted.
        _passChallengeWindow(id);
        vm.expectRevert(AuditEscrow.FindingNotPending.selector);
        _finalize(id, 0);
        _expectSubmitRevert(_pv(id, _commitment(0), 0), _merkleProof(leaves, 0), AuditEscrow.CommitmentAlreadyUsed.selector);

        vm.prank(operator);
        escrow.settle(id);
        vm.expectRevert(AuditEscrow.FindingNotFinalized.selector);
        escrow.withdrawReward(id, _key(0));
    }

    function test_Challenge_ArbiterCanOnlyLowerATier() public {
        _submitStandard(id, leaves, 1); // high
        vm.startPrank(arbiter);
        vm.expectRevert(AuditEscrow.TierNotLower.selector);
        escrow.adjudicate(id, _key(1), 4, false);
        vm.expectRevert(AuditEscrow.TierNotLower.selector);
        escrow.adjudicate(id, _key(1), 3, false);
        escrow.adjudicate(id, _key(1), 2, false);
        vm.stopPrank();
        assertEq(escrow.getFinding(id, _key(1)).tier, 2);

        _passChallengeWindow(id);
        _finalize(id, 1);
        assertEq(escrow.getFinding(id, _key(1)).nominal, 50 * USDC, "medium: 5% of the goal");
    }

    function test_Challenge_WindowBoundaries() public {
        _submitStandard(id, leaves, 0);
        uint64 challengeEnd = escrow.getFinding(id, _key(0)).challengeEnd;

        vm.warp(challengeEnd);
        vm.expectRevert(AuditEscrow.ChallengeWindowOpen.selector);
        _finalize(id, 0);

        vm.warp(challengeEnd + 1);
        vm.expectRevert(AuditEscrow.ChallengeWindowClosed.selector);
        vm.prank(arbiter);
        escrow.adjudicate(id, _key(0), 0, true);

        vm.expectEmit(true, true, true, true);
        emit AuditEscrow.FindingFinalized(id, _key(0), claimant, 400 * USDC);
        vm.prank(stranger);
        _finalize(id, 0);
        assertEq(uint8(escrow.getFinding(id, _key(0)).status), uint8(AuditEscrow.FindingStatus.Finalized));

        vm.expectRevert(AuditEscrow.FindingNotPending.selector);
        _finalize(id, 0);
        vm.expectRevert(AuditEscrow.FindingNotPending.selector);
        escrow.finalizeFinding(id, _key(4)); // never submitted
    }

    // ------------------------------------------------------------------ settlement and rewards

    function test_Settle_PaysTierRewardsAndProRataLeftover() public {
        for (uint256 i = 0; i < 5; ++i) {
            _submitStandard(id, leaves, i);
        }
        // The operator cannot settle while findings can still arrive and be challenged.
        vm.expectRevert(AuditEscrow.SettlementNotAllowed.selector);
        vm.prank(operator);
        escrow.settle(id);

        // Once that window is over, settlement still waits for every pending finding.
        _passChallengeWindow(id);
        vm.expectRevert(AuditEscrow.FindingsPending.selector);
        vm.prank(operator);
        escrow.settle(id);

        for (uint256 i = 0; i < 5; ++i) {
            _finalize(id, i);
        }
        // critical 400 + high 150 + medium 50 + low 10 + informational 0 = 610 of a 700 pool.
        assertEq(escrow.getRequest(id).totalNominal, 610 * USDC);

        vm.expectRevert(AuditEscrow.NotSettled.selector);
        escrow.withdrawReward(id, _key(0));
        vm.expectRevert(AuditEscrow.SettlementNotAllowed.selector);
        vm.prank(stranger);
        escrow.settle(id);

        vm.expectEmit(true, false, false, true);
        emit AuditEscrow.Settled(id, 610 * USDC, 90 * USDC);
        vm.prank(operator);
        escrow.settle(id);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Settled));
        // Settlement moves no money; the base fee is pulled like every other payout.
        assertEq(usdc.balanceOf(treasury), 0);
        escrow.releaseBaseFee(id);
        assertEq(usdc.balanceOf(treasury), 300 * USDC);

        uint256[5] memory expected = [400 * USDC, 150 * USDC, 50 * USDC, 10 * USDC, uint256(0)];
        for (uint256 i = 0; i < 5; ++i) {
            assertEq(escrow.rewardOf(id, _key(i)), expected[i]);
            uint256 before = usdc.balanceOf(claimant);
            escrow.withdrawReward(id, _key(i));
            assertEq(usdc.balanceOf(claimant) - before, expected[i]);
        }
        assertEq(usdc.balanceOf(claimant), 610 * USDC);

        vm.expectRevert(AuditEscrow.RewardAlreadyPaid.selector);
        escrow.withdrawReward(id, _key(0));

        // Leftover 90 goes back pro rata: donorA gave 60%, donorB 40%.
        assertEq(escrow.refundOf(id, donorA), 54 * USDC);
        uint256 a = usdc.balanceOf(donorA);
        uint256 b = usdc.balanceOf(donorB);
        escrow.claimRefund(id, donorA);
        escrow.claimRefund(id, donorB);
        assertEq(usdc.balanceOf(donorA) - a, 54 * USDC);
        assertEq(usdc.balanceOf(donorB) - b, 36 * USDC);
        vm.expectRevert(AuditEscrow.RefundAlreadyClaimed.selector);
        escrow.claimRefund(id, donorA);

        assertEq(usdc.balanceOf(address(escrow)), 0, "everything collected was paid out");
        assertEq(escrow.getRequest(id).paidOut, GOAL);
    }

    function test_Settle_ScalesRewardsWhenTheyExceedTheBonusPool() public {
        // Three critical invariants at 40% of the goal each: 1,200 nominal against a 700 pool.
        ProofTypes.InvariantSpec[] memory specs = new ProofTypes.InvariantSpec[](3);
        bytes32[] memory commitments = new bytes32[](3);
        uint32[] memory ids = new uint32[](3);
        for (uint32 i = 0; i < 3; ++i) {
            specs[i] = ProofTypes.InvariantSpec({selector: bytes4(keccak256(abi.encode("crit", i))), tier: 4});
            commitments[i] = _commitment(200 + i);
            ids[i] = i;
        }
        bytes32[] memory tree = _leaves(commitments, ids);

        uint256 rid = _create(_terms(address(usdc)));
        _registerPact(rid, specs);
        _fund(rid);
        vm.prank(operator);
        escrow.startAudit(rid, claimant);
        _deliver(rid, _root(tree));
        vm.prank(controller);
        escrow.acknowledge(rid);
        vm.warp(escrow.getRequest(rid).disclosureAt);

        for (uint32 i = 0; i < 3; ++i) {
            ProofTypes.PublicValues memory pv = _pv(rid, commitments[i], i);
            pv.invariantsHash = ProofTypes.invariantsHash(specs);
            _submitAs(relayer, rid, pv, _merkleProof(tree, i));
        }
        _passChallengeWindow(rid);
        for (uint32 i = 0; i < 3; ++i) {
            escrow.finalizeFinding(rid, commitments[i]);
        }
        vm.prank(operator);
        escrow.settle(rid);

        AuditEscrow.Request memory r = escrow.getRequest(rid);
        assertEq(r.totalNominal, 1_200 * USDC);
        assertEq(r.rewardBudget, 700 * USDC, "capped at the bonus pool");
        assertEq(r.leftover, 0);

        uint256 paid;
        for (uint32 i = 0; i < 3; ++i) {
            uint256 reward = escrow.rewardOf(rid, commitments[i]);
            assertEq(reward, (400 * USDC * 700) / 1_200, "every reward scaled by the same factor");
            escrow.withdrawReward(rid, commitments[i]);
            paid += reward;
        }
        assertLe(paid, 700 * USDC);
        assertEq(usdc.balanceOf(claimant), paid);
        // Nothing is left for contributors, and the escrow keeps only rounding dust.
        assertEq(escrow.refundOf(rid, donorA), 0);
        escrow.releaseBaseFee(rid);
        // Besides the setUp request's funds, at most rounding dust stays behind.
        assertLt(usdc.balanceOf(address(escrow)) - GOAL, 3);
        assertLe(GOAL - escrow.getRequest(rid).paidOut, 2);
    }

    function test_Settle_CleanAuditReturnsTheWholeBonusPool() public {
        _passChallengeWindow(id);
        vm.prank(operator);
        escrow.settle(id);
        escrow.releaseBaseFee(id);
        AuditEscrow.Request memory r = escrow.getRequest(id);
        assertEq(r.rewardBudget, 0);
        assertEq(r.leftover, 700 * USDC);
        assertEq(escrow.refundOf(id, donorA), 420 * USDC);
        assertEq(escrow.refundOf(id, donorB), 280 * USDC);
        escrow.claimRefund(id, donorA);
        escrow.claimRefund(id, donorB);
        assertEq(usdc.balanceOf(address(escrow)), 0);
        assertEq(usdc.balanceOf(treasury), 300 * USDC);
    }

    function test_Settle_FixBountyPolicySendsLeftoverToController() public {
        AuditEscrow.Terms memory t = _terms(address(usdc));
        t.leftover = AuditEscrow.LeftoverPolicy.FixBounty;
        uint256 rid = _create(t);
        _registerPact(rid, _specs());
        _fund(rid);
        vm.prank(operator);
        escrow.startAudit(rid, claimant);
        _deliver(rid, _root(leaves));
        vm.prank(controller);
        escrow.acknowledge(rid);

        vm.expectRevert(AuditEscrow.NotSettled.selector);
        escrow.claimLeftover(rid);

        vm.warp(escrow.getRequest(rid).disclosureAt);
        _passChallengeWindow(rid);
        vm.prank(operator);
        escrow.settle(rid);

        vm.expectRevert(AuditEscrow.NoRefund.selector);
        escrow.claimRefund(rid, donorA);
        uint256 before = usdc.balanceOf(controller);
        vm.expectEmit(true, true, false, true);
        emit AuditEscrow.LeftoverClaimed(rid, controller, 700 * USDC);
        vm.prank(stranger);
        escrow.claimLeftover(rid);
        assertEq(usdc.balanceOf(controller) - before, 700 * USDC);
        vm.expectRevert(AuditEscrow.NoRefund.selector);
        escrow.claimLeftover(rid);
    }

    function test_Settle_NativeTokenRequest() public {
        uint256 rid = _toDisclosure(address(0), _root(leaves));
        _submitStandard(rid, leaves, 0);
        _passChallengeWindow(rid);
        escrow.finalizeFinding(rid, _key(0));
        vm.prank(operator);
        escrow.settle(rid);
        escrow.releaseBaseFee(rid);
        // Goal 10 ETH: base fee 3, critical reward 4, leftover 3.
        assertEq(treasury.balance, 3 ether);
        escrow.withdrawReward(rid, _key(0));
        assertEq(claimant.balance, 4 ether);
        uint256 before = donorA.balance;
        escrow.claimRefund(rid, donorA);
        assertEq(donorA.balance - before, 1.8 ether);
        escrow.claimRefund(rid, donorB);
        assertEq(address(escrow).balance, 0);
    }

    // ------------------------------------------------------------------ liveness without the backend

    function test_Liveness_EverythingAfterDeliveryWorksWithoutTheOperator() public {
        // The operator delivers and then disappears. The controller never acknowledges either.
        uint256 rid = _toAuditing(address(usdc));
        _deliver(rid, _root(leaves));

        vm.startPrank(stranger);
        vm.warp(escrow.getRequest(rid).ackDeadline + 1);
        escrow.releaseBaseFee(rid);
        vm.warp(escrow.getRequest(rid).disclosureAt);
        vm.stopPrank();

        _submitAs(stranger, rid, _pv(rid, _commitment(0), 0), _merkleProof(leaves, 0));
        _passChallengeWindow(rid);

        vm.startPrank(stranger);
        escrow.finalizeFinding(rid, _key(0));
        _reveal(rid);

        // Before the lock deadline only the operator may settle; afterwards anyone can.
        vm.expectRevert(AuditEscrow.SettlementNotAllowed.selector);
        escrow.settle(rid);
        vm.warp(escrow.getTerms(rid).lockDeadline);
        escrow.settle(rid);
        escrow.withdrawReward(rid, _key(0));
        escrow.claimRefund(rid, donorA);
        escrow.claimRefund(rid, donorB);
        vm.stopPrank();

        assertEq(usdc.balanceOf(claimant), 400 * USDC);
        assertEq(usdc.balanceOf(treasury), 300 * USDC);
        // Only the untouched request from setUp still holds funds.
        assertEq(usdc.balanceOf(address(escrow)), GOAL);
        assertEq(escrow.getRequest(rid).paidOut, GOAL);
    }

    function test_Liveness_NoDeliveryMeansFullRefundAtLock() public {
        uint256 rid = _toAuditing(address(usdc));
        vm.expectRevert(AuditEscrow.SettlementNotAllowed.selector);
        escrow.settle(rid);

        vm.warp(escrow.getTerms(rid).lockDeadline);
        vm.expectEmit(true, false, false, false);
        emit AuditEscrow.RequestFailed(rid);
        vm.prank(stranger);
        escrow.settle(rid);
        assertEq(uint8(_phase(rid)), uint8(AuditEscrow.Phase.Failed));

        escrow.claimRefund(rid, donorA);
        escrow.claimRefund(rid, donorB);
        assertEq(usdc.balanceOf(address(escrow)), GOAL, "only the setUp request still holds funds");
        assertEq(escrow.getRequest(rid).paidOut, GOAL);
        assertEq(usdc.balanceOf(treasury), 0);
    }

    function test_Settle_PendingFindingAtLockCanStillBeFinalizedFirst() public {
        // Submitted just before the lock: settlement waits for its challenge window, then closes.
        vm.warp(escrow.getTerms(id).lockDeadline - 1);
        _submitStandard(id, leaves, 0);
        vm.warp(escrow.getTerms(id).lockDeadline);
        vm.expectRevert(AuditEscrow.FindingsPending.selector);
        escrow.settle(id);
        _passChallengeWindow(id);
        _finalize(id, 0);
        escrow.settle(id);
        assertEq(escrow.rewardOf(id, _key(0)), 400 * USDC);
    }

    function test_Settle_OnlyOnce() public {
        _passChallengeWindow(id);
        vm.prank(operator);
        escrow.settle(id);
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.WrongPhase.selector, AuditEscrow.Phase.Settled));
        vm.prank(operator);
        escrow.settle(id);
    }
}
