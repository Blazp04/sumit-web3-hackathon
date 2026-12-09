// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AuditEscrow} from "../src/AuditEscrow.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {EscrowTestBase} from "./utils/EscrowTestBase.sol";

/// @dev A treasury that cannot be paid: no `receive`, no `fallback`.
contract UnpayableTreasury {}

/// @notice Regression tests for the issues found in the independent review of the escrow.
///         Each test states the scenario that used to go wrong. Mock verifier.
contract AuditEscrowHardeningTest is EscrowTestBase {
    bytes32[] internal leaves;

    function setUp() public override {
        super.setUp();
        leaves = _standardLeaves(5);
    }

    // ------------------------------------------------------------------ late acknowledgement

    /// A controller who acknowledges at the last moment used to push `disclosureAt` to the lock
    /// deadline, leaving no moment at which a finding could be submitted.
    function test_LateAcknowledge_CountsFromTheDeadlineSoFindingsStillFit() public {
        uint256 id = _toAuditing(address(usdc));
        _deliver(id, _root(leaves));
        AuditEscrow.Terms memory t = escrow.getTerms(id);
        uint64 ackDeadline = escrow.getRequest(id).ackDeadline;

        // As late as the old attack needed: one embargo before the lock.
        vm.warp(uint256(t.lockDeadline) - t.disclosureDelay);
        vm.prank(controller);
        escrow.acknowledge(id);

        uint64 disclosureAt = escrow.getRequest(id).disclosureAt;
        assertEq(disclosureAt, ackDeadline + t.disclosureDelay, "embargo counts from the ack deadline");
        assertLe(uint256(disclosureAt) + t.challengeWindow, t.lockDeadline, "the reserved window survives");

        // The finding is submitted, finalized and paid as usual.
        _submitStandard(id, leaves, 0);
        _passChallengeWindow(id);
        _finalize(id, 0);
        vm.warp(t.lockDeadline);
        escrow.settle(id);
        escrow.withdrawReward(id, _commitment(0));
        assertEq(usdc.balanceOf(claimant), 400 * USDC);
    }

    function testFuzz_Acknowledge_NeverMovesDisclosurePastTheReservedWindow(uint256 delay) public {
        uint256 id = _toAuditing(address(usdc));
        _deliver(id, _root(leaves));
        AuditEscrow.Terms memory t = escrow.getTerms(id);
        uint64 ackDeadline = escrow.getRequest(id).ackDeadline;

        vm.warp(block.timestamp + bound(delay, 0, 400 days));
        vm.prank(controller);
        escrow.acknowledge(id);
        uint64 disclosureAt = escrow.getRequest(id).disclosureAt;
        assertLe(disclosureAt, ackDeadline + t.disclosureDelay);
        assertLe(uint256(disclosureAt) + t.challengeWindow, t.lockDeadline);
    }

    /// A silent controller needs no transaction from anybody: the window lapsing is enough for
    /// findings to be submitted on the disclosure date.
    function test_SilentController_NoExtraTransactionNeededToMoveOn() public {
        uint256 id = _toAuditing(address(usdc));
        _deliver(id, _root(leaves));
        AuditEscrow.Terms memory t = escrow.getTerms(id);
        uint64 ackDeadline = escrow.getRequest(id).ackDeadline;

        vm.warp(ackDeadline + t.disclosureDelay);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Delivered), "nobody has transacted yet");
        _submitStandard(id, leaves, 0);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Disclosed));
        assertEq(escrow.getRequest(id).disclosureAt, ackDeadline + t.disclosureDelay);
    }

    // ------------------------------------------------------------------ treasury cannot block anyone

    /// The base fee used to be pushed to the treasury inside `settle` and inside the timeout path
    /// of `releaseBaseFee`. A treasury that could not receive it froze the whole request.
    function test_UnpayableTreasury_OnlyDelaysItsOwnFee() public {
        AuditEscrow other = new AuditEscrow(verifier, VKEY, operator, address(new UnpayableTreasury()), arbiter);
        vm.prank(requester);
        uint256 id = other.createRequest(_terms(address(0)), "");
        vm.prank(operator);
        other.setController(id, controller);
        vm.prank(controller);
        other.registerPact(id, SETUP_HASH, TARGET_CODE_HASH, _specs());
        vm.prank(donorA);
        other.donate{value: 6 ether}(id, 6 ether);
        vm.prank(donorB);
        other.donate{value: 4 ether}(id, 4 ether);
        vm.startPrank(operator);
        other.startAudit(id, claimant);
        other.commitReport(id, _reportCommitment(), _root(leaves), keccak256("run"));
        vm.stopPrank();

        // The controller is silent and the treasury rejects payment.
        AuditEscrow.Terms memory t = other.getTerms(id);
        vm.warp(other.getRequest(id).ackDeadline + t.disclosureDelay);
        vm.expectRevert(AuditEscrow.TransferFailed.selector);
        other.releaseBaseFee(id);

        // Everything else still works, for everybody.
        ProofTypes.PublicValues memory pv = _pv(id, _commitment(0), 0);
        pv.escrow = address(other);
        bytes memory publicValues = abi.encode(pv);
        bytes memory proof = verifier.mockProof(VKEY, publicValues);
        other.submitFinding(id, publicValues, proof, _merkleProof(leaves, 0));
        vm.warp(block.timestamp + t.challengeWindow + 1);
        other.finalizeFinding(id, _commitment(0));
        vm.warp(t.lockDeadline);
        vm.prank(stranger);
        other.settle(id);
        assertEq(uint8(other.phaseOf(id)), uint8(AuditEscrow.Phase.Settled));

        other.withdrawReward(id, _commitment(0));
        assertEq(claimant.balance, 4 ether, "critical: 40% of the 10 ETH goal");
        uint256 a = donorA.balance;
        uint256 b = donorB.balance;
        other.claimRefund(id, donorA);
        other.claimRefund(id, donorB);
        assertEq(donorA.balance - a, 1.8 ether);
        assertEq(donorB.balance - b, 1.2 ether);

        // Exactly the unpaid base fee is still held, and it stays claimable.
        assertEq(address(other).balance, 3 ether);
        assertFalse(other.getRequest(id).baseFeePaid);
    }

    function test_BaseFee_CanStillBeReleasedAfterSettlement() public {
        uint256 id = _toDisclosure(address(usdc), _root(leaves));
        _passChallengeWindow(id);
        vm.prank(operator);
        escrow.settle(id);
        assertEq(usdc.balanceOf(treasury), 0);
        vm.prank(stranger);
        escrow.releaseBaseFee(id);
        assertEq(usdc.balanceOf(treasury), 300 * USDC);
        vm.expectRevert(AuditEscrow.BaseFeeAlreadyPaid.selector);
        escrow.releaseBaseFee(id);
    }

    // ------------------------------------------------------------------ matching sponsor slot

    /// Anyone used to be able to take the single sponsor slot with one base unit, locking the
    /// real sponsor out for the life of the request.
    function test_Matching_DustPoolCannotTakeTheSponsorSlot() public {
        uint256 id = _createWithPact(address(usdc));
        usdc.mint(stranger, 10 * USDC);
        vm.startPrank(stranger);
        usdc.approve(address(escrow), type(uint256).max);
        vm.expectRevert(AuditEscrow.NotDesignatedSponsor.selector);
        escrow.openMatching(id, 1, 1);
        vm.stopPrank();

        vm.prank(sponsorAcct);
        escrow.openMatching(id, 300 * USDC, 200 * USDC);
        _donate(id, donorA, 250 * USDC);
        assertEq(escrow.matchedOf(id, donorA), 200 * USDC);
    }

    /// A sponsor used to be able to advertise a cap and then cut it with a one-unit top-up.
    function test_Matching_SponsorCannotCutTheAdvertisedCap() public {
        uint256 id = _createWithPact(address(usdc));
        vm.startPrank(sponsorAcct);
        escrow.openMatching(id, 300 * USDC, 100 * USDC);
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.InvalidTerms.selector, "perAddressCap"));
        escrow.openMatching(id, USDC, 1);
        vm.stopPrank();
        _donate(id, donorA, 100 * USDC);
        assertEq(escrow.matchedOf(id, donorA), 100 * USDC);
    }

    // ------------------------------------------------------------------ report location

    /// The first caller of `revealReport` used to choose the URI recorded in the only event.
    function test_Reveal_FrontRunnerCannotAttachALink() public {
        uint256 id = _toDisclosure(address(usdc), _root(leaves));
        // Someone copies the preimage from the pending transaction and sends it first.
        vm.prank(stranger);
        _reveal(id);
        // The report is identified by its hash alone; only the operator can point at a location.
        vm.expectRevert(AuditEscrow.NotOperator.selector);
        vm.prank(stranger);
        escrow.publishReportURI(id, "https://example.invalid/phish");
        vm.prank(operator);
        escrow.publishReportURI(id, "ipfs://report");
    }

    // ------------------------------------------------------------------ one scenario, one reward

    /// One scenario that breaks two registered invariants is one root cause. It is paid once,
    /// for the invariant it is submitted against first.
    function test_OneScenarioAgainstTwoInvariants_IsPaidOnce() public {
        bytes32[] memory commitments = new bytes32[](2);
        uint32[] memory ids = new uint32[](2);
        commitments[0] = _commitment(7);
        commitments[1] = _commitment(7); // same salted scenario
        ids[0] = 0; // critical
        ids[1] = 1; // high
        bytes32[] memory tree = _leaves(commitments, ids);
        uint256 id = _toDisclosure(address(usdc), _root(tree));

        _submitAs(relayer, id, _pv(id, _commitment(7), 0), _merkleProof(tree, 0));
        bytes memory publicValues = abi.encode(_pv(id, _commitment(7), 1));
        bytes memory proof = verifier.mockProof(VKEY, publicValues);
        bytes32[] memory path = _merkleProof(tree, 1);
        vm.expectRevert(AuditEscrow.CommitmentAlreadyUsed.selector);
        escrow.submitFinding(id, publicValues, proof, path);

        assertEq(escrow.findingCount(id), 1);
        assertEq(escrow.getFinding(id, _commitment(7)).tier, 4);
    }

    // ------------------------------------------------------------------ bounded terms

    /// With an absurd goal the sum of nominal rewards used to overflow and leave a finding
    /// pending forever, which blocked settlement.
    function test_Goal_IsBoundedSoRewardSumsCannotOverflow() public {
        AuditEscrow.Terms memory t = _terms(address(usdc));
        t.goal = uint128(type(uint120).max) + 1;
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.InvalidTerms.selector, "goal"));
        vm.prank(requester);
        escrow.createRequest(t, "");

        // At the largest allowed goal, five findings at 100% each still finalize and settle.
        uint128 goal = type(uint120).max;
        t = _terms(address(usdc));
        t.goal = goal;
        t.baseFeeBps = 0;
        t.tierBps = [uint16(10_000), 10_000, 10_000, 10_000, 10_000];
        uint256 id = _create(t);
        _registerPact(id, _specs());
        usdc.mint(donorA, goal);
        _donate(id, donorA, goal);
        vm.prank(operator);
        escrow.startAudit(id, claimant);
        _deliver(id, _root(leaves));
        vm.prank(controller);
        escrow.acknowledge(id);
        vm.warp(escrow.getRequest(id).disclosureAt);
        for (uint256 i = 0; i < 5; ++i) {
            _submitStandard(id, leaves, i);
        }
        _passChallengeWindow(id);
        for (uint256 i = 0; i < 5; ++i) {
            _finalize(id, i);
        }
        vm.prank(operator);
        escrow.settle(id);
        AuditEscrow.Request memory r = escrow.getRequest(id);
        assertEq(r.totalNominal, uint256(goal) * 5);
        assertEq(r.rewardBudget, goal);
        assertEq(r.pendingFindings, 0);
    }

    function test_LockDeadline_IsBounded() public {
        AuditEscrow.Terms memory t = _terms(address(usdc));
        t.lockDeadline = uint64(block.timestamp + escrow.MAX_REQUEST_DURATION() + 1);
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.InvalidTerms.selector, "lockDeadline"));
        vm.prank(requester);
        escrow.createRequest(t, "");
        t.lockDeadline = uint64(block.timestamp + escrow.MAX_REQUEST_DURATION());
        vm.prank(requester);
        escrow.createRequest(t, "");
    }

    // ------------------------------------------------------------------ early settlement

    /// The operator used to be able to settle in the very second submissions opened.
    function test_OperatorCannotSettleBeforeFindingsHadTheirWindow() public {
        uint256 id = _toDisclosure(address(usdc), _root(leaves));
        vm.expectRevert(AuditEscrow.SettlementNotAllowed.selector);
        vm.prank(operator);
        escrow.settle(id);

        // So a finding always has time to land.
        _submitStandard(id, leaves, 0);
        vm.warp(uint256(escrow.getRequest(id).disclosureAt) + escrow.getTerms(id).challengeWindow - 1);
        vm.expectRevert(AuditEscrow.SettlementNotAllowed.selector);
        vm.prank(operator);
        escrow.settle(id);

        _passChallengeWindow(id);
        _finalize(id, 0);
        vm.prank(operator);
        escrow.settle(id);
        assertEq(escrow.rewardOf(id, _commitment(0)), 400 * USDC);
    }

    // ------------------------------------------------------------------ pact bound to the target

    /// When the declared target is a contract on this chain, the pact must name its bytecode.
    function test_RegisterPact_MustNameTheDeclaredTargetsBytecode() public {
        AuditEscrow.Terms memory t = _terms(address(usdc));
        t.target = address(usdc); // any deployed contract will do
        uint256 id = _create(t);
        vm.prank(operator);
        escrow.setController(id, controller);

        vm.startPrank(controller);
        vm.expectRevert(AuditEscrow.TargetCodeMismatch.selector);
        escrow.registerPact(id, SETUP_HASH, keccak256("some other bytecode"), _specs());
        escrow.registerPact(id, SETUP_HASH, address(usdc).codehash, _specs());
        vm.stopPrank();
        assertEq(escrow.getRequest(id).targetCodeHash, address(usdc).codehash);

        // A target on another chain cannot be checked here and is not.
        t.targetChainId = 8453;
        uint256 remote = _create(t);
        vm.prank(operator);
        escrow.setController(remote, controller);
        vm.prank(controller);
        escrow.registerPact(remote, SETUP_HASH, keccak256("bytecode on the other chain"), _specs());
    }
}
