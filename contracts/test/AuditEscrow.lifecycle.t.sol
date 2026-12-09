// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AuditEscrow} from "../src/AuditEscrow.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {EscrowTestBase} from "./utils/EscrowTestBase.sol";

/// @notice Request creation, controller and pact, funding, matching, failure and refunds,
///         delivery, acknowledgement and base fee. Mock verifier throughout.
contract AuditEscrowLifecycleTest is EscrowTestBase {
    // ------------------------------------------------------------------ request creation

    function test_CreateRequest_SnapshotsTerms() public {
        AuditEscrow.Terms memory t = _terms(address(usdc));
        vm.expectEmit(true, true, true, true);
        emit AuditEscrow.RequestCreated(1, requester, target, address(usdc), GOAL, t.repoCommit, "ipfs://meta");
        uint256 id = _create(t);

        assertEq(id, 1);
        assertEq(escrow.requestCount(), 1);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Open));
        AuditEscrow.Terms memory stored = escrow.getTerms(id);
        assertEq(keccak256(abi.encode(stored)), keccak256(abi.encode(t)));
        AuditEscrow.Request memory r = escrow.getRequest(id);
        assertEq(r.requester, requester);
        assertEq(r.controller, address(0));
        assertEq(escrow.requestsOfTarget(target).length, 1);
    }

    function test_CreateRequest_RejectsInvalidTerms() public {
        AuditEscrow.Terms memory t = _terms(address(usdc));

        t.goal = 0;
        _expectInvalid(t, "goal");
        t = _terms(address(usdc));
        t.goal = uint128(type(uint120).max) + 1;
        _expectInvalid(t, "goal");
        t = _terms(address(usdc));
        t.lockDeadline = uint64(block.timestamp + 730 days + 1);
        _expectInvalid(t, "lockDeadline");
        t = _terms(address(usdc));
        t.minDonation = 0;
        _expectInvalid(t, "minDonation");
        t = _terms(address(usdc));
        t.minDonation = t.goal + 1;
        _expectInvalid(t, "minDonation");
        t = _terms(address(usdc));
        t.baseFeeBps = 10_001;
        _expectInvalid(t, "baseFeeBps");
        t = _terms(address(usdc));
        t.fundingDeadline = uint64(block.timestamp);
        _expectInvalid(t, "fundingDeadline");
        t = _terms(address(usdc));
        t.ackWindow = 0;
        _expectInvalid(t, "windows");
        t = _terms(address(usdc));
        t.challengeWindow = 0;
        _expectInvalid(t, "windows");
        t = _terms(address(usdc));
        t.lockDeadline -= 30 days + 1;
        _expectInvalid(t, "lockDeadline");
        t = _terms(address(usdc));
        t.tierBps[4] = 10_001;
        _expectInvalid(t, "tierBps");
        t = _terms(address(usdc));
        t.tierBps[2] = 50; // medium below low
        _expectInvalid(t, "tierBps order");
        t = _terms(address(usdc));
        t.token = makeAddr("not-a-token");
        _expectInvalid(t, "token");
    }

    function _expectInvalid(AuditEscrow.Terms memory t, string memory reason) private {
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.InvalidTerms.selector, reason));
        vm.prank(requester);
        escrow.createRequest(t, "");
    }

    function test_TermsNeverChange_AcrossTheWholeLifecycle() public {
        bytes32[] memory leaves = _standardLeaves(1);
        uint256 id = _toDisclosure(address(usdc), _root(leaves));
        bytes32 before = keccak256(abi.encode(_terms(address(usdc))));
        // `_terms` is time dependent, so compare against the stored snapshot taken at creation.
        before = keccak256(abi.encode(escrow.getTerms(id)));
        _submitStandard(id, leaves, 0);
        _passChallengeWindow(id);
        _finalize(id, 0);
        vm.prank(operator);
        escrow.settle(id);
        assertEq(keccak256(abi.encode(escrow.getTerms(id))), before);
    }

    // ------------------------------------------------------------------ controller and pact

    function test_SetController_OnlyOperator() public {
        uint256 id = _create(_terms(address(usdc)));
        vm.expectRevert(AuditEscrow.NotOperator.selector);
        vm.prank(requester);
        escrow.setController(id, controller);

        vm.expectRevert(AuditEscrow.ZeroAddress.selector);
        vm.prank(operator);
        escrow.setController(id, address(0));

        vm.expectEmit(true, true, false, false);
        emit AuditEscrow.ControllerVerified(id, controller);
        vm.prank(operator);
        escrow.setController(id, controller);
        assertEq(escrow.getRequest(id).controller, controller);
    }

    function test_SetController_FrozenOncePactIsRegistered() public {
        uint256 id = _createWithPact(address(usdc));
        vm.expectRevert(AuditEscrow.ControllerLocked.selector);
        vm.prank(operator);
        escrow.setController(id, stranger);
    }

    function test_RegisterPact_OnlyControllerAndOnlyOnce() public {
        uint256 id = _create(_terms(address(usdc)));
        ProofTypes.InvariantSpec[] memory specs = _specs();

        // No controller yet: nobody can register, not even the operator or the requester.
        address[3] memory callers = [operator, requester, stranger];
        for (uint256 i = 0; i < callers.length; ++i) {
            vm.expectRevert(AuditEscrow.NotController.selector);
            vm.prank(callers[i]);
            escrow.registerPact(id, SETUP_HASH, TARGET_CODE_HASH, specs);
        }

        vm.prank(operator);
        escrow.setController(id, controller);
        vm.expectEmit(true, false, false, true);
        emit AuditEscrow.PactRegistered(id, SETUP_HASH, ProofTypes.invariantsHash(specs), TARGET_CODE_HASH, 5);
        vm.prank(controller);
        escrow.registerPact(id, SETUP_HASH, TARGET_CODE_HASH, specs);

        AuditEscrow.Request memory r = escrow.getRequest(id);
        assertTrue(r.pactRegistered);
        assertEq(r.setupHash, SETUP_HASH);
        assertEq(r.targetCodeHash, TARGET_CODE_HASH);
        assertEq(r.invariantsHash, ProofTypes.invariantsHash(specs));
        assertEq(escrow.invariantTiers(id), hex"0403020100");

        vm.expectRevert(AuditEscrow.PactAlreadyRegistered.selector);
        vm.prank(controller);
        escrow.registerPact(id, SETUP_HASH, TARGET_CODE_HASH, specs);
    }

    function test_RegisterPact_RejectsInvalidPact() public {
        uint256 id = _create(_terms(address(usdc)));
        vm.prank(operator);
        escrow.setController(id, controller);
        ProofTypes.InvariantSpec[] memory specs = _specs();

        vm.startPrank(controller);
        vm.expectRevert(AuditEscrow.InvalidPact.selector);
        escrow.registerPact(id, bytes32(0), TARGET_CODE_HASH, specs);
        vm.expectRevert(AuditEscrow.InvalidPact.selector);
        escrow.registerPact(id, SETUP_HASH, bytes32(0), specs);
        vm.expectRevert(AuditEscrow.InvalidPact.selector);
        escrow.registerPact(id, SETUP_HASH, TARGET_CODE_HASH, new ProofTypes.InvariantSpec[](0));
        vm.expectRevert(AuditEscrow.InvalidPact.selector);
        escrow.registerPact(id, SETUP_HASH, TARGET_CODE_HASH, new ProofTypes.InvariantSpec[](65));
        specs[2].tier = 5;
        vm.expectRevert(AuditEscrow.InvalidPact.selector);
        escrow.registerPact(id, SETUP_HASH, TARGET_CODE_HASH, specs);
        vm.stopPrank();
    }

    function test_RegisterPact_NotAfterTheAuditStarted() public {
        uint256 id = _create(_terms(address(usdc)));
        vm.prank(operator);
        escrow.setController(id, controller);
        _fund(id);
        vm.warp(block.timestamp + 7 days + 14 days + 1);
        escrow.markFailed(id);
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.WrongPhase.selector, AuditEscrow.Phase.Failed));
        vm.prank(controller);
        escrow.registerPact(id, SETUP_HASH, TARGET_CODE_HASH, _specs());
    }

    // ------------------------------------------------------------------ funding

    function test_Donate_Erc20_TracksProgressAndClosesAtGoal() public {
        uint256 id = _createWithPact(address(usdc));
        vm.expectEmit(true, true, false, true);
        emit AuditEscrow.Donated(id, donorA, 600 * USDC, 0);
        _donate(id, donorA, 600 * USDC);

        (uint256 collected, uint256 goal, uint256 bps) = escrow.fundingProgress(id);
        assertEq(collected, 600 * USDC);
        assertEq(goal, GOAL);
        assertEq(bps, 6000);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Open));
        assertEq(usdc.balanceOf(address(escrow)), 600 * USDC);

        vm.expectEmit(true, false, false, true);
        emit AuditEscrow.Funded(id, GOAL, 300 * USDC);
        _donate(id, donorB, 400 * USDC);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Funded));
        assertEq(escrow.getRequest(id).baseFee, 300 * USDC);
        (,, bps) = escrow.fundingProgress(id);
        assertEq(bps, 10_000);

        // Funding is closed once the goal is reached.
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.WrongPhase.selector, AuditEscrow.Phase.Funded));
        vm.prank(donorA);
        escrow.donate(id, USDC);
    }

    function test_Donate_NativeToken() public {
        uint256 id = _createWithPact(address(0));
        _donate(id, donorA, 6 ether);
        assertEq(address(escrow).balance, 6 ether);
        assertEq(escrow.contributionOf(id, donorA), 6 ether);

        // The declared amount must be the value sent.
        vm.expectRevert(AuditEscrow.ValueMismatch.selector);
        vm.prank(donorB);
        escrow.donate{value: 1 ether}(id, 2 ether);

        _donate(id, donorB, 4 ether);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Funded));
    }

    function test_Donate_Erc20RequestRejectsNativeValue() public {
        uint256 id = _createWithPact(address(usdc));
        vm.expectRevert(AuditEscrow.ValueMismatch.selector);
        vm.prank(donorA);
        escrow.donate{value: 1}(id, 10 * USDC);
    }

    function test_Donate_EnforcesMinimum() public {
        uint256 id = _createWithPact(address(usdc));
        vm.expectRevert(AuditEscrow.BelowMinimumDonation.selector);
        vm.prank(donorA);
        escrow.donate(id, USDC - 1);
        _donate(id, donorA, USDC);
        assertEq(escrow.contributionOf(id, donorA), USDC);
    }

    function test_Donate_ClosedAfterFundingDeadline() public {
        uint256 id = _createWithPact(address(usdc));
        vm.warp(escrow.getTerms(id).fundingDeadline + 1);
        vm.expectRevert(AuditEscrow.FundingClosed.selector);
        vm.prank(donorA);
        escrow.donate(id, 10 * USDC);
        vm.expectRevert(AuditEscrow.FundingClosed.selector);
        vm.prank(sponsorAcct);
        escrow.sponsor(id, 10 * USDC);
        vm.expectRevert(AuditEscrow.FundingClosed.selector);
        vm.prank(sponsorAcct);
        escrow.openMatching(id, 10 * USDC, USDC);
    }

    function test_Sponsor_FixedContributionCountsTowardGoalAndIsNotMatched() public {
        uint256 id = _createWithPact(address(usdc));
        vm.prank(sponsorAcct);
        escrow.openMatching(id, 100 * USDC, 100 * USDC);
        vm.expectEmit(true, true, false, true);
        emit AuditEscrow.Sponsored(id, donorA, 200 * USDC);
        vm.prank(donorA);
        escrow.sponsor(id, 200 * USDC);
        assertEq(escrow.getRequest(id).collected, 200 * USDC);
        assertEq(escrow.matchedOf(id, donorA), 0);
        assertEq(escrow.getRequest(id).matchPool, 100 * USDC);
    }

    // ------------------------------------------------------------------ matching

    function test_Matching_OneToOneUpToPerAddressCapAndPool() public {
        uint256 id = _createWithPact(address(usdc));
        vm.expectEmit(true, true, false, true);
        emit AuditEscrow.MatchingOpened(id, sponsorAcct, 250 * USDC, 100 * USDC);
        vm.prank(sponsorAcct);
        escrow.openMatching(id, 250 * USDC, 100 * USDC);

        // 60 donated, 60 matched.
        vm.expectEmit(true, true, false, true);
        emit AuditEscrow.Donated(id, donorA, 60 * USDC, 60 * USDC);
        _donate(id, donorA, 60 * USDC);
        // Another 60: only 40 left under donorA's cap of 100.
        _donate(id, donorA, 60 * USDC);
        assertEq(escrow.matchedOf(id, donorA), 100 * USDC);
        // donorB's 200 is matched up to the cap of 100.
        _donate(id, donorB, 200 * USDC);
        assertEq(escrow.matchedOf(id, donorB), 100 * USDC);
        // The pool has 50 left; a third donor gets what remains.
        usdc.mint(stranger, 500 * USDC);
        vm.startPrank(stranger);
        usdc.approve(address(escrow), type(uint256).max);
        escrow.donate(id, 80 * USDC);
        vm.stopPrank();
        assertEq(escrow.matchedOf(id, stranger), 50 * USDC);

        AuditEscrow.Request memory r = escrow.getRequest(id);
        assertEq(r.matchPool, 0);
        assertEq(r.collected, (60 + 60 + 200 + 80 + 250) * USDC);
        // Matched funds are the sponsor's contribution.
        assertEq(escrow.contributionOf(id, sponsorAcct), 250 * USDC);
        assertEq(usdc.balanceOf(address(escrow)), r.collected);
    }

    function test_Matching_RequesterControllerAndSponsorAreNeverMatched() public {
        uint256 id = _createWithPact(address(usdc));
        vm.prank(sponsorAcct);
        escrow.openMatching(id, 500 * USDC, 500 * USDC);

        address[3] memory excluded = [requester, controller, sponsorAcct];
        for (uint256 i = 0; i < excluded.length; ++i) {
            vm.expectEmit(true, true, false, true);
            emit AuditEscrow.Donated(id, excluded[i], 50 * USDC, 0);
            vm.prank(excluded[i]);
            escrow.donate(id, 50 * USDC);
            assertEq(escrow.matchedOf(id, excluded[i]), 0);
        }
        assertEq(escrow.getRequest(id).matchPool, 500 * USDC);
        assertEq(escrow.getRequest(id).collected, 150 * USDC);
    }

    function test_Matching_AMatchedDonorCannotBecomeController() public {
        uint256 id = _create(_terms(address(usdc)));
        vm.prank(sponsorAcct);
        escrow.openMatching(id, 100 * USDC, 100 * USDC);
        _donate(id, donorA, 10 * USDC);
        vm.expectRevert(AuditEscrow.ControllerReceivedMatching.selector);
        vm.prank(operator);
        escrow.setController(id, donorA);
    }

    function test_Matching_OnlyTheDesignatedSponsorOpensThePool() public {
        uint256 id = _createWithPact(address(usdc));
        // Nobody else can take the single sponsor slot, however small or large their pool.
        address[3] memory others = [donorB, stranger, controller];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(AuditEscrow.NotDesignatedSponsor.selector);
            vm.prank(others[i]);
            escrow.openMatching(id, 100 * USDC, 50 * USDC);
        }
        vm.prank(sponsorAcct);
        escrow.openMatching(id, 100 * USDC, 50 * USDC);
        assertEq(escrow.getRequest(id).matchSponsor, sponsorAcct);
    }

    function test_Matching_DesignationRules() public {
        vm.prank(requester);
        uint256 id = escrow.createRequest(_terms(address(usdc)), "");

        // Without a designation nobody can open matching.
        vm.expectRevert(AuditEscrow.NotDesignatedSponsor.selector);
        vm.prank(sponsorAcct);
        escrow.openMatching(id, 100 * USDC, 50 * USDC);

        vm.expectRevert(AuditEscrow.NotRequesterOrOperator.selector);
        vm.prank(stranger);
        escrow.designateSponsor(id, stranger);
        vm.expectRevert(AuditEscrow.ZeroAddress.selector);
        vm.prank(requester);
        escrow.designateSponsor(id, address(0));

        // The requester or the operator names the sponsor, and can change it before the pool opens.
        vm.expectEmit(true, true, false, false);
        emit AuditEscrow.MatchSponsorDesignated(id, donorB);
        vm.prank(requester);
        escrow.designateSponsor(id, donorB);
        vm.prank(operator);
        escrow.designateSponsor(id, sponsorAcct);

        vm.prank(sponsorAcct);
        escrow.openMatching(id, 100 * USDC, 50 * USDC);
        vm.expectRevert(AuditEscrow.MatchingAlreadyOpen.selector);
        vm.prank(requester);
        escrow.designateSponsor(id, donorB);
    }

    function test_Matching_FirstOpenNeedsARealPoolAndTheCapNeverShrinks() public {
        uint256 id = _createWithPact(address(usdc));
        vm.startPrank(sponsorAcct);
        vm.expectRevert(AuditEscrow.BelowMinimumDonation.selector);
        escrow.openMatching(id, USDC - 1, 50 * USDC);
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.InvalidTerms.selector, "perAddressCap"));
        escrow.openMatching(id, 100 * USDC, 0);

        escrow.openMatching(id, 100 * USDC, 100 * USDC);
        // A top-up cannot quietly cut the cap donors were promised.
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.InvalidTerms.selector, "perAddressCap"));
        escrow.openMatching(id, USDC, 1);
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.InvalidTerms.selector, "perAddressCap"));
        escrow.openMatching(id, USDC, 100 * USDC - 1);
        escrow.openMatching(id, 100 * USDC, 120 * USDC); // raising it is fine
        vm.stopPrank();
        assertEq(escrow.getRequest(id).matchPool, 200 * USDC);
        assertEq(escrow.getRequest(id).matchPerAddressCap, 120 * USDC);

        _donate(id, donorA, 100 * USDC);
        assertEq(escrow.matchedOf(id, donorA), 100 * USDC, "matched in full under the advertised cap");
    }

    function test_Matching_UnusedPoolReturnsToTheSponsor() public {
        uint256 id = _createWithPact(address(usdc));
        vm.prank(sponsorAcct);
        escrow.openMatching(id, 200 * USDC, 80 * USDC);

        // Unused matching stays locked while funding is open.
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.WrongPhase.selector, AuditEscrow.Phase.Open));
        escrow.withdrawUnusedMatch(id);

        _donate(id, donorA, 500 * USDC); // matched 80
        _donate(id, donorB, 500 * USDC); // matched 80, goal reached
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Funded));
        assertEq(escrow.getRequest(id).matchPool, 40 * USDC);

        uint256 before = usdc.balanceOf(sponsorAcct);
        vm.expectEmit(true, true, false, true);
        emit AuditEscrow.UnusedMatchReturned(id, sponsorAcct, 40 * USDC);
        vm.prank(stranger); // anyone can trigger it, the sponsor gets the money
        escrow.withdrawUnusedMatch(id);
        assertEq(usdc.balanceOf(sponsorAcct) - before, 40 * USDC);
        vm.expectRevert(AuditEscrow.NothingToWithdraw.selector);
        escrow.withdrawUnusedMatch(id);
    }

    // ------------------------------------------------------------------ failure and refunds

    function test_FundingDeadline_MissedGoalFailsAndRefundsInFull() public {
        uint256 id = _createWithPact(address(usdc));
        vm.prank(sponsorAcct);
        escrow.openMatching(id, 300 * USDC, 100 * USDC);
        _donate(id, donorA, 200 * USDC); // matched 100
        _donate(id, donorB, 50 * USDC); // matched 50
        vm.prank(sponsorAcct);
        escrow.sponsor(id, 25 * USDC);

        vm.expectRevert(AuditEscrow.NotFailedYet.selector);
        escrow.markFailed(id);
        assertEq(escrow.refundOf(id, donorA), 0);

        vm.warp(escrow.getTerms(id).fundingDeadline + 1);
        vm.expectEmit(true, false, false, false);
        emit AuditEscrow.RequestFailed(id);
        vm.prank(stranger);
        escrow.markFailed(id);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Failed));

        uint256 a = usdc.balanceOf(donorA);
        uint256 b = usdc.balanceOf(donorB);
        uint256 s = usdc.balanceOf(sponsorAcct);
        vm.expectEmit(true, true, false, true);
        emit AuditEscrow.Refunded(id, donorA, 200 * USDC);
        escrow.claimRefund(id, donorA);
        escrow.claimRefund(id, donorB);
        escrow.claimRefund(id, sponsorAcct); // 150 matched + 25 fixed
        escrow.withdrawUnusedMatch(id); // 150 never matched
        assertEq(usdc.balanceOf(donorA) - a, 200 * USDC);
        assertEq(usdc.balanceOf(donorB) - b, 50 * USDC);
        assertEq(usdc.balanceOf(sponsorAcct) - s, 325 * USDC);
        assertEq(usdc.balanceOf(address(escrow)), 0);
        assertEq(usdc.balanceOf(treasury), 0, "no base fee on a failed request");

        vm.expectRevert(AuditEscrow.RefundAlreadyClaimed.selector);
        escrow.claimRefund(id, donorA);
        vm.expectRevert(AuditEscrow.NoRefund.selector);
        escrow.claimRefund(id, stranger);
    }

    function test_FundedButNeverStarted_FailsAfterStartWindow() public {
        uint256 id = _createWithPact(address(usdc));
        _fund(id);
        AuditEscrow.Terms memory t = escrow.getTerms(id);

        vm.warp(uint256(t.fundingDeadline) + t.startWindow);
        vm.expectRevert(AuditEscrow.NotFailedYet.selector);
        escrow.markFailed(id);

        vm.warp(uint256(t.fundingDeadline) + t.startWindow + 1);
        // Too late for the operator as well.
        vm.expectRevert(AuditEscrow.StartWindowElapsed.selector);
        vm.prank(operator);
        escrow.startAudit(id, claimant);

        escrow.markFailed(id);
        escrow.claimRefund(id, donorA);
        escrow.claimRefund(id, donorB);
        assertEq(usdc.balanceOf(address(escrow)), 0);
    }

    function test_MarkFailed_NotOnceTheAuditRuns() public {
        uint256 id = _toAuditing(address(usdc));
        vm.warp(block.timestamp + 365 days);
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.WrongPhase.selector, AuditEscrow.Phase.Auditing));
        escrow.markFailed(id);
    }

    function test_Refund_NothingWhileTheRequestIsLive() public {
        uint256 id = _toAuditing(address(usdc));
        vm.expectRevert(AuditEscrow.NoRefund.selector);
        escrow.claimRefund(id, donorA);
    }

    // ------------------------------------------------------------------ audit start and delivery

    function test_StartAudit_NeedsControllerPactAndOperator() public {
        uint256 id = _create(_terms(address(usdc)));
        _fund(id);

        vm.expectRevert(AuditEscrow.NotOperator.selector);
        escrow.startAudit(id, claimant);

        vm.startPrank(operator);
        vm.expectRevert(AuditEscrow.ControllerNotVerified.selector);
        escrow.startAudit(id, claimant);
        escrow.setController(id, controller);
        vm.expectRevert(AuditEscrow.PactNotRegistered.selector);
        escrow.startAudit(id, claimant);
        vm.stopPrank();

        vm.prank(controller);
        escrow.registerPact(id, SETUP_HASH, TARGET_CODE_HASH, _specs());

        vm.startPrank(operator);
        vm.expectRevert(AuditEscrow.ZeroAddress.selector);
        escrow.startAudit(id, address(0));
        vm.expectEmit(true, true, false, false);
        emit AuditEscrow.AuditStarted(id, claimant);
        escrow.startAudit(id, claimant);
        vm.stopPrank();

        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Auditing));
        assertEq(escrow.getRequest(id).claimant, claimant);
    }

    function test_StartAudit_NotBeforeTheGoalIsReached() public {
        uint256 id = _createWithPact(address(usdc));
        _donate(id, donorA, 999 * USDC);
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.WrongPhase.selector, AuditEscrow.Phase.Open));
        vm.prank(operator);
        escrow.startAudit(id, claimant);
    }

    function test_CommitReport_StoresCommitmentsOnly() public {
        uint256 id = _toAuditing(address(usdc));
        bytes32 root = _root(_standardLeaves(2));

        vm.expectRevert(AuditEscrow.NotOperator.selector);
        vm.prank(controller);
        escrow.commitReport(id, _reportCommitment(), root, bytes32(0));

        vm.startPrank(operator);
        vm.expectRevert(AuditEscrow.InvalidCommitment.selector);
        escrow.commitReport(id, bytes32(0), root, bytes32(0));
        vm.expectRevert(AuditEscrow.InvalidCommitment.selector);
        escrow.commitReport(id, _reportCommitment(), bytes32(0), bytes32(0));

        uint64 ackDeadline = uint64(block.timestamp + 7 days);
        vm.expectEmit(true, false, false, true);
        emit AuditEscrow.ReportCommitted(id, _reportCommitment(), root, keccak256("run"), ackDeadline);
        escrow.commitReport(id, _reportCommitment(), root, keccak256("run"));
        vm.stopPrank();

        AuditEscrow.Request memory r = escrow.getRequest(id);
        assertEq(uint8(r.phase), uint8(AuditEscrow.Phase.Delivered));
        assertEq(r.findingsRoot, root);
        assertEq(r.ackDeadline, ackDeadline);
        // Nothing about individual findings is on-chain.
        assertEq(escrow.findingCount(id), 0);
        assertEq(escrow.findingsOf(target).length, 0);
    }

    function test_CommitReport_SameArtifactShapeForCleanAndNonCleanAudits() public {
        uint256 withFindings = _toAuditing(address(usdc));
        uint256 clean = _toAuditing(address(usdc));
        _deliver(withFindings, _root(_standardLeaves(3)));
        _deliver(clean, _root(_standardLeaves(0)));

        AuditEscrow.Request memory a = escrow.getRequest(withFindings);
        AuditEscrow.Request memory b = escrow.getRequest(clean);
        // Both expose exactly: a commitment, a 32-byte root, a run hash and a deadline.
        assertTrue(a.findingsRoot != bytes32(0) && b.findingsRoot != bytes32(0));
        assertTrue(a.findingsRoot != b.findingsRoot);
        assertEq(uint8(a.phase), uint8(b.phase));
        assertEq(a.ackDeadline, b.ackDeadline);
        assertEq(a.pendingFindings, b.pendingFindings);
        assertEq(escrow.findingCount(withFindings), escrow.findingCount(clean));
    }

    function test_CommitReport_TooLateToCompleteBeforeLock() public {
        uint256 id = _toAuditing(address(usdc));
        AuditEscrow.Terms memory t = escrow.getTerms(id);
        vm.warp(uint256(t.lockDeadline) - t.ackWindow - t.disclosureDelay - t.challengeWindow + 1);
        vm.expectRevert(AuditEscrow.DeliveryTooLate.selector);
        vm.prank(operator);
        escrow.commitReport(id, _reportCommitment(), keccak256("root"), bytes32(0));
    }

    // ------------------------------------------------------------------ acknowledgement and base fee

    function test_Acknowledge_OnlyControllerStartsTheEmbargo() public {
        uint256 id = _toAuditing(address(usdc));
        _deliver(id, keccak256("root"));

        address[3] memory callers = [operator, requester, stranger];
        for (uint256 i = 0; i < callers.length; ++i) {
            vm.expectRevert(AuditEscrow.NotController.selector);
            vm.prank(callers[i]);
            escrow.acknowledge(id);
        }

        uint64 disclosureAt = uint64(block.timestamp + 30 days);
        vm.expectEmit(true, true, false, true);
        emit AuditEscrow.Acknowledged(id, controller, disclosureAt);
        vm.prank(controller);
        escrow.acknowledge(id);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Acknowledged));
        assertEq(escrow.getRequest(id).disclosureAt, disclosureAt);

        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.WrongPhase.selector, AuditEscrow.Phase.Acknowledged));
        vm.prank(controller);
        escrow.acknowledge(id);
    }

    function test_BaseFee_ReleasedOnceAfterAcknowledgement() public {
        uint256 id = _toAcknowledged(address(usdc), keccak256("root"));
        vm.expectEmit(true, false, false, true);
        emit AuditEscrow.BaseFeeReleased(id, 300 * USDC);
        vm.prank(stranger);
        escrow.releaseBaseFee(id);
        assertEq(usdc.balanceOf(treasury), 300 * USDC);
        assertTrue(escrow.getRequest(id).baseFeePaid);

        vm.expectRevert(AuditEscrow.BaseFeeAlreadyPaid.selector);
        escrow.releaseBaseFee(id);
        assertEq(usdc.balanceOf(treasury), 300 * USDC);
    }

    function test_BaseFee_SilenceIsConsentAfterAckWindow() public {
        uint256 id = _toAuditing(address(usdc));
        _deliver(id, keccak256("root"));
        uint64 ackDeadline = escrow.getRequest(id).ackDeadline;

        vm.warp(ackDeadline);
        vm.expectRevert(AuditEscrow.AckWindowOpen.selector);
        escrow.releaseBaseFee(id);

        vm.warp(ackDeadline + 5 days);
        vm.prank(stranger);
        escrow.releaseBaseFee(id);
        assertEq(uint8(_phase(id)), uint8(AuditEscrow.Phase.Acknowledged));
        // The embargo counts from the deadline, not from whenever somebody called.
        assertEq(escrow.getRequest(id).disclosureAt, ackDeadline + 30 days);
        assertEq(usdc.balanceOf(treasury), 300 * USDC);
    }

    function test_BaseFee_NotBeforeDelivery() public {
        uint256 id = _toAuditing(address(usdc));
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.WrongPhase.selector, AuditEscrow.Phase.Auditing));
        escrow.releaseBaseFee(id);
    }

    function test_BaseFee_IsAShareOfCollectedNotOfGoal() public {
        // Overshoot the goal: 600 + 700 = 1,300 collected, base fee 30% of that.
        uint256 id = _createWithPact(address(usdc));
        _donate(id, donorA, 600 * USDC);
        _donate(id, donorB, 700 * USDC);
        assertEq(escrow.getRequest(id).baseFee, 390 * USDC);
    }
}
