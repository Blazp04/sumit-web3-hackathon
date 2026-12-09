// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AuditEscrow} from "../src/AuditEscrow.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {EscrowTestBase} from "./utils/EscrowTestBase.sol";

/// @notice Property tests of the money rules. Mock verifier.
contract AuditEscrowFuzzTest is EscrowTestBase {
    address[6] internal donors;

    function setUp() public override {
        super.setUp();
        for (uint256 i = 0; i < donors.length; ++i) {
            donors[i] = makeAddr(string.concat("fuzz-donor-", vm.toString(i)));
            usdc.mint(donors[i], type(uint96).max);
            vm.prank(donors[i]);
            usdc.approve(address(escrow), type(uint256).max);
        }
        usdc.mint(sponsorAcct, type(uint96).max);
    }

    function _bigGoalRequest() private returns (uint256 id) {
        AuditEscrow.Terms memory t = _terms(address(usdc));
        t.goal = type(uint120).max; // never reached: funding stays open
        id = _create(t);
        _registerPact(id, _specs());
    }

    /// Matching never exceeds the per-address cap or the pool, and the books always balance.
    function testFuzz_Matching_RespectsCapAndPool(uint64 pool, uint64 cap, uint64[6] memory amounts) public {
        pool = uint64(bound(pool, USDC, 1e15)); // a pool is at least one minimum donation
        cap = uint64(bound(cap, 1, 1e15));
        uint256 id = _bigGoalRequest();
        vm.prank(sponsorAcct);
        escrow.openMatching(id, pool, cap);

        uint256 donated;
        uint256 matched;
        for (uint256 round = 0; round < 2; ++round) {
            for (uint256 i = 0; i < donors.length; ++i) {
                uint256 amount = bound(amounts[i], USDC, 1e15);
                uint256 before = escrow.matchedOf(id, donors[i]);
                vm.prank(donors[i]);
                escrow.donate(id, amount);
                uint256 got = escrow.matchedOf(id, donors[i]) - before;
                assertLe(got, amount, "never more than 1:1");
                assertLe(escrow.matchedOf(id, donors[i]), cap, "per-address cap");
                donated += amount;
                matched += got;
            }
        }
        AuditEscrow.Request memory r = escrow.getRequest(id);
        assertLe(matched, pool, "pool cap");
        assertEq(r.matchPool, pool - matched);
        assertEq(r.collected, donated + matched);
        assertEq(escrow.contributionOf(id, sponsorAcct), matched);
        assertEq(usdc.balanceOf(address(escrow)), uint256(r.collected) + r.matchPool);
    }

    /// A failed request gives every contributor back exactly what they put in.
    function testFuzz_FailedRequest_RefundsExactly(uint64[6] memory amounts, uint64 pool, uint64 cap) public {
        pool = uint64(bound(pool, USDC, 1e15)); // a pool is at least one minimum donation
        cap = uint64(bound(cap, 1, 1e15));
        uint256 id = _bigGoalRequest();
        uint256 sponsorBefore = usdc.balanceOf(sponsorAcct);
        vm.prank(sponsorAcct);
        escrow.openMatching(id, pool, cap);

        uint256[6] memory balances;
        for (uint256 i = 0; i < donors.length; ++i) {
            balances[i] = usdc.balanceOf(donors[i]);
            vm.prank(donors[i]);
            escrow.donate(id, bound(amounts[i], USDC, 1e15));
        }
        vm.warp(escrow.getTerms(id).fundingDeadline + 1);
        escrow.markFailed(id);

        for (uint256 i = 0; i < donors.length; ++i) {
            escrow.claimRefund(id, donors[i]);
            assertEq(usdc.balanceOf(donors[i]), balances[i], "donor made whole");
        }
        if (escrow.refundOf(id, sponsorAcct) != 0) escrow.claimRefund(id, sponsorAcct);
        if (escrow.getRequest(id).matchPool != 0) escrow.withdrawUnusedMatch(id);
        assertEq(usdc.balanceOf(sponsorAcct), sponsorBefore, "sponsor made whole");
        assertEq(usdc.balanceOf(address(escrow)), 0);
    }

    /// A clean audit pays the base fee and returns the rest pro rata, losing at most dust.
    function testFuzz_CleanAudit_ProRataRefunds(uint64[4] memory amounts, uint16 baseFeeBps) public {
        baseFeeBps = uint16(bound(baseFeeBps, 0, 10_000));
        uint256 total;
        uint256[4] memory given;
        for (uint256 i = 0; i < 4; ++i) {
            given[i] = bound(amounts[i], USDC, 1e15);
            total += given[i];
        }
        AuditEscrow.Terms memory t = _terms(address(usdc));
        t.goal = uint128(total); // the last donation closes funding exactly
        t.baseFeeBps = baseFeeBps;
        uint256 id = _create(t);
        _registerPact(id, _specs());
        for (uint256 i = 0; i < 4; ++i) {
            vm.prank(donors[i]);
            escrow.donate(id, given[i]);
        }
        vm.prank(operator);
        escrow.startAudit(id, claimant);
        _deliver(id, keccak256("clean"));
        vm.prank(controller);
        escrow.acknowledge(id);
        vm.warp(escrow.getRequest(id).disclosureAt);
        _passChallengeWindow(id);
        vm.prank(operator);
        escrow.settle(id);
        escrow.releaseBaseFee(id);

        AuditEscrow.Request memory r = escrow.getRequest(id);
        uint256 fee = (total * baseFeeBps) / 10_000;
        assertEq(r.baseFee, fee);
        assertEq(usdc.balanceOf(treasury), fee);
        assertEq(r.leftover, total - fee);

        uint256 refunded;
        for (uint256 i = 0; i < 4; ++i) {
            uint256 owed = escrow.refundOf(id, donors[i]);
            assertEq(owed, (uint256(r.leftover) * given[i]) / total);
            if (owed != 0) {
                uint256 before = usdc.balanceOf(donors[i]);
                escrow.claimRefund(id, donors[i]);
                assertEq(usdc.balanceOf(donors[i]) - before, owed);
            }
            refunded += owed;
        }
        assertLe(refunded, r.leftover, "never refunds more than the leftover");
        assertLt(r.leftover - refunded, 4, "at most one unit of dust per contributor");
        assertEq(usdc.balanceOf(address(escrow)), r.leftover - refunded);
    }

    /// Whatever the tiers, the base fee and the set of findings: rewards never exceed the bonus
    /// pool, are paid in full when the pool allows it and scaled by one factor when it does not.
    function testFuzz_Rewards_NeverExceedBonusPool(uint16 baseFeeBps, uint16[5] memory tierSeeds, uint8 mask) public {
        AuditEscrow.Terms memory t = _terms(address(usdc));
        t.baseFeeBps = uint16(bound(baseFeeBps, 0, 10_000));
        uint16 floor;
        for (uint256 i = 0; i < 5; ++i) {
            floor = uint16(bound(tierSeeds[i], floor, 10_000)); // non-decreasing tiers
            t.tierBps[i] = floor;
        }
        bytes32[] memory leaves = _standardLeaves(5);
        uint256 id = _create(t);
        _registerPact(id, _specs());
        _fund(id);
        vm.prank(operator);
        escrow.startAudit(id, claimant);
        _deliver(id, _root(leaves));
        vm.prank(controller);
        escrow.acknowledge(id);
        vm.warp(escrow.getRequest(id).disclosureAt);

        for (uint256 i = 0; i < 5; ++i) {
            if (mask & (1 << i) != 0) _submitStandard(id, leaves, i);
        }
        _passChallengeWindow(id);
        uint256 nominalTotal;
        for (uint256 i = 0; i < 5; ++i) {
            if (mask & (1 << i) != 0) {
                _finalize(id, i);
                // Invariant i has tier 4 - i.
                nominalTotal += (uint256(GOAL) * t.tierBps[4 - i]) / 10_000;
            }
        }
        vm.prank(operator);
        escrow.settle(id);

        AuditEscrow.Request memory r = escrow.getRequest(id);
        uint256 bonusPool = uint256(r.collected) - r.baseFee;
        assertEq(r.totalNominal, nominalTotal);
        assertEq(r.rewardBudget, nominalTotal < bonusPool ? nominalTotal : bonusPool);
        assertEq(uint256(r.rewardBudget) + r.leftover, bonusPool, "budget and leftover split the pool");

        uint256 paid;
        for (uint256 i = 0; i < 5; ++i) {
            if (mask & (1 << i) == 0) continue;
            uint256 nominal = (uint256(GOAL) * t.tierBps[4 - i]) / 10_000;
            uint256 reward = escrow.rewardOf(id, _commitment(i));
            if (nominalTotal <= bonusPool) {
                assertEq(reward, nominal, "paid in full when the pool allows");
            } else {
                assertEq(reward, (nominal * bonusPool) / nominalTotal, "scaled proportionally");
            }
            escrow.withdrawReward(id, _commitment(i));
            paid += reward;
        }
        assertLe(paid, bonusPool, "rewards never exceed the bonus pool");
        assertEq(usdc.balanceOf(claimant), paid);
        assertLe(escrow.getRequest(id).paidOut, r.collected);
    }

    /// Tier and recipient are never taken from the caller: whoever submits, the stored values
    /// are the registered tier and the committed claimant.
    function testFuzz_SubmitFinding_TierAndRecipientIgnoreTheSender(address sender, uint8 index) public {
        vm.assume(sender != address(0));
        index = uint8(bound(index, 0, 4));
        bytes32[] memory leaves = _standardLeaves(5);
        uint256 id = _toDisclosure(address(usdc), _root(leaves));
        _submitAs(sender, id, _pv(id, _commitment(index), index), _merkleProof(leaves, index));
        AuditEscrow.Finding memory f = escrow.getFinding(id, _commitment(index));
        assertEq(f.tier, 4 - index);
        assertEq(f.claimant, claimant);
    }

    /// Any change to any public value makes the submission fail.
    function testFuzz_SubmitFinding_AnyAlteredPublicValueIsRejected(uint8 field, uint256 noise) public {
        field = uint8(bound(field, 0, 8));
        noise = bound(noise, 1, type(uint32).max);
        bytes32[] memory leaves = _standardLeaves(5);
        uint256 id = _toDisclosure(address(usdc), _root(leaves));
        ProofTypes.PublicValues memory pv = _pv(id, _commitment(0), 0);
        if (field == 0) pv.chainId += noise;
        if (field == 1) pv.escrow = address(uint160(pv.escrow) ^ uint160(noise));
        if (field == 2) pv.requestId += noise;
        if (field == 3) pv.targetCodeHash ^= bytes32(noise);
        if (field == 4) pv.setupHash ^= bytes32(noise);
        if (field == 5) pv.invariantsHash ^= bytes32(noise);
        if (field == 6) pv.invariantId += uint32(bound(noise, 1, 1000));
        if (field == 7) pv.claimant = address(uint160(pv.claimant) ^ uint160(noise));
        if (field == 8) pv.exploitCommitment ^= bytes32(noise);

        bytes memory publicValues = abi.encode(pv);
        bytes memory proof = verifier.mockProof(VKEY, publicValues); // even a matching seal does not help
        bytes32[] memory path = _merkleProof(leaves, 0);
        vm.expectRevert();
        escrow.submitFinding(id, publicValues, proof, path);
        assertEq(escrow.findingCount(id), 0);
    }
}
