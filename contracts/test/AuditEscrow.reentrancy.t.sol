// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import {AuditEscrow} from "../src/AuditEscrow.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {EscrowTestBase} from "./utils/EscrowTestBase.sol";

/// @dev A participant contract that calls back into the escrow whenever it is paid. It records
///      what happened instead of bubbling the failure, so the outer payment completes and the
///      test can inspect the nested attempt.
contract CallbackParticipant {
    AuditEscrow internal immutable escrow;
    bytes internal callbackData;
    uint256 public callbacks;
    bool public nestedCallSucceeded;
    bytes4 public nestedError;

    constructor(AuditEscrow escrow_) {
        escrow = escrow_;
    }

    function setCallback(bytes calldata data) external {
        callbackData = data;
    }

    function donate(uint256 id) external payable {
        escrow.donate{value: msg.value}(id, msg.value);
    }

    function openMatching(uint256 id, uint256 cap) external payable {
        escrow.openMatching{value: msg.value}(id, msg.value, cap);
    }

    receive() external payable {
        if (callbackData.length == 0) return;
        ++callbacks;
        (bool ok, bytes memory out) = address(escrow).call(callbackData);
        nestedCallSucceeded = ok;
        if (!ok && out.length >= 4) nestedError = bytes4(out);
    }
}

/// @notice Every function that moves funds is guarded against re-entry.
contract AuditEscrowReentrancyTest is EscrowTestBase {
    CallbackParticipant internal participant;
    bytes4 internal constant REENTRANT = ReentrancyGuard.ReentrancyGuardReentrantCall.selector;

    function setUp() public override {
        super.setUp();
        participant = new CallbackParticipant(escrow);
        vm.deal(address(participant), 100 ether);
    }

    function _assertBlocked() private view {
        assertEq(participant.callbacks(), 1, "callback ran exactly once");
        assertFalse(participant.nestedCallSucceeded(), "nested call must fail");
        assertEq(participant.nestedError(), REENTRANT);
    }

    function test_Refund_CannotBeReentered() public {
        uint256 id = _createWithPact(address(0));
        participant.donate{value: 2 ether}(id);
        _donate(id, donorA, 3 ether);
        vm.warp(escrow.getTerms(id).fundingDeadline + 1);
        escrow.markFailed(id);

        participant.setCallback(abi.encodeCall(AuditEscrow.claimRefund, (id, address(participant))));
        uint256 before = address(participant).balance;
        escrow.claimRefund(id, address(participant));

        _assertBlocked();
        assertEq(address(participant).balance - before, 2 ether, "refunded exactly once");
        assertEq(address(escrow).balance, 3 ether, "the other contributor's funds are untouched");
        vm.expectRevert(AuditEscrow.RefundAlreadyClaimed.selector);
        escrow.claimRefund(id, address(participant));
    }

    function test_Refund_CannotReenterAnotherPayoutPath() public {
        uint256 id = _createWithPact(address(0));
        vm.prank(requester);
        escrow.designateSponsor(id, address(participant));
        participant.openMatching{value: 4 ether}(id, 1 ether);
        participant.donate{value: 2 ether}(id);
        _donate(id, donorA, 1 ether); // matched 1
        vm.warp(escrow.getTerms(id).fundingDeadline + 1);
        escrow.markFailed(id);

        // While being refunded, try to pull the unused matching pool as well.
        participant.setCallback(abi.encodeCall(AuditEscrow.withdrawUnusedMatch, (id)));
        escrow.claimRefund(id, address(participant));
        _assertBlocked();
        assertEq(escrow.getRequest(id).matchPool, 3 ether, "the pool is still there");

        // Outside the callback the same call is fine.
        participant.setCallback("");
        escrow.withdrawUnusedMatch(id);
        assertEq(escrow.getRequest(id).matchPool, 0);
    }

    function test_Reward_CannotBeReentered() public {
        bytes32[] memory leaves = _standardLeaves(2);
        // The claimant is a contract that calls back when paid.
        uint256 id = _createWithPact(address(0));
        _fund(id);
        vm.prank(operator);
        escrow.startAudit(id, address(participant));
        _deliver(id, _root(leaves));
        vm.prank(controller);
        escrow.acknowledge(id);
        vm.warp(escrow.getRequest(id).disclosureAt);

        for (uint32 i = 0; i < 2; ++i) {
            bytes memory publicValues = abi.encode(_withClaimant(id, i));
            bytes memory proof = verifier.mockProof(VKEY, publicValues);
            escrow.submitFinding(id, publicValues, proof, _merkleProof(leaves, i));
        }
        _passChallengeWindow(id);
        _finalize(id, 0);
        _finalize(id, 1);
        vm.prank(operator);
        escrow.settle(id);

        // While receiving reward 0, try to collect reward 1 inside the same call.
        participant.setCallback(abi.encodeCall(AuditEscrow.withdrawReward, (id, _commitment(1))));
        uint256 before = address(participant).balance;
        escrow.withdrawReward(id, _commitment(0));
        _assertBlocked();
        assertEq(address(participant).balance - before, 4 ether, "critical: 40% of the 10 ETH goal");
        assertFalse(escrow.getFinding(id, _commitment(1)).paid);

        participant.setCallback("");
        escrow.withdrawReward(id, _commitment(1));
        assertEq(address(participant).balance - before, 5.5 ether);
    }

    function _withClaimant(uint256 id, uint32 invariantId)
        private
        view
        returns (ProofTypes.PublicValues memory pv)
    {
        pv = _pv(id, _commitment(invariantId), invariantId);
        pv.claimant = address(participant);
    }

    function test_Settle_ContinuesWhenTreasuryCallsBack() public {
        // A treasury contract cannot re-enter settlement to be paid twice.
        CallbackParticipant treasuryContract = new CallbackParticipant(escrow);
        AuditEscrow other = new AuditEscrow(verifier, VKEY, operator, address(treasuryContract), arbiter);
        AuditEscrow.Terms memory t = _terms(address(0));
        vm.prank(requester);
        uint256 id = other.createRequest(t, "");
        vm.prank(operator);
        other.setController(id, controller);
        vm.prank(controller);
        other.registerPact(id, SETUP_HASH, TARGET_CODE_HASH, _specs());
        vm.prank(donorA);
        other.donate{value: 10 ether}(id, 10 ether);
        vm.startPrank(operator);
        other.startAudit(id, claimant);
        other.commitReport(id, _reportCommitment(), keccak256("root"), bytes32(0));
        vm.stopPrank();
        vm.prank(controller);
        other.acknowledge(id);

        treasuryContract.setCallback(abi.encodeCall(AuditEscrow.releaseBaseFee, (id)));
        other.releaseBaseFee(id);
        assertEq(treasuryContract.callbacks(), 1);
        assertFalse(treasuryContract.nestedCallSucceeded());
        assertEq(address(treasuryContract).balance, 3 ether, "base fee paid exactly once");
    }
}
