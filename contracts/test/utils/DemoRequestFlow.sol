// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AuditEscrow} from "../../src/AuditEscrow.sol";
import {ISP1Verifier} from "../../src/interfaces/ISP1Verifier.sol";
import {ProofTypes} from "../../src/libraries/ProofTypes.sol";
import {RustFixtures} from "./RustFixtures.sol";

/// @notice Drives a native-token request for the demo pact up to the disclosure date, with the
///         escrow placed at a chosen address (proofs are bound to the escrow address).
abstract contract DemoRequestFlow is RustFixtures {
    address internal operator = makeAddr("operator");
    address internal treasury = makeAddr("treasury");
    address internal arbiter = makeAddr("arbiter");
    address internal controller = makeAddr("controller");
    address internal donor = makeAddr("donor");
    address internal relayer = makeAddr("relayer");

    function _escrowAt(address where, ISP1Verifier verifier, bytes32 programVKey) internal returns (AuditEscrow) {
        deployCodeTo(
            "AuditEscrow.sol:AuditEscrow", abi.encode(verifier, programVKey, operator, treasury, arbiter), where
        );
        return AuditEscrow(where);
    }

    /// @dev Creates request 1 (goal 10 ETH), registers the pact, funds it, starts the audit,
    ///      delivers `root`, acknowledges and moves the clock to the disclosure date.
    function _toDisclosure(
        AuditEscrow escrow,
        bytes32 setupHash,
        bytes32 targetCodeHash,
        address claimant,
        bytes32 root
    ) internal returns (uint256 id) {
        uint64 fundingDeadline = uint64(block.timestamp + 7 days);
        uint16[5] memory tierBps = [uint16(0), 100, 500, 1500, 4000];
        AuditEscrow.Terms memory terms = AuditEscrow.Terms({
            repoCommit: keccak256("demo-commit"),
            target: makeAddr("target"),
            targetChainId: 31337,
            token: address(0),
            goal: 10 ether,
            minDonation: 0.01 ether,
            fundingDeadline: fundingDeadline,
            lockDeadline: fundingDeadline + 90 days,
            startWindow: 14 days,
            ackWindow: 7 days,
            disclosureDelay: 30 days,
            challengeWindow: 3 days,
            baseFeeBps: 3000,
            tierBps: tierBps,
            leftover: AuditEscrow.LeftoverPolicy.RefundProRata
        });
        id = escrow.createRequest(terms, "ipfs://demo");
        vm.prank(operator);
        escrow.setController(id, controller);
        vm.prank(controller);
        escrow.registerPact(id, setupHash, targetCodeHash, _demoSpecs());

        vm.deal(donor, 10 ether);
        vm.prank(donor);
        escrow.donate{value: 10 ether}(id, 10 ether);

        vm.startPrank(operator);
        escrow.startAudit(id, claimant);
        escrow.commitReport(id, keccak256("report"), root, keccak256("run"));
        vm.stopPrank();
        vm.prank(controller);
        escrow.acknowledge(id);
        vm.warp(escrow.getRequest(id).disclosureAt);
    }

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }
}
