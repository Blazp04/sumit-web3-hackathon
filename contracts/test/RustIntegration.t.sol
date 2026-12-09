// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AuditEscrow} from "../src/AuditEscrow.sol";
import {LocalMockVerifier} from "../src/verifiers/LocalMockVerifier.sol";
import {DemoRequestFlow} from "./utils/DemoRequestFlow.sol";

/// @notice The escrow consuming artifacts produced by `bzprove prove --mode mock`.
/// @dev MOCK artifacts: the public values come from a real execution of the guest ELF in the SP1
///      executor, but the "proof" is a mock seal. This test checks that the Rust output plugs
///      into the Solidity contract unchanged; it says nothing about cryptographic soundness.
contract RustIntegrationTest is DemoRequestFlow {
    /// @dev Escrow address the fixtures are bound to (mock escrow of a fresh local deployment).
    address internal constant FIXTURE_ESCROW = 0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9;

    AuditEscrow internal escrow;
    string internal v;
    address internal claimant;
    bytes32 internal leafSolvency;
    bytes32 internal leafFee;
    bytes32 internal padding = keccak256("padding");

    function setUp() public {
        v = _vectors();
        claimant = vm.parseJsonAddress(_request("demo-solvency"), ".claimant");
        escrow = _escrowAt(FIXTURE_ESCROW, new LocalMockVerifier(), vm.parseJsonBytes32(v, ".programVKey"));
        leafSolvency = vm.parseJsonBytes32(v, ".solvency.findingLeaf");
        leafFee = vm.parseJsonBytes32(v, ".feeRecipient.findingLeaf");
    }

    function _root() private view returns (bytes32) {
        // Four leaves: two findings, two padding leaves.
        return _pair(_pair(leafSolvency, leafFee), _pair(padding, padding));
    }

    function _path(bytes32 sibling) private view returns (bytes32[] memory path) {
        path = new bytes32[](2);
        path[0] = sibling;
        path[1] = _pair(padding, padding);
    }

    function test_FixtureIsBoundToThisEscrowAndChain() public view {
        string memory request = _request("demo-solvency");
        assertEq(vm.parseJsonAddress(request, ".escrow"), address(escrow));
        assertEq(vm.parseJsonUint(request, ".chainId"), block.chainid);
        assertEq(vm.parseJsonUint(request, ".requestId"), 1);
    }

    function test_BzproveArtifactsAreAcceptedAndPaid() public {
        uint256 id = _toDisclosure(
            escrow, vm.parseJsonBytes32(v, ".setupHash"), vm.parseJsonBytes32(v, ".targetCodeHash"), claimant, _root()
        );
        assertEq(id, 1);
        // The escrow derived the same invariantsHash from the registered list as the guest hashed.
        assertEq(escrow.getRequest(id).invariantsHash, vm.parseJsonBytes32(v, ".invariantsHash"));

        vm.startPrank(relayer);
        escrow.submitFinding(
            id, vm.parseJsonBytes(v, ".solvency.publicValues"), vm.parseJsonBytes(v, ".solvency.proof"), _path(leafFee)
        );
        escrow.submitFinding(
            id,
            vm.parseJsonBytes(v, ".feeRecipient.publicValues"),
            vm.parseJsonBytes(v, ".feeRecipient.proof"),
            _path(leafSolvency)
        );
        vm.stopPrank();

        bytes32 keySolvency = vm.parseJsonBytes32(v, ".solvency.exploitCommitment");
        bytes32 keyFee = vm.parseJsonBytes32(v, ".feeRecipient.exploitCommitment");
        assertEq(escrow.getFinding(id, keySolvency).tier, 4, "inv_solvent is registered as critical");
        assertEq(escrow.getFinding(id, keyFee).tier, 3, "inv_feeRecipientUnchanged is registered as high");
        assertEq(escrow.getFinding(id, keySolvency).claimant, claimant);

        vm.warp(block.timestamp + 3 days + 1);
        escrow.finalizeFinding(id, keySolvency);
        escrow.finalizeFinding(id, keyFee);
        vm.prank(operator);
        escrow.settle(id);
        escrow.withdrawReward(id, keySolvency);
        escrow.withdrawReward(id, keyFee);
        // Goal 10 ETH: critical 40% + high 15%.
        assertEq(claimant.balance, 4 ether + 1.5 ether);
        assertEq(relayer.balance, 0);
    }

    function test_ArtifactForAnotherEscrowIsRejected() public {
        // Same contract, same pact, different address: the fixture proof is not addressed to it.
        AuditEscrow other =
            _escrowAt(makeAddr("other-escrow"), new LocalMockVerifier(), vm.parseJsonBytes32(v, ".programVKey"));
        uint256 id = _toDisclosure(
            other, vm.parseJsonBytes32(v, ".setupHash"), vm.parseJsonBytes32(v, ".targetCodeHash"), claimant, _root()
        );
        bytes memory publicValues = vm.parseJsonBytes(v, ".solvency.publicValues");
        bytes memory proof = vm.parseJsonBytes(v, ".solvency.proof");
        bytes32[] memory path = _path(leafFee);
        vm.expectRevert(AuditEscrow.WrongEscrow.selector);
        other.submitFinding(id, publicValues, proof, path);
    }

    function test_ArtifactForAnotherProgramIsRejected() public {
        // An escrow pinned to a different guest program (vkey) rejects the seal.
        AuditEscrow other = _escrowAt(FIXTURE_ESCROW, new LocalMockVerifier(), keccak256("a different guest"));
        uint256 id = _toDisclosure(
            other, vm.parseJsonBytes32(v, ".setupHash"), vm.parseJsonBytes32(v, ".targetCodeHash"), claimant, _root()
        );
        bytes memory publicValues = vm.parseJsonBytes(v, ".solvency.publicValues");
        bytes memory proof = vm.parseJsonBytes(v, ".solvency.proof");
        bytes32[] memory path = _path(leafFee);
        vm.expectRevert(LocalMockVerifier.MockProofMismatch.selector);
        other.submitFinding(id, publicValues, proof, path);
    }

    function test_ArtifactAgainstADifferentPactIsRejected() public {
        // The controller registered another setup: the proof's setupHash no longer matches.
        uint256 id = _toDisclosure(escrow, keccak256("another setup"), vm.parseJsonBytes32(v, ".targetCodeHash"), claimant, _root());
        bytes memory publicValues = vm.parseJsonBytes(v, ".solvency.publicValues");
        bytes memory proof = vm.parseJsonBytes(v, ".solvency.proof");
        bytes32[] memory path = _path(leafFee);
        vm.expectRevert(AuditEscrow.WrongSetupHash.selector);
        escrow.submitFinding(id, publicValues, proof, path);
    }

    function test_ArtifactForAPatchedTargetIsRejected() public {
        uint256 id = _toDisclosure(escrow, vm.parseJsonBytes32(v, ".setupHash"), keccak256("patched code"), claimant, _root());
        bytes memory publicValues = vm.parseJsonBytes(v, ".solvency.publicValues");
        bytes memory proof = vm.parseJsonBytes(v, ".solvency.proof");
        bytes32[] memory path = _path(leafFee);
        vm.expectRevert(AuditEscrow.WrongTargetCodeHash.selector);
        escrow.submitFinding(id, publicValues, proof, path);
    }

    function test_ArtifactWithAnotherClaimantRegisteredIsRejected() public {
        uint256 id = _toDisclosure(
            escrow, vm.parseJsonBytes32(v, ".setupHash"), vm.parseJsonBytes32(v, ".targetCodeHash"), makeAddr("someone else"), _root()
        );
        bytes memory publicValues = vm.parseJsonBytes(v, ".solvency.publicValues");
        bytes memory proof = vm.parseJsonBytes(v, ".solvency.proof");
        bytes32[] memory path = _path(leafFee);
        vm.expectRevert(AuditEscrow.WrongClaimant.selector);
        escrow.submitFinding(id, publicValues, proof, path);
    }
}
