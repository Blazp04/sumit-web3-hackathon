// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AuditEscrow} from "../src/AuditEscrow.sol";
import {ISP1Verifier} from "../src/interfaces/ISP1Verifier.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {SP1Verifier} from "../src/verifiers/sp1-v6.1.0/SP1VerifierGroth16.sol";
import {DemoCommunityVault} from "../src/demo/DemoCommunityVault.sol";
import {DemoVaultSetup} from "../src/demo/DemoVaultSetup.sol";
import {DemoRequestFlow} from "./utils/DemoRequestFlow.sol";

/// @notice REAL cryptographic verification: a genuine SP1 Groth16 proof, the vendored
///         `SP1VerifierGroth16` (v6.1.0) and the unmodified `AuditEscrow`.
/// @dev Needs `test/fixtures/groth16-proof.json`, produced by `scripts/local/groth16-fixture.sh`
///      on a machine that can prove (see docs/zk-proof-generation.md). Without the file every
///      test here is SKIPPED, not passed: nothing in this file runs on a mock.
contract Groth16FixtureTest is DemoRequestFlow {
    string internal constant FIXTURE = "test/fixtures/groth16-proof.json";

    SP1Verifier internal verifier;
    string internal artifact;
    bytes internal publicValues;
    bytes internal proof;
    bytes32 internal programVKey;

    function setUp() public {
        if (!vm.exists(FIXTURE)) return;
        artifact = vm.readFile(FIXTURE);
        publicValues = vm.parseJsonBytes(artifact, ".publicValues");
        proof = vm.parseJsonBytes(artifact, ".proof");
        programVKey = vm.parseJsonBytes32(artifact, ".programVKey");
        verifier = new SP1Verifier();
    }

    modifier needsFixture() {
        if (!vm.exists(FIXTURE)) {
            emit log("SKIPPED: no real Groth16 fixture (run scripts/local/groth16-fixture.sh on proving hardware)");
            vm.skip(true);
        }
        _;
    }

    function test_Real_ArtifactIsLabelledAsCryptographic() public needsFixture {
        assertEq(vm.parseJsonString(artifact, ".mode"), "groth16");
        assertTrue(vm.parseJsonBool(artifact, ".cryptographic"));
        assertEq(bytes4(proof), bytes4(verifier.VERIFIER_HASH()));
    }

    function test_Real_VerifierAcceptsTheProofAndRejectsAnyChange() public needsFixture {
        verifier.verifyProof(programVKey, publicValues, proof);

        // One flipped bit anywhere in the public values or the proof breaks it.
        bytes memory alteredValues = bytes.concat(publicValues);
        alteredValues[alteredValues.length - 1] ^= 0x01;
        vm.expectRevert();
        verifier.verifyProof(programVKey, alteredValues, proof);

        bytes memory alteredProof = bytes.concat(proof);
        alteredProof[alteredProof.length - 1] ^= 0x01;
        vm.expectRevert();
        verifier.verifyProof(programVKey, publicValues, alteredProof);

        bytes32 otherProgram = programVKey ^ bytes32(uint256(1));
        vm.expectRevert();
        verifier.verifyProof(otherProgram, publicValues, proof);
    }

    function test_Real_ProofIsAboutTheDemoTarget() public needsFixture {
        // The proof's targetCodeHash is the bytecode this repository builds for the demo vault.
        DemoVaultSetup setup = new DemoVaultSetup{value: 1 ether}();
        assertEq(DemoCommunityVault(setup.target()).owner(), address(setup));
        assertEq(setup.target().codehash, vm.parseJsonBytes32(artifact, ".targetCodeHash"));
        assertEq(ProofTypes.invariantsHash(_demoSpecs()), vm.parseJsonBytes32(artifact, ".invariantsHash"));
    }

    function test_Real_EscrowPaysOnARealProof() public needsFixture {
        address claimant = vm.parseJsonAddress(artifact, ".claimant");
        bytes32 key = vm.parseJsonBytes32(artifact, ".exploitCommitment");
        uint32 invariantId = uint32(vm.parseJsonUint(artifact, ".invariantId"));
        // The proof names its escrow; deploy the escrow code there, wired to the real verifier.
        AuditEscrow escrow =
            _escrowAt(vm.parseJsonAddress(artifact, ".escrow"), ISP1Verifier(address(verifier)), programVKey);

        bytes32 leaf = vm.parseJsonBytes32(artifact, ".findingLeaf");
        bytes32 sibling = keccak256("padding");
        bytes32[] memory path = new bytes32[](1);
        path[0] = sibling;
        uint256 id = _toDisclosure(
            escrow,
            vm.parseJsonBytes32(artifact, ".setupHash"),
            vm.parseJsonBytes32(artifact, ".targetCodeHash"),
            claimant,
            _pair(leaf, sibling)
        );
        assertEq(id, vm.parseJsonUint(artifact, ".requestId"));

        vm.prank(relayer);
        escrow.submitFinding(id, publicValues, proof, path);
        assertEq(uint8(escrow.getFinding(id, key).status), uint8(AuditEscrow.FindingStatus.Pending));

        // The same proof cannot be used twice.
        vm.expectRevert(AuditEscrow.CommitmentAlreadyUsed.selector);
        escrow.submitFinding(id, publicValues, proof, path);

        vm.warp(block.timestamp + 3 days + 1);
        escrow.finalizeFinding(id, key);
        vm.prank(operator);
        escrow.settle(id);
        uint256 before = claimant.balance;
        escrow.withdrawReward(id, key);
        uint256[3] memory tierBps = [uint256(4000), 1500, 500];
        assertEq(claimant.balance - before, (10 ether * tierBps[invariantId]) / 10_000);
    }
}
