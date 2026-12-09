// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {LocalMockVerifier} from "../src/verifiers/LocalMockVerifier.sol";
import {RustFixtures} from "./utils/RustFixtures.sol";

contract ProofTypesHarness {
    function decode(bytes calldata data) external pure returns (ProofTypes.PublicValues memory) {
        return ProofTypes.decodePublicValues(data);
    }
}

/// @notice Cross-language vectors: every hash and encoding is recomputed here in Solidity from
///         the request files and compared with what the Rust side (`bzprove`) produced.
///         `zk/lib/tests/statement.rs` pins the Rust side to the same file.
contract ProofTypesTest is RustFixtures {
    ProofTypesHarness internal harness = new ProofTypesHarness();

    function test_SetupHash_MatchesRust() public view {
        string memory v = _vectors();
        assertEq(ProofTypes.setupHash(_setupConfig(_request("demo-solvency"))), vm.parseJsonBytes32(v, ".setupHash"));
        // Both demo requests share one setup.
        assertEq(ProofTypes.setupHash(_setupConfig(_request("demo-fee-recipient"))), vm.parseJsonBytes32(v, ".setupHash"));
    }

    function test_InvariantsHash_MatchesRust() public view {
        assertEq(ProofTypes.invariantsHash(_demoSpecs()), vm.parseJsonBytes32(_vectors(), ".invariantsHash"));

        // And the request file lists exactly the selectors and tiers of the Solidity setup.
        string memory request = _request("demo-solvency");
        ProofTypes.InvariantSpec[] memory specs = _demoSpecs();
        for (uint256 i = 0; i < specs.length; ++i) {
            string memory base = string.concat(".invariant.specs[", vm.toString(i), "]");
            assertEq(bytes4(vm.parseJsonBytes(request, string.concat(base, ".selector"))), specs[i].selector);
            assertEq(vm.parseJsonUint(request, string.concat(base, ".tier")), specs[i].tier);
        }
    }

    function test_ScenarioCommitment_MatchesRust() public view {
        string memory v = _vectors();
        string memory solvency = _request("demo-solvency");
        assertEq(
            ProofTypes.scenarioCommitment(vm.parseJsonBytes32(solvency, ".scenario.salt"), _scenario(solvency, 2)),
            vm.parseJsonBytes32(v, ".solvency.exploitCommitment")
        );
        string memory fee = _request("demo-fee-recipient");
        assertEq(
            ProofTypes.scenarioCommitment(vm.parseJsonBytes32(fee, ".scenario.salt"), _scenario(fee, 1)),
            vm.parseJsonBytes32(v, ".feeRecipient.exploitCommitment")
        );
    }

    function test_FindingLeaf_MatchesRust() public view {
        string memory v = _vectors();
        assertEq(
            ProofTypes.findingLeaf(vm.parseJsonBytes32(v, ".solvency.exploitCommitment"), 0),
            vm.parseJsonBytes32(v, ".solvency.findingLeaf")
        );
        assertEq(
            ProofTypes.findingLeaf(vm.parseJsonBytes32(v, ".feeRecipient.exploitCommitment"), 1),
            vm.parseJsonBytes32(v, ".feeRecipient.findingLeaf")
        );
    }

    function test_PublicValuesEncoding_MatchesRust() public view {
        string memory v = _vectors();
        string memory request = _request("demo-solvency");
        ProofTypes.PublicValues memory pv = ProofTypes.PublicValues({
            chainId: vm.parseJsonUint(request, ".chainId"),
            escrow: vm.parseJsonAddress(request, ".escrow"),
            requestId: vm.parseJsonUint(request, ".requestId"),
            targetCodeHash: vm.parseJsonBytes32(v, ".targetCodeHash"),
            setupHash: ProofTypes.setupHash(_setupConfig(request)),
            invariantsHash: ProofTypes.invariantsHash(_demoSpecs()),
            invariantId: 0,
            claimant: vm.parseJsonAddress(request, ".claimant"),
            exploitCommitment: ProofTypes.scenarioCommitment(
                vm.parseJsonBytes32(request, ".scenario.salt"), _scenario(request, 2)
            )
        });
        bytes memory fromRust = vm.parseJsonBytes(v, ".solvency.publicValues");
        assertEq(abi.encode(pv), fromRust);
        assertEq(fromRust.length, ProofTypes.PUBLIC_VALUES_LENGTH);

        ProofTypes.PublicValues memory decoded = harness.decode(fromRust);
        assertEq(keccak256(abi.encode(decoded)), keccak256(fromRust));
        assertEq(decoded.claimant, pv.claimant);
        assertEq(decoded.invariantId, 0);
    }

    function test_MockSeal_MatchesRust() public {
        string memory v = _vectors();
        LocalMockVerifier verifier = new LocalMockVerifier();
        bytes32 vkey = vm.parseJsonBytes32(v, ".programVKey");
        bytes memory publicValues = vm.parseJsonBytes(v, ".solvency.publicValues");
        bytes memory seal = vm.parseJsonBytes(v, ".solvency.proof");
        assertEq(verifier.mockProof(vkey, publicValues), seal);
        verifier.verifyProof(vkey, publicValues, seal);
    }

    function test_ReportCommitment_IsTwoPart() public pure {
        bytes32 c = ProofTypes.reportCommitment(keccak256("s"), keccak256("t"), keccak256("salt"));
        assertEq(c, keccak256(abi.encode(keccak256("s"), keccak256("t"), keccak256("salt"))));
        assertTrue(c != ProofTypes.reportCommitment(keccak256("s"), keccak256("t"), keccak256("salt2")));
    }

    function testFuzz_DecodePublicValues_RejectsWrongLength(bytes calldata data) public {
        vm.assume(data.length != ProofTypes.PUBLIC_VALUES_LENGTH);
        vm.expectRevert(abi.encodeWithSelector(ProofTypes.InvalidPublicValuesLength.selector, data.length));
        harness.decode(data);
    }

    function testFuzz_DecodePublicValues_RoundTrips(ProofTypes.PublicValues memory pv) public view {
        ProofTypes.PublicValues memory decoded = harness.decode(abi.encode(pv));
        assertEq(keccak256(abi.encode(decoded)), keccak256(abi.encode(pv)));
    }

    function testFuzz_FindingLeaf_BindsCommitmentAndInvariant(bytes32 a, bytes32 b, uint32 i, uint32 j) public pure {
        vm.assume(a != b || i != j);
        assertTrue(ProofTypes.findingLeaf(a, i) != ProofTypes.findingLeaf(b, j));
    }
}
