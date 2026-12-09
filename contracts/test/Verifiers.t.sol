// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {AuditEscrow} from "../src/AuditEscrow.sol";
import {ISP1Verifier} from "../src/interfaces/ISP1Verifier.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {LocalMockVerifier} from "../src/verifiers/LocalMockVerifier.sol";
import {SP1Verifier} from "../src/verifiers/sp1-v6.1.0/SP1VerifierGroth16.sol";

/// @dev Same behaviour as Succinct's `SP1MockVerifier`: accepts any call with an empty proof.
contract PermissiveMockVerifier is ISP1Verifier {
    function verifyProof(bytes32, bytes calldata, bytes calldata proofBytes) external pure {
        assert(proofBytes.length == 0);
    }
}

/// @notice Verifier configuration rules, and the REAL Groth16 verifier's rejection behaviour.
/// @dev No test here needs a generated proof: the real verifier is exercised with inputs it
///      must reject. The accepting path with a real proof is `Groth16Fixture.t.sol`.
contract VerifiersTest is Test {
    bytes32 internal constant VKEY = keccak256("test-program-vkey");
    bytes4 internal constant GROTH16_SELECTOR = 0x4388a21c;
    address internal operator = makeAddr("operator");
    address internal treasury = makeAddr("treasury");
    address internal arbiter = makeAddr("arbiter");

    LocalMockVerifier internal mock;
    SP1Verifier internal groth16;

    function setUp() public {
        mock = new LocalMockVerifier();
        groth16 = new SP1Verifier();
    }

    function _escrow(ISP1Verifier verifier) private returns (AuditEscrow) {
        return new AuditEscrow(verifier, VKEY, operator, treasury, arbiter);
    }

    // ------------------------------------------------------------------ mock verifier guard rails

    function test_Mock_CannotBeDeployedOffTheLocalChain() public {
        uint256[4] memory chains = [uint256(1), 8453, 84532, 11155111];
        for (uint256 i = 0; i < chains.length; ++i) {
            vm.chainId(chains[i]);
            vm.expectRevert(abi.encodeWithSelector(LocalMockVerifier.MockVerifierOnlyOnLocalChain.selector, chains[i]));
            new LocalMockVerifier();
        }
    }

    function test_Mock_RefusesToVerifyOffTheLocalChain() public {
        bytes memory publicValues = hex"01";
        bytes memory seal = mock.mockProof(VKEY, publicValues);
        mock.verifyProof(VKEY, publicValues, seal);

        vm.chainId(8453);
        vm.expectRevert(abi.encodeWithSelector(LocalMockVerifier.MockVerifierOnlyOnLocalChain.selector, 8453));
        mock.verifyProof(VKEY, publicValues, seal);
    }

    function test_Mock_SealIsBoundToVkeyAndPublicValues() public {
        bytes memory publicValues = hex"c0ffee";
        bytes memory seal = mock.mockProof(VKEY, publicValues);
        assertEq(seal.length, 36);
        assertEq(bytes4(seal), mock.MOCK_PROOF_PREFIX());
        assertEq(bytes4(seal), bytes4(keccak256("BreachZero.MockProof.v1")));

        vm.expectRevert(LocalMockVerifier.MockProofMismatch.selector);
        mock.verifyProof(VKEY, hex"c0ffef", seal);
        vm.expectRevert(LocalMockVerifier.MockProofMismatch.selector);
        mock.verifyProof(keccak256("other"), publicValues, seal);
        vm.expectRevert(LocalMockVerifier.NotAMockProof.selector);
        mock.verifyProof(VKEY, publicValues, "");
    }

    function test_Mock_NeverAcceptsSomethingShapedLikeARealProof() public {
        bytes memory realShaped = abi.encodePacked(GROTH16_SELECTOR, new bytes(352));
        vm.expectRevert(LocalMockVerifier.NotAMockProof.selector);
        mock.verifyProof(VKEY, hex"01", realShaped);
    }

    // ------------------------------------------------------------------ escrow verifier configuration

    function test_Escrow_AcceptsMockOnlyOnTheLocalChain() public {
        AuditEscrow local = _escrow(mock);
        assertEq(address(local.VERIFIER()), address(mock));

        vm.chainId(8453);
        vm.expectRevert(AuditEscrow.MockVerifierNotAllowed.selector);
        _escrow(mock);
    }

    function test_Escrow_RejectsPermissiveMockOffTheLocalChain() public {
        PermissiveMockVerifier permissive = new PermissiveMockVerifier();
        _escrow(permissive); // fine on 31337

        vm.chainId(1);
        vm.expectRevert(AuditEscrow.MockVerifierNotAllowed.selector);
        _escrow(permissive);
    }

    function test_Escrow_AcceptsTheRealVerifierOnAnyChain() public {
        vm.chainId(8453);
        AuditEscrow production = _escrow(ISP1Verifier(address(groth16)));
        assertEq(address(production.VERIFIER()), address(groth16));
        assertEq(production.PROGRAM_VKEY(), VKEY);
    }

    function test_Escrow_ConstructorValidation() public {
        vm.expectRevert(AuditEscrow.ZeroAddress.selector);
        new AuditEscrow(ISP1Verifier(address(0)), VKEY, operator, treasury, arbiter);
        vm.expectRevert(AuditEscrow.ZeroAddress.selector);
        new AuditEscrow(mock, VKEY, address(0), treasury, arbiter);
        vm.expectRevert(AuditEscrow.ZeroAddress.selector);
        new AuditEscrow(mock, VKEY, operator, address(0), arbiter);
        vm.expectRevert(AuditEscrow.ZeroAddress.selector);
        new AuditEscrow(mock, VKEY, operator, treasury, address(0));
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.InvalidTerms.selector, "verifier"));
        new AuditEscrow(ISP1Verifier(makeAddr("eoa")), VKEY, operator, treasury, arbiter);
        vm.expectRevert(abi.encodeWithSelector(AuditEscrow.InvalidTerms.selector, "verifier"));
        new AuditEscrow(mock, bytes32(0), operator, treasury, arbiter);
    }

    function test_Escrow_ConfigurationIsImmutable() public {
        AuditEscrow escrow = _escrow(mock);
        assertEq(address(escrow.VERIFIER()), address(mock));
        assertEq(escrow.PROGRAM_VKEY(), VKEY);
        assertEq(escrow.OPERATOR(), operator);
        assertEq(escrow.TREASURY(), treasury);
        assertEq(escrow.ARBITER(), arbiter);
        // Immutables live in the bytecode: the contract has no storage slot for any of them.
        for (uint256 slot = 0; slot < 16; ++slot) {
            bytes32 value = vm.load(address(escrow), bytes32(slot));
            assertTrue(value != bytes32(uint256(uint160(address(mock)))) && value != VKEY);
        }
    }

    // ------------------------------------------------------------------ real Groth16 verifier

    function test_Groth16_IsTheVersionTheProverTargets() public view {
        assertEq(groth16.VERSION(), "v6.1.0");
        // sha256 of sp1-verifier 6.10.0's groth16_vk.bin; bzprove prints its first four bytes.
        assertEq(groth16.VERIFIER_HASH(), 0x4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696);
        assertEq(bytes4(groth16.VERIFIER_HASH()), GROTH16_SELECTOR);
        assertEq(groth16.VK_ROOT(), 0x002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352);
    }

    function _forged(uint256 exitCode, bytes32 vkRoot, uint256 nonce, uint256[8] memory points)
        private
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(GROTH16_SELECTOR, abi.encode(exitCode, vkRoot, nonce, points));
    }

    function test_Groth16_RejectsAMockSeal() public {
        bytes memory publicValues = hex"01";
        bytes memory seal = mock.mockProof(VKEY, publicValues);
        vm.expectRevert(
            abi.encodeWithSelector(SP1Verifier.WrongVerifierSelector.selector, mock.MOCK_PROOF_PREFIX(), GROTH16_SELECTOR)
        );
        groth16.verifyProof(VKEY, publicValues, seal);
    }

    // In the tests below the forged proof is built before `vm.expectRevert`, which applies to
    // the very next call (and `groth16.VK_ROOT()` is a call).

    function test_Groth16_RejectsWrongExitCodeAndVkRoot() public {
        uint256[8] memory points = [uint256(1), 2, 3, 4, 5, 6, 7, 8];
        bytes memory badExit = _forged(1, groth16.VK_ROOT(), 0, points);
        vm.expectRevert(SP1Verifier.InvalidExitCode.selector);
        groth16.verifyProof(VKEY, hex"01", badExit);

        bytes memory badRoot = _forged(0, bytes32(uint256(1)), 0, points);
        vm.expectRevert(SP1Verifier.InvalidVkRoot.selector);
        groth16.verifyProof(VKEY, hex"01", badRoot);
    }

    function test_Groth16_RejectsAForgedProof() public {
        // Well-formed envelope, but the proof points are not a valid Groth16 proof.
        uint256[8] memory points = [uint256(1), 2, 3, 4, 5, 6, 7, 8];
        bytes memory forged = _forged(0, groth16.VK_ROOT(), 0, points);
        vm.expectRevert();
        groth16.verifyProof(VKEY, hex"01", forged);
    }

    function testFuzz_Groth16_RejectsRandomProofs(bytes32 vkey, bytes calldata publicValues, uint256[8] memory points, uint256 nonce)
        public
    {
        bytes memory forged = _forged(0, groth16.VK_ROOT(), nonce, points);
        vm.expectRevert();
        groth16.verifyProof(vkey, publicValues, forged);
    }

    function test_Groth16_PublicValuesDigestIsSha256MaskedTo253Bits() public view {
        bytes memory publicValues = abi.encode(uint256(42));
        assertEq(groth16.hashPublicValues(publicValues), sha256(publicValues) & bytes32(uint256((1 << 253) - 1)));
    }

    // ------------------------------------------------------------------ escrow with the real verifier

    function test_EscrowWithRealVerifier_RejectsMockAndForgedProofs() public {
        AuditEscrow escrow = _escrow(ISP1Verifier(address(groth16)));
        address controller = makeAddr("controller");
        address claimant = makeAddr("claimant");
        address donor = makeAddr("donor");
        vm.deal(donor, 100 ether);

        uint64 fundingDeadline = uint64(block.timestamp + 7 days);
        uint16[5] memory tierBps = [uint16(0), 100, 500, 1500, 4000];
        AuditEscrow.Terms memory terms = AuditEscrow.Terms({
            repoCommit: keccak256("commit"),
            target: makeAddr("target"),
            targetChainId: 31337,
            token: address(0),
            goal: 1 ether,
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
        uint256 id = escrow.createRequest(terms, "");
        ProofTypes.InvariantSpec[] memory specs = new ProofTypes.InvariantSpec[](1);
        specs[0] = ProofTypes.InvariantSpec({selector: 0x0c6e5d5a, tier: 4});
        vm.prank(operator);
        escrow.setController(id, controller);
        vm.prank(controller);
        escrow.registerPact(id, keccak256("setup"), keccak256("code"), specs);
        vm.prank(donor);
        escrow.donate{value: 1 ether}(id, 1 ether);

        bytes32 commitment = keccak256("commitment");
        ProofTypes.PublicValues memory pv = ProofTypes.PublicValues({
            chainId: block.chainid,
            escrow: address(escrow),
            requestId: id,
            targetCodeHash: keccak256("code"),
            setupHash: keccak256("setup"),
            invariantsHash: ProofTypes.invariantsHash(specs),
            invariantId: 0,
            claimant: claimant,
            exploitCommitment: commitment
        });
        bytes memory publicValues = abi.encode(pv);
        // A single-leaf "tree": the root is the leaf and the path is empty.
        bytes32 root = ProofTypes.findingLeaf(commitment, 0);

        vm.startPrank(operator);
        escrow.startAudit(id, claimant);
        escrow.commitReport(id, keccak256("report"), root, bytes32(0));
        vm.stopPrank();
        vm.prank(controller);
        escrow.acknowledge(id);
        vm.warp(escrow.getRequest(id).disclosureAt);

        // Everything about the submission is right except that there is no real proof.
        bytes memory seal = mock.mockProof(VKEY, publicValues);
        vm.expectRevert(
            abi.encodeWithSelector(SP1Verifier.WrongVerifierSelector.selector, mock.MOCK_PROOF_PREFIX(), GROTH16_SELECTOR)
        );
        escrow.submitFinding(id, publicValues, seal, new bytes32[](0));

        uint256[8] memory points = [uint256(1), 2, 3, 4, 5, 6, 7, 8];
        bytes memory forged = _forged(0, groth16.VK_ROOT(), 0, points);
        vm.expectRevert();
        escrow.submitFinding(id, publicValues, forged, new bytes32[](0));

        assertEq(escrow.findingCount(id), 0);
        assertFalse(escrow.commitmentUsed(commitment));
    }
}
