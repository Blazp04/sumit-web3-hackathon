// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {AuditEscrow} from "../../src/AuditEscrow.sol";
import {MockUSDC} from "../../src/MockUSDC.sol";
import {ProofTypes} from "../../src/libraries/ProofTypes.sol";
import {LocalMockVerifier} from "../../src/verifiers/LocalMockVerifier.sol";

/// @notice Shared setup and helpers for the escrow tests.
/// @dev Every test built on this base uses `LocalMockVerifier`: the proofs are MOCK seals, not
///      cryptographic proofs. Tests against the real Groth16 verifier live in
///      `Verifiers.t.sol` and `Groth16Fixture.t.sol`.
abstract contract EscrowTestBase is Test {
    uint256 internal constant USDC = 1e6;
    uint128 internal constant GOAL = 1_000e6;
    bytes32 internal constant VKEY = keccak256("test-program-vkey");
    bytes32 internal constant SETUP_HASH = keccak256("test-setup");
    bytes32 internal constant TARGET_CODE_HASH = keccak256("test-target-code");
    uint256 internal constant TREE_SIZE = 8;

    address internal operator = makeAddr("operator");
    address internal treasury = makeAddr("treasury");
    address internal arbiter = makeAddr("arbiter");
    address internal requester = makeAddr("requester");
    address internal controller = makeAddr("controller");
    address internal donorA = makeAddr("donorA");
    address internal donorB = makeAddr("donorB");
    address internal sponsorAcct = makeAddr("sponsor");
    address internal claimant = makeAddr("claimant");
    address internal relayer = makeAddr("relayer");
    address internal stranger = makeAddr("stranger");
    address internal target = makeAddr("target");

    MockUSDC internal usdc;
    LocalMockVerifier internal verifier;
    AuditEscrow internal escrow;

    function setUp() public virtual {
        usdc = new MockUSDC();
        verifier = new LocalMockVerifier();
        escrow = new AuditEscrow(verifier, VKEY, operator, treasury, arbiter);
        address[5] memory funded = [requester, controller, donorA, donorB, sponsorAcct];
        for (uint256 i = 0; i < funded.length; ++i) {
            usdc.mint(funded[i], 1_000_000 * USDC);
            vm.prank(funded[i]);
            usdc.approve(address(escrow), type(uint256).max);
            vm.deal(funded[i], 1_000 ether);
        }
    }

    // ------------------------------------------------------------------ terms and pact

    function _terms(address token) internal view returns (AuditEscrow.Terms memory t) {
        uint64 fundingDeadline = uint64(block.timestamp + 7 days);
        uint16[5] memory tierBps = [uint16(0), 100, 500, 1500, 4000];
        bool native = token == address(0);
        t = AuditEscrow.Terms({
            repoCommit: keccak256("commit"),
            target: target,
            targetChainId: 31337,
            token: token,
            goal: native ? uint128(10 ether) : GOAL,
            minDonation: native ? uint128(0.01 ether) : uint128(USDC),
            fundingDeadline: fundingDeadline,
            lockDeadline: fundingDeadline + 14 days + 7 days + 30 days + 3 days + 30 days,
            startWindow: 14 days,
            ackWindow: 7 days,
            disclosureDelay: 30 days,
            challengeWindow: 3 days,
            baseFeeBps: 3000,
            tierBps: tierBps,
            leftover: AuditEscrow.LeftoverPolicy.RefundProRata
        });
    }

    /// @dev Five invariants, one per tier: ids 0..4 map to critical, high, medium, low, informational.
    function _specs() internal pure returns (ProofTypes.InvariantSpec[] memory specs) {
        specs = new ProofTypes.InvariantSpec[](5);
        for (uint8 i = 0; i < 5; ++i) {
            specs[i] = ProofTypes.InvariantSpec({selector: bytes4(keccak256(abi.encode("inv", i))), tier: 4 - i});
        }
    }

    /// @dev Creates a request and names `sponsorAcct` as the account that may open matching.
    function _create(AuditEscrow.Terms memory t) internal returns (uint256 id) {
        vm.startPrank(requester);
        id = escrow.createRequest(t, "ipfs://meta");
        escrow.designateSponsor(id, sponsorAcct);
        vm.stopPrank();
    }

    function _registerPact(uint256 id, ProofTypes.InvariantSpec[] memory specs) internal {
        vm.prank(operator);
        escrow.setController(id, controller);
        vm.prank(controller);
        escrow.registerPact(id, SETUP_HASH, TARGET_CODE_HASH, specs);
    }

    function _createWithPact(address token) internal returns (uint256 id) {
        id = _create(_terms(token));
        _registerPact(id, _specs());
    }

    function _donate(uint256 id, address from, uint256 amount) internal {
        bool native = escrow.getTerms(id).token == address(0);
        vm.prank(from);
        escrow.donate{value: native ? amount : 0}(id, amount);
    }

    /// @dev donorA gives 60% of the goal, donorB 40%.
    function _fund(uint256 id) internal {
        uint256 goal = escrow.getTerms(id).goal;
        _donate(id, donorA, (goal * 6) / 10);
        _donate(id, donorB, goal - (goal * 6) / 10);
    }

    // ------------------------------------------------------------------ lifecycle shortcuts

    function _toAuditing(address token) internal returns (uint256 id) {
        id = _createWithPact(token);
        _fund(id);
        vm.prank(operator);
        escrow.startAudit(id, claimant);
    }

    function _deliver(uint256 id, bytes32 root) internal {
        vm.prank(operator);
        escrow.commitReport(id, _reportCommitment(), root, keccak256("run"));
    }

    function _toAcknowledged(address token, bytes32 root) internal returns (uint256 id) {
        id = _toAuditing(token);
        _deliver(id, root);
        vm.prank(controller);
        escrow.acknowledge(id);
    }

    /// @dev Request acknowledged and the clock moved to the disclosure date.
    function _toDisclosure(address token, bytes32 root) internal returns (uint256 id) {
        id = _toAcknowledged(token, root);
        vm.warp(escrow.getRequest(id).disclosureAt);
    }

    function _reportCommitment() internal pure returns (bytes32) {
        return ProofTypes.reportCommitment(keccak256("summary"), keccak256("technical"), keccak256("report-salt"));
    }

    function _phase(uint256 id) internal view returns (AuditEscrow.Phase) {
        return escrow.phaseOf(id);
    }

    function _balance(address token, address who) internal view returns (uint256) {
        return token == address(0) ? who.balance : usdc.balanceOf(who);
    }

    // ------------------------------------------------------------------ findings

    function _commitment(uint256 n) internal pure returns (bytes32) {
        return keccak256(abi.encode("scenario-commitment", n));
    }

    function _pv(uint256 id, bytes32 commitment, uint32 invariantId)
        internal
        view
        returns (ProofTypes.PublicValues memory)
    {
        return ProofTypes.PublicValues({
            chainId: block.chainid,
            escrow: address(escrow),
            requestId: id,
            targetCodeHash: TARGET_CODE_HASH,
            setupHash: SETUP_HASH,
            invariantsHash: ProofTypes.invariantsHash(_specs()),
            invariantId: invariantId,
            claimant: claimant,
            exploitCommitment: commitment
        });
    }

    /// @dev Fixed-size tree: real findings in the first slots, deterministic padding after them.
    function _leaves(bytes32[] memory commitments, uint32[] memory invariantIds)
        internal
        pure
        returns (bytes32[] memory leaves)
    {
        leaves = new bytes32[](TREE_SIZE);
        for (uint256 i = 0; i < TREE_SIZE; ++i) {
            leaves[i] = i < commitments.length
                ? ProofTypes.findingLeaf(commitments[i], invariantIds[i])
                : keccak256(abi.encode("padding", i));
        }
    }

    function _hashPair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    function _root(bytes32[] memory leaves) internal pure returns (bytes32) {
        bytes32[] memory layer = leaves;
        while (layer.length > 1) {
            bytes32[] memory next = new bytes32[](layer.length / 2);
            for (uint256 i = 0; i < next.length; ++i) {
                next[i] = _hashPair(layer[2 * i], layer[2 * i + 1]);
            }
            layer = next;
        }
        return layer[0];
    }

    function _merkleProof(bytes32[] memory leaves, uint256 index) internal pure returns (bytes32[] memory proof) {
        uint256 depth;
        for (uint256 n = leaves.length; n > 1; n /= 2) {
            ++depth;
        }
        proof = new bytes32[](depth);
        bytes32[] memory layer = leaves;
        for (uint256 d = 0; d < depth; ++d) {
            proof[d] = layer[index ^ 1];
            bytes32[] memory next = new bytes32[](layer.length / 2);
            for (uint256 i = 0; i < next.length; ++i) {
                next[i] = _hashPair(layer[2 * i], layer[2 * i + 1]);
            }
            layer = next;
            index /= 2;
        }
    }

    /// @dev Tree with findings `0..count-1`: commitment `_commitment(i)` against invariant `i`.
    function _standardLeaves(uint256 count) internal pure returns (bytes32[] memory) {
        bytes32[] memory commitments = new bytes32[](count);
        uint32[] memory ids = new uint32[](count);
        for (uint256 i = 0; i < count; ++i) {
            commitments[i] = _commitment(i);
            ids[i] = uint32(i);
        }
        return _leaves(commitments, ids);
    }

    function _submitAs(address sender, uint256 id, ProofTypes.PublicValues memory pv, bytes32[] memory merkleProof)
        internal
    {
        bytes memory publicValues = abi.encode(pv);
        bytes memory proof = verifier.mockProof(VKEY, publicValues);
        vm.prank(sender);
        escrow.submitFinding(id, publicValues, proof, merkleProof);
    }

    /// @dev Submits standard finding `index` (invariant `index`) of a `_standardLeaves` tree.
    function _submitStandard(uint256 id, bytes32[] memory leaves, uint256 index) internal {
        _submitAs(relayer, id, _pv(id, _commitment(index), uint32(index)), _merkleProof(leaves, index));
    }

    function _finalize(uint256 id, uint256 index) internal {
        escrow.finalizeFinding(id, _commitment(index));
    }

    function _passChallengeWindow(uint256 id) internal {
        vm.warp(block.timestamp + escrow.getTerms(id).challengeWindow + 1);
    }

    function _reveal(uint256 id) internal {
        escrow.revealReport(id, keccak256("summary"), keccak256("technical"), keccak256("report-salt"));
    }
}
