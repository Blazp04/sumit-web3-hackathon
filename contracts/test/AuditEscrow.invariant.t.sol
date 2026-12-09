// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {AuditEscrow} from "../src/AuditEscrow.sol";
import {MockUSDC} from "../src/MockUSDC.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {LocalMockVerifier} from "../src/verifiers/LocalMockVerifier.sol";

/// @dev Drives several requests through random interleavings of every escrow action.
contract EscrowHandler is Test {
    bytes32 internal constant VKEY = keccak256("test-program-vkey");
    uint256 internal constant MAX_REQUESTS = 3;
    uint256 internal constant FINDINGS = 4;

    AuditEscrow public escrow;
    MockUSDC public usdc;
    LocalMockVerifier public verifier;
    address public operator;
    address public arbiter;
    address public controller = makeAddr("controller");
    address public claimant = makeAddr("claimant");
    address[4] public actors;

    uint256[] public ids;
    mapping(uint256 => bytes32) public termsHash;
    mapping(uint256 => uint8) public highestPhase;
    bool public phaseWentBackwards;
    // Coverage counters: how often the late phases were actually reached.
    uint256 public settlements;
    uint256 public rewardsPaid;
    uint256 public refundsPaid;

    constructor(AuditEscrow escrow_, MockUSDC usdc_, LocalMockVerifier verifier_, address operator_, address arbiter_) {
        escrow = escrow_;
        usdc = usdc_;
        verifier = verifier_;
        operator = operator_;
        arbiter = arbiter_;
        for (uint256 i = 0; i < actors.length; ++i) {
            actors[i] = makeAddr(string.concat("actor-", vm.toString(i)));
            usdc.mint(actors[i], 1e15);
            vm.prank(actors[i]);
            usdc.approve(address(escrow), type(uint256).max);
        }
    }

    function count() external view returns (uint256) {
        return ids.length;
    }

    // ------------------------------------------------------------------ helpers

    function _pick(uint256 seed) private view returns (uint256) {
        return ids[seed % ids.length];
    }

    function _specs() private pure returns (ProofTypes.InvariantSpec[] memory specs) {
        specs = new ProofTypes.InvariantSpec[](FINDINGS);
        for (uint8 i = 0; i < FINDINGS; ++i) {
            specs[i] = ProofTypes.InvariantSpec({selector: bytes4(keccak256(abi.encode("inv", i))), tier: 4 - i});
        }
    }

    function _key(uint256 id, uint256 index) private pure returns (bytes32) {
        return keccak256(abi.encode("handler-commitment", id, index));
    }

    function _leaves(uint256 id) private pure returns (bytes32[] memory leaves) {
        leaves = new bytes32[](FINDINGS);
        for (uint256 i = 0; i < FINDINGS; ++i) {
            leaves[i] = ProofTypes.findingLeaf(_key(id, i), uint32(i));
        }
    }

    function _pair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    function _track() private {
        for (uint256 i = 0; i < ids.length; ++i) {
            uint8 phase = uint8(escrow.phaseOf(ids[i]));
            if (phase < highestPhase[ids[i]]) phaseWentBackwards = true;
            highestPhase[ids[i]] = phase;
        }
    }

    modifier tracked() {
        if (ids.length == 0) return;
        _;
        _track();
    }

    // ------------------------------------------------------------------ actions

    function createRequest(uint128 goal, uint16 baseFeeBps, bool fixBounty) external {
        if (ids.length >= MAX_REQUESTS) return;
        uint64 fundingDeadline = uint64(block.timestamp + 7 days);
        uint16[5] memory tierBps = [uint16(0), 100, 500, 1500, 4000];
        AuditEscrow.Terms memory t = AuditEscrow.Terms({
            repoCommit: keccak256("commit"),
            target: address(0xBEEF),
            targetChainId: 31337,
            token: address(usdc),
            goal: uint128(bound(goal, 10e6, 5_000e6)),
            minDonation: 1e6,
            fundingDeadline: fundingDeadline,
            lockDeadline: fundingDeadline + 90 days,
            startWindow: 14 days,
            ackWindow: 7 days,
            disclosureDelay: 30 days,
            challengeWindow: 3 days,
            baseFeeBps: uint16(bound(baseFeeBps, 0, 10_000)),
            tierBps: tierBps,
            leftover: fixBounty ? AuditEscrow.LeftoverPolicy.FixBounty : AuditEscrow.LeftoverPolicy.RefundProRata
        });
        uint256 id = escrow.createRequest(t, "");
        escrow.designateSponsor(id, actors[0]);
        ids.push(id);
        termsHash[id] = keccak256(abi.encode(escrow.getTerms(id)));
        vm.prank(operator);
        escrow.setController(id, controller);
        vm.prank(controller);
        escrow.registerPact(id, keccak256("setup"), keccak256("code"), _specs());
        _track();
    }

    function donate(uint256 idSeed, uint256 actorSeed, uint256 amount) external tracked {
        vm.prank(actors[actorSeed % actors.length]);
        escrow.donate(_pick(idSeed), bound(amount, 1e6, 3_000e6));
    }

    function sponsor(uint256 idSeed, uint256 actorSeed, uint256 amount) external tracked {
        vm.prank(actors[actorSeed % actors.length]);
        escrow.sponsor(_pick(idSeed), bound(amount, 1e6, 1_000e6));
    }

    function openMatching(uint256 idSeed, uint256 amount, uint256 cap) external tracked {
        vm.prank(actors[0]);
        escrow.openMatching(_pick(idSeed), bound(amount, 1e6, 1_000e6), bound(cap, 1e6, 500e6));
    }

    function warp(uint256 secs) external tracked {
        vm.warp(block.timestamp + bound(secs, 1 hours, 2 days));
    }

    function markFailed(uint256 idSeed) external tracked {
        escrow.markFailed(_pick(idSeed));
    }

    function startAudit(uint256 idSeed) external tracked {
        vm.prank(operator);
        escrow.startAudit(_pick(idSeed), claimant);
    }

    function deliver(uint256 idSeed) external tracked {
        uint256 id = _pick(idSeed);
        bytes32[] memory l = _leaves(id);
        vm.prank(operator);
        escrow.commitReport(id, keccak256("report"), _pair(_pair(l[0], l[1]), _pair(l[2], l[3])), bytes32(0));
    }

    function acknowledge(uint256 idSeed) external tracked {
        vm.prank(controller);
        escrow.acknowledge(_pick(idSeed));
    }

    function releaseBaseFee(uint256 idSeed) external tracked {
        escrow.releaseBaseFee(_pick(idSeed));
    }

    function submit(uint256 idSeed, uint256 index) external tracked {
        uint256 id = _pick(idSeed);
        index %= FINDINGS;
        bytes32[] memory l = _leaves(id);
        bytes32[] memory path = new bytes32[](2);
        path[0] = l[index ^ 1];
        path[1] = index < 2 ? _pair(l[2], l[3]) : _pair(l[0], l[1]);
        AuditEscrow.Request memory r = escrow.getRequest(id);
        bytes memory publicValues = abi.encode(
            ProofTypes.PublicValues({
                chainId: block.chainid,
                escrow: address(escrow),
                requestId: id,
                targetCodeHash: r.targetCodeHash,
                setupHash: r.setupHash,
                invariantsHash: r.invariantsHash,
                invariantId: uint32(index),
                claimant: claimant,
                exploitCommitment: _key(id, index)
            })
        );
        bytes memory proof = verifier.mockProof(VKEY, publicValues);
        escrow.submitFinding(id, publicValues, proof, path);
    }

    function adjudicate(uint256 idSeed, uint256 index, uint8 newTier, bool reject) external tracked {
        uint256 id = _pick(idSeed);
        vm.prank(arbiter);
        escrow.adjudicate(id, _key(id, index % FINDINGS), uint8(bound(newTier, 0, 4)), reject);
    }

    function finalize(uint256 idSeed, uint256 index) external tracked {
        uint256 id = _pick(idSeed);
        escrow.finalizeFinding(id, _key(id, index % FINDINGS));
    }

    function settle(uint256 idSeed, bool asOperator) external tracked {
        if (asOperator) vm.prank(operator);
        escrow.settle(_pick(idSeed));
    }

    function withdrawReward(uint256 idSeed, uint256 index) external tracked {
        uint256 id = _pick(idSeed);
        escrow.withdrawReward(id, _key(id, index % FINDINGS));
    }

    function claimRefund(uint256 idSeed, uint256 actorSeed) external tracked {
        escrow.claimRefund(_pick(idSeed), actors[actorSeed % actors.length]);
    }

    function claimLeftover(uint256 idSeed) external tracked {
        escrow.claimLeftover(_pick(idSeed));
    }

    function withdrawUnusedMatch(uint256 idSeed) external tracked {
        escrow.withdrawUnusedMatch(_pick(idSeed));
    }

    /// Takes the next sensible step of a request, so that random sequences reach settlement and
    /// payouts often. Exposed under several selectors to weight it against the single actions.
    function _advance(uint256 idSeed, uint256 index) private {
        uint256 id = _pick(idSeed);
        AuditEscrow.Phase phase = escrow.phaseOf(id);
        AuditEscrow.Request memory r = escrow.getRequest(id);
        if (phase == AuditEscrow.Phase.Open) {
            uint256 goal = escrow.getTerms(id).goal; // read first: a prank covers only the next call
            vm.prank(actors[index % actors.length]);
            escrow.donate(id, goal);
        } else if (phase == AuditEscrow.Phase.Funded) {
            vm.prank(operator);
            escrow.startAudit(id, claimant);
        } else if (phase == AuditEscrow.Phase.Auditing) {
            this.deliver(idSeed);
        } else if (phase == AuditEscrow.Phase.Delivered) {
            vm.prank(controller);
            escrow.acknowledge(id);
        } else if (phase == AuditEscrow.Phase.Acknowledged || phase == AuditEscrow.Phase.Disclosed) {
            if (block.timestamp < r.disclosureAt) {
                vm.warp(r.disclosureAt);
            } else if (index % 4 < 2) {
                this.submit(idSeed, index / 4);
            } else if (index % 4 == 2) {
                vm.warp(block.timestamp + 3 days + 1);
                for (uint256 i = 0; i < FINDINGS; ++i) {
                    try escrow.finalizeFinding(id, _key(id, i)) {} catch {}
                }
            } else {
                vm.prank(operator);
                try escrow.settle(id) {
                    ++settlements;
                } catch {}
            }
        } else {
            // Settled or Failed: pull every payout that exists.
            for (uint256 i = 0; i < FINDINGS; ++i) {
                try escrow.withdrawReward(id, _key(id, i)) {
                    ++rewardsPaid;
                } catch {}
            }
            for (uint256 i = 0; i < actors.length; ++i) {
                try escrow.claimRefund(id, actors[i]) {
                    ++refundsPaid;
                } catch {}
            }
            try escrow.claimLeftover(id) {} catch {}
            try escrow.withdrawUnusedMatch(id) {} catch {}
            try escrow.releaseBaseFee(id) {} catch {}
        }
    }

    function advance(uint256 idSeed, uint256 index) external tracked {
        _advance(idSeed, index);
    }

    function advanceAgain(uint256 idSeed, uint256 index) external tracked {
        _advance(idSeed, index);
    }

    function advanceOnceMore(uint256 idSeed, uint256 index) external tracked {
        _advance(idSeed, index);
    }

    function advanceYetAgain(uint256 idSeed, uint256 index) external tracked {
        _advance(idSeed, index);
    }
}

/// @notice Stateful invariants of the escrow's accounting and lifecycle. Mock verifier.
contract AuditEscrowInvariantTest is Test {
    AuditEscrow internal escrow;
    MockUSDC internal usdc;
    EscrowHandler internal handler;

    function setUp() public {
        usdc = new MockUSDC();
        LocalMockVerifier verifier = new LocalMockVerifier();
        address operator = makeAddr("operator");
        address arbiter = makeAddr("arbiter");
        escrow = new AuditEscrow(verifier, keccak256("test-program-vkey"), operator, makeAddr("treasury"), arbiter);
        handler = new EscrowHandler(escrow, usdc, verifier, operator, arbiter);
        targetContract(address(handler));
    }

    /// The handler's driver really walks a request to settlement and payouts, so the invariants
    /// below are exercised on the late phases and not only on funding.
    function test_Driver_ReachesSettlementAndPayouts() public {
        handler.createRequest(1_000e6, 3000, false);
        for (uint256 step = 0; step < 5; ++step) {
            handler.advance(0, 0); // fund, start, deliver, acknowledge, warp to disclosure
        }
        handler.advance(0, 0); // submit finding 0
        handler.advance(0, 4); // submit finding 1
        handler.advance(0, 2); // finalize
        handler.advance(0, 3); // settle
        handler.advance(0, 0); // payouts
        assertEq(handler.settlements(), 1);
        assertEq(handler.rewardsPaid(), 2);
        assertGt(handler.refundsPaid(), 0);
        invariant_BalanceEqualsOutstandingLiabilities();
        invariant_SettledRequestsSplitTheBonusPoolExactly();
    }

    /// The escrow holds exactly what it still owes: nothing leaks out, nothing is stranded
    /// beyond what the books say.
    function invariant_BalanceEqualsOutstandingLiabilities() public view {
        uint256 owed;
        for (uint256 i = 0; i < handler.count(); ++i) {
            AuditEscrow.Request memory r = escrow.getRequest(handler.ids(i));
            owed += uint256(r.collected) - r.paidOut + r.matchPool;
        }
        assertEq(usdc.balanceOf(address(escrow)), owed);
    }

    function invariant_NeverPaysOutMoreThanCollected() public view {
        for (uint256 i = 0; i < handler.count(); ++i) {
            AuditEscrow.Request memory r = escrow.getRequest(handler.ids(i));
            assertLe(r.paidOut, r.collected);
        }
    }

    function invariant_SettledRequestsSplitTheBonusPoolExactly() public view {
        for (uint256 i = 0; i < handler.count(); ++i) {
            AuditEscrow.Request memory r = escrow.getRequest(handler.ids(i));
            if (r.phase != AuditEscrow.Phase.Settled) continue;
            assertEq(uint256(r.rewardBudget) + r.leftover, uint256(r.collected) - r.baseFee);
            assertLe(r.rewardBudget, r.totalNominal);
            assertEq(r.pendingFindings, 0);
        }
    }

    function invariant_BaseFeeIsNeverPaidWithoutADeliveredReport() public view {
        for (uint256 i = 0; i < handler.count(); ++i) {
            AuditEscrow.Request memory r = escrow.getRequest(handler.ids(i));
            if (r.baseFeePaid) assertTrue(r.reportCommitment != bytes32(0));
            if (r.phase == AuditEscrow.Phase.Failed) assertFalse(r.baseFeePaid);
        }
    }

    function invariant_PhasesOnlyMoveForward() public view {
        assertFalse(handler.phaseWentBackwards());
    }

    function invariant_TermsNeverChange() public view {
        for (uint256 i = 0; i < handler.count(); ++i) {
            uint256 id = handler.ids(i);
            assertEq(keccak256(abi.encode(escrow.getTerms(id))), handler.termsHash(id));
        }
    }
}
