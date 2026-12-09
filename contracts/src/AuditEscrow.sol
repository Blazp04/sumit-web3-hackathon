// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";

import {ISP1Verifier} from "./interfaces/ISP1Verifier.sol";
import {ProofTypes} from "./libraries/ProofTypes.sol";
import {FindingsTree} from "./libraries/FindingsTree.sol";

/// @title AuditEscrow
/// @notice Community-funded smart contract audits with ZK-verified, severity-tiered rewards.
///
/// A request moves through a fixed lifecycle:
///
///   Open -> Funded -> Auditing -> Delivered -> Acknowledged -> Disclosed -> Settled
///      \-> Failed (goal missed, audit never started, or nothing delivered by the lock deadline)
///
/// Money rules, all snapshotted in `Terms` when the request is created:
/// - the base fee is a share of the collected funds, released once the report is acknowledged
///   (or the acknowledgement window lapses);
/// - each finding earns a fixed share of the funding goal, chosen by the tier that was
///   registered for the violated invariant before the audit started, never by the prover;
/// - rewards are paid out of the bonus pool (collected minus base fee) and scaled down
///   proportionally if they would exceed it;
/// - whatever is left goes back to contributors pro rata (or to the controller as a fix bounty
///   if the request was opened that way).
///
/// Nothing here depends on the BreachZero backend staying alive: every timeout can be triggered
/// by anyone, all payouts are pulled one account at a time, and there are no loops over
/// contributors.
contract AuditEscrow is ReentrancyGuard {
    using SafeERC20 for IERC20;
    using SafeCast for uint256;

    // ------------------------------------------------------------------ types

    enum Phase {
        None,
        Open,
        Funded,
        Auditing,
        Delivered,
        Acknowledged,
        Disclosed,
        Settled,
        Failed
    }

    /// @notice What happens to the bonus pool that findings did not claim.
    enum LeftoverPolicy {
        RefundProRata,
        FixBounty
    }

    enum FindingStatus {
        None,
        Pending,
        Rejected,
        Finalized
    }

    /// @notice Request parameters. Fixed at creation; nothing here can change afterwards.
    struct Terms {
        /// Repository commit under audit.
        bytes32 repoCommit;
        /// Target contract (zero for code that is not deployed yet) and the chain it lives on.
        address target;
        uint64 targetChainId;
        /// Funding currency: zero address for the native token, otherwise an ERC-20.
        address token;
        uint128 goal;
        uint128 minDonation;
        uint64 fundingDeadline;
        /// After this moment anyone can settle, with or without the operator.
        uint64 lockDeadline;
        /// Time after `fundingDeadline` for the audit to start before the request fails.
        uint32 startWindow;
        /// Time the controller has to acknowledge a delivered report.
        uint32 ackWindow;
        /// Embargo between acknowledgement and public disclosure.
        uint32 disclosureDelay;
        /// Time the arbiter has to challenge a submitted finding.
        uint32 challengeWindow;
        /// Base fee in basis points of the collected funds.
        uint16 baseFeeBps;
        /// Reward per tier in basis points of the goal: informational, low, medium, high, critical.
        uint16[5] tierBps;
        LeftoverPolicy leftover;
    }

    struct Request {
        address requester;
        /// Project controller, attested by the operator. Signs the pact and acknowledges delivery.
        address controller;
        /// Reward recipient, fixed when the audit starts. Proofs must commit to this address.
        address claimant;
        Phase phase;
        bool pactRegistered;
        bool baseFeePaid;
        bool reportRevealed;
        bool leftoverClaimed;
        // --- pact (registered before the audit) ---
        bytes32 setupHash;
        bytes32 invariantsHash;
        bytes32 targetCodeHash;
        // --- delivery ---
        bytes32 reportCommitment;
        bytes32 findingsRoot;
        bytes32 runHash;
        uint64 ackDeadline;
        uint64 disclosureAt;
        // --- accounting, in `Terms.token` units ---
        uint128 collected;
        uint128 baseFee;
        uint128 totalNominal;
        uint128 rewardBudget;
        uint128 leftover;
        uint128 paidOut;
        uint32 pendingFindings;
        // --- matching pool ---
        address matchSponsor;
        uint128 matchPool;
        uint128 matchPerAddressCap;
    }

    struct Finding {
        FindingStatus status;
        uint8 tier;
        bool paid;
        uint32 invariantId;
        uint64 challengeEnd;
        address claimant;
        uint128 nominal;
    }

    /// @notice A finding as returned by the public registry.
    struct DisclosedFinding {
        uint256 requestId;
        bytes32 key;
        Finding finding;
    }

    // ------------------------------------------------------------------ constants

    uint256 public constant LOCAL_CHAIN_ID = 31337;
    uint256 internal constant BPS = 10_000;
    /// @notice Longest time a request may run from creation to its lock deadline.
    uint256 public constant MAX_REQUEST_DURATION = 730 days;

    /// @notice SP1 verifier (Groth16 verifier or gateway). Immutable for this escrow.
    ISP1Verifier public immutable VERIFIER;
    /// @notice Verification key of the BreachZero guest program. Immutable for this escrow.
    bytes32 public immutable PROGRAM_VKEY;
    /// @notice BreachZero backend key: attests controllers, starts audits, commits reports.
    address public immutable OPERATOR;
    /// @notice Receives base fees.
    address public immutable TREASURY;
    /// @notice May reject or downgrade a finding during its challenge window.
    address public immutable ARBITER;

    // ------------------------------------------------------------------ storage

    uint256 public requestCount;

    mapping(uint256 => Terms) internal _terms;
    mapping(uint256 => Request) internal _requests;
    /// @dev One byte per registered invariant: its reward tier.
    mapping(uint256 => bytes) internal _invariantTiers;
    mapping(uint256 => mapping(address => uint256)) public contributionOf;
    mapping(uint256 => mapping(address => uint256)) public matchedOf;
    mapping(uint256 => mapping(address => bool)) public refundClaimed;
    mapping(uint256 => mapping(bytes32 => Finding)) internal _findings;
    mapping(uint256 => bytes32[]) internal _findingKeys;
    mapping(uint256 => mapping(uint32 => bool)) public invariantClaimed;
    /// @notice Nullifier: a scenario commitment can be submitted once, in any request.
    mapping(bytes32 => bool) public commitmentUsed;
    mapping(address => uint256[]) internal _requestsByTarget;

    // ------------------------------------------------------------------ events

    event RequestCreated(
        uint256 indexed id,
        address indexed requester,
        address indexed target,
        address token,
        uint256 goal,
        bytes32 repoCommit,
        string metadataURI
    );
    event ControllerVerified(uint256 indexed id, address indexed controller);
    event PactRegistered(
        uint256 indexed id, bytes32 setupHash, bytes32 invariantsHash, bytes32 targetCodeHash, uint256 invariants
    );
    event Donated(uint256 indexed id, address indexed from, uint256 amount, uint256 matched);
    event Sponsored(uint256 indexed id, address indexed sponsor, uint256 amount);
    event MatchSponsorDesignated(uint256 indexed id, address indexed sponsor);
    event MatchingOpened(uint256 indexed id, address indexed sponsor, uint256 pool, uint256 perAddressCap);
    event UnusedMatchReturned(uint256 indexed id, address indexed sponsor, uint256 amount);
    event Funded(uint256 indexed id, uint256 collected, uint256 baseFee);
    event AuditStarted(uint256 indexed id, address indexed claimant);
    event ReportCommitted(
        uint256 indexed id, bytes32 reportCommitment, bytes32 findingsRoot, bytes32 runHash, uint64 ackDeadline
    );
    event Acknowledged(uint256 indexed id, address indexed by, uint64 disclosureAt);
    event BaseFeeReleased(uint256 indexed id, uint256 amount);
    event DisclosureOpened(uint256 indexed id);
    event FindingSubmitted(
        uint256 indexed id,
        bytes32 indexed key,
        uint32 invariantId,
        uint8 tier,
        address indexed claimant,
        uint64 challengeEnd
    );
    event FindingAdjusted(uint256 indexed id, bytes32 indexed key, uint8 newTier, bool rejected);
    event FindingFinalized(uint256 indexed id, bytes32 indexed key, address indexed claimant, uint256 nominal);
    event ReportRevealed(uint256 indexed id, bytes32 summaryHash, bytes32 technicalHash);
    event ReportURIPublished(uint256 indexed id, string uri);
    event Settled(uint256 indexed id, uint256 rewardBudget, uint256 leftover);
    event RewardPaid(uint256 indexed id, bytes32 indexed key, address indexed claimant, uint256 amount);
    event Refunded(uint256 indexed id, address indexed to, uint256 amount);
    event LeftoverClaimed(uint256 indexed id, address indexed to, uint256 amount);
    event RequestFailed(uint256 indexed id);

    // ------------------------------------------------------------------ errors

    error ZeroAddress();
    error MockVerifierNotAllowed();
    error NotOperator();
    error NotController();
    error NotArbiter();
    error InvalidTerms(string reason);
    error WrongPhase(Phase current);
    error ControllerLocked();
    error ControllerReceivedMatching();
    error PactAlreadyRegistered();
    error InvalidPact();
    error FundingClosed();
    error BelowMinimumDonation();
    error ValueMismatch();
    error MatchingAlreadyOpen();
    error NotRequesterOrOperator();
    error NotDesignatedSponsor();
    error TargetCodeMismatch();
    error ReportNotRevealed();
    error NothingToWithdraw();
    error NotFailedYet();
    error StartWindowElapsed();
    error ControllerNotVerified();
    error PactNotRegistered();
    error InvalidCommitment();
    error DeliveryTooLate();
    error AckWindowOpen();
    error BaseFeeAlreadyPaid();
    error DisclosureNotReached();
    error SubmissionsClosed();
    error WrongChain();
    error WrongEscrow();
    error WrongRequest();
    error WrongTargetCodeHash();
    error WrongSetupHash();
    error WrongInvariantsHash();
    error UnknownInvariant();
    error WrongClaimant();
    error NotInFindingsTree();
    error CommitmentAlreadyUsed();
    error InvariantAlreadyClaimed();
    error FindingNotPending();
    error ChallengeWindowClosed();
    error ChallengeWindowOpen();
    error TierNotLower();
    error ReportAlreadyRevealed();
    error ReportMismatch();
    error SettlementNotAllowed();
    error FindingsPending();
    error NotSettled();
    error FindingNotFinalized();
    error RewardAlreadyPaid();
    error RefundAlreadyClaimed();
    error NoRefund();
    error TransferFailed();
    error AccountingError();

    // ------------------------------------------------------------------ construction

    /// @param verifier SP1 verifier that checks proofs for this escrow.
    /// @param programVKey Verification key of the guest program (`bzprove vkey`).
    /// @dev A mock verifier is only accepted on the local chain 31337. On every other chain the
    ///      constructor rejects verifiers that carry the mock marker or accept an empty proof.
    constructor(ISP1Verifier verifier, bytes32 programVKey, address operator, address treasury, address arbiter) {
        if (address(verifier) == address(0) || operator == address(0) || treasury == address(0) || arbiter == address(0))
        {
            revert ZeroAddress();
        }
        if (address(verifier).code.length == 0 || programVKey == bytes32(0)) revert InvalidTerms("verifier");
        if (block.chainid != LOCAL_CHAIN_ID && _looksLikeMock(verifier, programVKey)) revert MockVerifierNotAllowed();
        VERIFIER = verifier;
        PROGRAM_VKEY = programVKey;
        OPERATOR = operator;
        TREASURY = treasury;
        ARBITER = arbiter;
    }

    /// @dev Detects a mock two ways: the explicit marker of `LocalMockVerifier`, and the behaviour
    ///      of permissive mocks such as Succinct's `SP1MockVerifier`, which accept an empty proof.
    function _looksLikeMock(ISP1Verifier verifier, bytes32 programVKey) private view returns (bool) {
        (bool ok, bytes memory out) = address(verifier).staticcall(abi.encodeWithSignature("IS_MOCK_VERIFIER()"));
        if (ok && out.length == 32 && abi.decode(out, (uint256)) != 0) return true;
        try verifier.verifyProof(programVKey, "", "") {
            return true;
        } catch {
            return false;
        }
    }

    modifier onlyOperator() {
        if (msg.sender != OPERATOR) revert NotOperator();
        _;
    }

    modifier onlyController(uint256 id) {
        if (msg.sender != _requests[id].controller) revert NotController();
        _;
    }

    // ------------------------------------------------------------------ request and pact

    /// @notice Opens a funding request. All parameters are final.
    function createRequest(Terms calldata t, string calldata metadataURI) external returns (uint256 id) {
        // The upper bound keeps every sum of rewards (at most 64 findings of 100% each) in range.
        if (t.goal == 0 || t.goal > type(uint120).max) revert InvalidTerms("goal");
        if (t.minDonation == 0 || t.minDonation > t.goal) revert InvalidTerms("minDonation");
        if (t.baseFeeBps > BPS) revert InvalidTerms("baseFeeBps");
        if (t.fundingDeadline <= block.timestamp) revert InvalidTerms("fundingDeadline");
        if (t.ackWindow == 0 || t.challengeWindow == 0) revert InvalidTerms("windows");
        // The normal path must fit before the lock deadline.
        if (
            uint256(t.lockDeadline)
                < uint256(t.fundingDeadline) + t.startWindow + t.ackWindow + t.disclosureDelay + t.challengeWindow
        ) revert InvalidTerms("lockDeadline");
        // Funds are never locked for an unbounded time, whatever the requester asks for.
        if (t.lockDeadline > block.timestamp + MAX_REQUEST_DURATION) revert InvalidTerms("lockDeadline");
        for (uint256 i = 0; i < 5; ++i) {
            if (t.tierBps[i] > BPS) revert InvalidTerms("tierBps");
            if (i > 0 && t.tierBps[i] < t.tierBps[i - 1]) revert InvalidTerms("tierBps order");
        }
        if (t.token != address(0) && t.token.code.length == 0) revert InvalidTerms("token");

        id = ++requestCount;
        _terms[id] = t;
        Request storage r = _requests[id];
        r.requester = msg.sender;
        r.phase = Phase.Open;
        _requestsByTarget[t.target].push(id);
        emit RequestCreated(id, msg.sender, t.target, t.token, t.goal, t.repoCommit, metadataURI);
    }

    /// @notice Operator attestation that `controller` controls the project (repository file,
    ///         owner signature; checked off-chain). Frozen once the pact is registered.
    function setController(uint256 id, address controller) external onlyOperator {
        Request storage r = _requests[id];
        if (r.phase != Phase.Open && r.phase != Phase.Funded) revert WrongPhase(r.phase);
        if (controller == address(0)) revert ZeroAddress();
        if (r.pactRegistered) revert ControllerLocked();
        // The controller must not have benefited from matching under another hat.
        if (matchedOf[id][controller] != 0) revert ControllerReceivedMatching();
        r.controller = controller;
        emit ControllerVerified(id, controller);
    }

    /// @notice Registers the scope pact: the setup, the target bytecode and the invariant list
    ///         with the reward tier of each invariant. One shot, and required before the audit.
    /// @dev `invariantsHash` is computed here from the registered list, so a proof that matches
    ///      it is bound to exactly this invariant-to-tier mapping.
    function registerPact(
        uint256 id,
        bytes32 setupHash,
        bytes32 targetCodeHash,
        ProofTypes.InvariantSpec[] calldata specs
    ) external onlyController(id) {
        Request storage r = _requests[id];
        if (r.phase != Phase.Open && r.phase != Phase.Funded) revert WrongPhase(r.phase);
        if (r.pactRegistered) revert PactAlreadyRegistered();
        if (setupHash == bytes32(0) || targetCodeHash == bytes32(0)) revert InvalidPact();
        // If the declared target is a contract on this chain, the pact must name its bytecode.
        Terms storage t = _terms[id];
        if (t.targetChainId == block.chainid && t.target.code.length != 0 && t.target.codehash != targetCodeHash) {
            revert TargetCodeMismatch();
        }
        uint256 n = specs.length;
        if (n == 0 || n > ProofTypes.MAX_INVARIANTS) revert InvalidPact();

        bytes memory tiers = new bytes(n);
        for (uint256 i = 0; i < n; ++i) {
            if (specs[i].tier > ProofTypes.MAX_TIER) revert InvalidPact();
            tiers[i] = bytes1(specs[i].tier);
        }
        _invariantTiers[id] = tiers;
        r.setupHash = setupHash;
        r.targetCodeHash = targetCodeHash;
        r.invariantsHash = ProofTypes.invariantsHash(specs);
        r.pactRegistered = true;
        emit PactRegistered(id, setupHash, r.invariantsHash, targetCodeHash, n);
    }

    // ------------------------------------------------------------------ funding

    /// @notice Donates `amount` to an open request. For native-token requests send it as value.
    /// @dev If a matching pool is open, the donation is matched 1:1 up to the per-address cap.
    ///      The requester, the controller and the sponsor itself are never matched.
    function donate(uint256 id, uint256 amount) external payable nonReentrant {
        (Terms storage t, Request storage r, uint256 received) = _takeContribution(id, amount);

        uint256 matched;
        if (
            r.matchPool != 0 && msg.sender != r.requester && msg.sender != r.controller
                && msg.sender != r.matchSponsor
        ) {
            uint256 already = matchedOf[id][msg.sender];
            uint256 room = r.matchPerAddressCap > already ? r.matchPerAddressCap - already : 0;
            matched = received < room ? received : room;
            if (matched > r.matchPool) matched = r.matchPool;
            if (matched != 0) {
                r.matchPool -= uint128(matched);
                matchedOf[id][msg.sender] = already + matched;
                // Matched funds are the sponsor's contribution for refund purposes.
                contributionOf[id][r.matchSponsor] += matched;
                r.collected += uint128(matched);
            }
        }
        emit Donated(id, msg.sender, received, matched);
        _closeFundingIfReached(id, t, r);
    }

    /// @notice Fixed sponsor contribution. Counts toward the goal, is never matched.
    function sponsor(uint256 id, uint256 amount) external payable nonReentrant {
        (Terms storage t, Request storage r, uint256 received) = _takeContribution(id, amount);
        emit Sponsored(id, msg.sender, received);
        _closeFundingIfReached(id, t, r);
    }

    /// @notice Names the one account that may open this request's matching pool. Set by the
    ///         requester or the operator; fixed once the pool has been opened.
    /// @dev Without this anyone could take the single sponsor slot with a dust pool.
    function designateSponsor(uint256 id, address matchSponsor) external {
        Request storage r = _requests[id];
        if (msg.sender != r.requester && msg.sender != OPERATOR) revert NotRequesterOrOperator();
        if (r.phase != Phase.Open) revert WrongPhase(r.phase);
        if (matchSponsor == address(0)) revert ZeroAddress();
        if (r.matchPerAddressCap != 0) revert MatchingAlreadyOpen();
        r.matchSponsor = matchSponsor;
        emit MatchSponsorDesignated(id, matchSponsor);
    }

    /// @notice Opens (or tops up) the request's matching pool. Only the designated sponsor.
    /// @param perAddressCap Maximum matched amount per donor address. A top-up may raise it but
    ///        never lower it: donors rely on the advertised cap.
    function openMatching(uint256 id, uint256 amount, uint256 perAddressCap) external payable nonReentrant {
        Terms storage t = _terms[id];
        Request storage r = _requests[id];
        if (r.phase != Phase.Open) revert WrongPhase(r.phase);
        if (block.timestamp > t.fundingDeadline) revert FundingClosed();
        if (msg.sender != r.matchSponsor) revert NotDesignatedSponsor();
        if (perAddressCap == 0 || perAddressCap < r.matchPerAddressCap) revert InvalidTerms("perAddressCap");
        uint256 received = _pull(t.token, amount);
        if (received < t.minDonation) revert BelowMinimumDonation();
        r.matchPool += received.toUint128();
        r.matchPerAddressCap = perAddressCap.toUint128();
        emit MatchingOpened(id, msg.sender, r.matchPool, perAddressCap);
    }

    /// @notice Returns the part of the matching pool that was never used. Callable by anyone once
    ///         funding is closed; the money always goes to the sponsor.
    function withdrawUnusedMatch(uint256 id) external nonReentrant {
        Request storage r = _requests[id];
        if (r.phase == Phase.None || r.phase == Phase.Open) revert WrongPhase(r.phase);
        uint256 amount = r.matchPool;
        if (amount == 0) revert NothingToWithdraw();
        r.matchPool = 0;
        emit UnusedMatchReturned(id, r.matchSponsor, amount);
        _push(_terms[id].token, r.matchSponsor, amount);
    }

    function _takeContribution(uint256 id, uint256 amount)
        private
        returns (Terms storage t, Request storage r, uint256 received)
    {
        t = _terms[id];
        r = _requests[id];
        if (r.phase != Phase.Open) revert WrongPhase(r.phase);
        if (block.timestamp > t.fundingDeadline) revert FundingClosed();
        received = _pull(t.token, amount);
        if (received < t.minDonation) revert BelowMinimumDonation();
        contributionOf[id][msg.sender] += received;
        r.collected += received.toUint128();
    }

    function _closeFundingIfReached(uint256 id, Terms storage t, Request storage r) private {
        if (r.collected >= t.goal) {
            r.phase = Phase.Funded;
            r.baseFee = uint128((uint256(r.collected) * t.baseFeeBps) / BPS);
            emit Funded(id, r.collected, r.baseFee);
        }
    }

    /// @notice Marks a request failed when the goal was missed or the audit never started.
    ///         Anyone can call it; contributors then pull full refunds.
    function markFailed(uint256 id) external {
        Terms storage t = _terms[id];
        Request storage r = _requests[id];
        if (r.phase == Phase.Open) {
            if (block.timestamp <= t.fundingDeadline) revert NotFailedYet();
        } else if (r.phase == Phase.Funded) {
            if (block.timestamp <= uint256(t.fundingDeadline) + t.startWindow) revert NotFailedYet();
        } else {
            revert WrongPhase(r.phase);
        }
        r.phase = Phase.Failed;
        emit RequestFailed(id);
    }

    // ------------------------------------------------------------------ audit and delivery

    /// @notice Starts the audit and fixes the reward recipient for every finding of this request.
    function startAudit(uint256 id, address claimant) external onlyOperator {
        Terms storage t = _terms[id];
        Request storage r = _requests[id];
        if (r.phase != Phase.Funded) revert WrongPhase(r.phase);
        if (r.controller == address(0)) revert ControllerNotVerified();
        if (!r.pactRegistered) revert PactNotRegistered();
        if (claimant == address(0)) revert ZeroAddress();
        if (block.timestamp > uint256(t.fundingDeadline) + t.startWindow) revert StartWindowElapsed();
        r.claimant = claimant;
        r.phase = Phase.Auditing;
        emit AuditStarted(id, claimant);
    }

    /// @notice Delivers the audit as commitments only. The public artifact has the same shape for
    ///         a clean audit and for one with findings: a report commitment, a findings root (of a
    ///         tree padded to a fixed size) and a hash of the run record.
    function commitReport(uint256 id, bytes32 reportCommitment, bytes32 findingsRoot, bytes32 runHash)
        external
        onlyOperator
    {
        Terms storage t = _terms[id];
        Request storage r = _requests[id];
        if (r.phase != Phase.Auditing) revert WrongPhase(r.phase);
        if (reportCommitment == bytes32(0) || findingsRoot == bytes32(0)) revert InvalidCommitment();
        // A report must leave room for acknowledgement, embargo and challenge before the lock.
        if (block.timestamp + t.ackWindow + t.disclosureDelay + t.challengeWindow > t.lockDeadline) {
            revert DeliveryTooLate();
        }
        r.reportCommitment = reportCommitment;
        r.findingsRoot = findingsRoot;
        r.runHash = runHash;
        r.ackDeadline = uint64(block.timestamp + t.ackWindow);
        r.phase = Phase.Delivered;
        emit ReportCommitted(id, reportCommitment, findingsRoot, runHash, r.ackDeadline);
    }

    /// @notice Controller confirms receipt of the private report. Starts the embargo clock.
    /// @dev The embargo never starts later than `ackDeadline`: a late acknowledgement counts from
    ///      the deadline, so the controller cannot push the disclosure date past the window that
    ///      `commitReport` reserved for submitting and challenging findings.
    function acknowledge(uint256 id) external onlyController(id) {
        Request storage r = _requests[id];
        if (r.phase != Phase.Delivered) revert WrongPhase(r.phase);
        uint64 ackTime = block.timestamp < r.ackDeadline ? uint64(block.timestamp) : r.ackDeadline;
        _acknowledge(id, r, ackTime);
    }

    /// @notice Pays the base fee to the treasury. Callable by anyone once the report is
    ///         acknowledged, by the controller or by the acknowledgement window lapsing.
    /// @dev This is the only place the treasury is paid. Nothing else waits for it, so a treasury
    ///      that cannot receive the payment only delays its own fee.
    function releaseBaseFee(uint256 id) external nonReentrant {
        Request storage r = _requests[id];
        _lapseAcknowledgement(id, r);
        if (r.phase == Phase.Delivered) revert AckWindowOpen();
        if (r.phase != Phase.Acknowledged && r.phase != Phase.Disclosed && r.phase != Phase.Settled) {
            revert WrongPhase(r.phase);
        }
        if (r.baseFeePaid) revert BaseFeeAlreadyPaid();
        r.baseFeePaid = true;
        emit BaseFeeReleased(id, r.baseFee);
        _payOut(id, r, TREASURY, r.baseFee);
    }

    function _acknowledge(uint256 id, Request storage r, uint64 ackTime) private {
        r.phase = Phase.Acknowledged;
        r.disclosureAt = ackTime + _terms[id].disclosureDelay;
        emit Acknowledged(id, msg.sender, r.disclosureAt);
    }

    /// @dev Silence is consent: once the acknowledgement window is over a delivered report counts
    ///      as acknowledged at the deadline. Every function that needs the later phases calls
    ///      this first, so no separate transaction (and no payment) is needed to move on.
    function _lapseAcknowledgement(uint256 id, Request storage r) private {
        if (r.phase == Phase.Delivered && block.timestamp > r.ackDeadline) _acknowledge(id, r, r.ackDeadline);
    }

    // ------------------------------------------------------------------ findings

    /// @notice Submits a ZK-proven finding after the disclosure date. Anyone can relay it: the
    ///         reward goes to the claimant committed inside the proof, never to `msg.sender`.
    /// @param publicValues ABI-encoded `ProofTypes.PublicValues` committed by the SP1 guest.
    /// @param proof SP1 Groth16 proof bytes.
    /// @param merkleProof Membership proof of the finding in the committed findings tree.
    function submitFinding(
        uint256 requestId,
        bytes calldata publicValues,
        bytes calldata proof,
        bytes32[] calldata merkleProof
    ) external {
        Terms storage t = _terms[requestId];
        Request storage r = _requests[requestId];
        _lapseAcknowledgement(requestId, r);
        if (r.phase != Phase.Acknowledged && r.phase != Phase.Disclosed) revert WrongPhase(r.phase);
        if (block.timestamp < r.disclosureAt) revert DisclosureNotReached();
        if (block.timestamp >= t.lockDeadline) revert SubmissionsClosed();

        ProofTypes.PublicValues memory pv = ProofTypes.decodePublicValues(publicValues);
        if (pv.chainId != block.chainid) revert WrongChain();
        if (pv.escrow != address(this)) revert WrongEscrow();
        if (pv.requestId != requestId) revert WrongRequest();
        if (pv.targetCodeHash != r.targetCodeHash) revert WrongTargetCodeHash();
        if (pv.setupHash != r.setupHash) revert WrongSetupHash();
        if (pv.invariantsHash != r.invariantsHash) revert WrongInvariantsHash();
        bytes storage tiers = _invariantTiers[requestId];
        if (pv.invariantId >= tiers.length) revert UnknownInvariant();
        if (pv.claimant != r.claimant) revert WrongClaimant();

        // Reverts unless the proof is valid for exactly these public values.
        VERIFIER.verifyProof(PROGRAM_VKEY, publicValues, proof);

        if (!FindingsTree.contains(r.findingsRoot, pv.exploitCommitment, pv.invariantId, merkleProof)) {
            revert NotInFindingsTree();
        }
        // One reward per scenario: a scenario that breaks several invariants is one root cause
        // and is paid once, for whichever invariant it is submitted against first.
        if (commitmentUsed[pv.exploitCommitment]) revert CommitmentAlreadyUsed();
        // One reward per invariant: several scenarios breaking the same invariant are one finding.
        if (invariantClaimed[requestId][pv.invariantId]) revert InvariantAlreadyClaimed();

        commitmentUsed[pv.exploitCommitment] = true;
        invariantClaimed[requestId][pv.invariantId] = true;

        // Severity comes from the tier registered in the pact, not from the proof or the caller.
        uint8 tier = uint8(tiers[pv.invariantId]);
        uint64 challengeEnd = uint64(block.timestamp + t.challengeWindow);
        _findings[requestId][pv.exploitCommitment] = Finding({
            status: FindingStatus.Pending,
            tier: tier,
            paid: false,
            invariantId: pv.invariantId,
            challengeEnd: challengeEnd,
            claimant: pv.claimant,
            nominal: 0
        });
        _findingKeys[requestId].push(pv.exploitCommitment);
        r.pendingFindings += 1;
        if (r.phase == Phase.Acknowledged) {
            r.phase = Phase.Disclosed;
            emit DisclosureOpened(requestId);
        }
        emit FindingSubmitted(requestId, pv.exploitCommitment, pv.invariantId, tier, pv.claimant, challengeEnd);
    }

    /// @notice Arbiter decision during the challenge window: reject the finding (for example a
    ///         duplicate root cause) or lower its tier. A tier can never be raised.
    function adjudicate(uint256 id, bytes32 key, uint8 newTier, bool reject) external {
        if (msg.sender != ARBITER) revert NotArbiter();
        Request storage r = _requests[id];
        Finding storage f = _findings[id][key];
        if (f.status != FindingStatus.Pending) revert FindingNotPending();
        if (block.timestamp > f.challengeEnd) revert ChallengeWindowClosed();
        if (reject) {
            f.status = FindingStatus.Rejected;
            r.pendingFindings -= 1;
        } else {
            if (newTier >= f.tier) revert TierNotLower();
            f.tier = newTier;
        }
        emit FindingAdjusted(id, key, f.tier, reject);
    }

    /// @notice Finalizes an unchallenged finding once its challenge window is over. Anyone can call.
    function finalizeFinding(uint256 id, bytes32 key) external {
        Request storage r = _requests[id];
        Finding storage f = _findings[id][key];
        if (f.status != FindingStatus.Pending) revert FindingNotPending();
        if (block.timestamp <= f.challengeEnd) revert ChallengeWindowOpen();
        uint256 nominal = (uint256(_terms[id].goal) * _terms[id].tierBps[f.tier]) / BPS;
        f.status = FindingStatus.Finalized;
        f.nominal = uint128(nominal);
        r.totalNominal += uint128(nominal);
        r.pendingFindings -= 1;
        emit FindingFinalized(id, key, f.claimant, nominal);
    }

    /// @notice Reveals the report summary after the disclosure date. Anyone holding the preimage
    ///         can call it; the hashes must open the commitment made at delivery.
    /// @dev The report is identified by `summaryHash` alone. The reveal carries no location, so
    ///      whoever sends it first cannot attach a link of their choosing.
    function revealReport(uint256 id, bytes32 summaryHash, bytes32 technicalHash, bytes32 salt) external {
        Request storage r = _requests[id];
        _lapseAcknowledgement(id, r);
        if (r.phase != Phase.Acknowledged && r.phase != Phase.Disclosed && r.phase != Phase.Settled) {
            revert WrongPhase(r.phase);
        }
        if (block.timestamp < r.disclosureAt) revert DisclosureNotReached();
        if (r.reportRevealed) revert ReportAlreadyRevealed();
        if (ProofTypes.reportCommitment(summaryHash, technicalHash, salt) != r.reportCommitment) {
            revert ReportMismatch();
        }
        r.reportRevealed = true;
        if (r.phase == Phase.Acknowledged) {
            r.phase = Phase.Disclosed;
            emit DisclosureOpened(id);
        }
        emit ReportRevealed(id, summaryHash, technicalHash);
    }

    /// @notice Operator hint for where the revealed report can be fetched. Advisory only:
    ///         readers must check the content against the revealed `summaryHash`.
    function publishReportURI(uint256 id, string calldata uri) external onlyOperator {
        if (!_requests[id].reportRevealed) revert ReportNotRevealed();
        emit ReportURIPublished(id, uri);
    }

    // ------------------------------------------------------------------ settlement and payouts

    /// @notice Closes the request and fixes the reward budget and the leftover.
    /// @dev Anyone can settle once the lock deadline has passed. The operator can settle earlier,
    ///      but only after findings have had a full challenge window from the disclosure date to
    ///      be submitted, so a clean audit and one with findings stay indistinguishable during
    ///      the embargo and a finding cannot be shut out by a quick settlement. If no report was
    ///      delivered the request fails instead and contributors are refunded in full.
    ///      Settlement moves no money: every payout, the base fee included, is pulled separately.
    function settle(uint256 id) external {
        Terms storage t = _terms[id];
        Request storage r = _requests[id];
        _lapseAcknowledgement(id, r);
        Phase phase = r.phase;
        bool locked = block.timestamp >= t.lockDeadline;

        if (phase == Phase.Funded || phase == Phase.Auditing) {
            if (!locked) revert SettlementNotAllowed();
            r.phase = Phase.Failed;
            emit RequestFailed(id);
            return;
        }
        if (phase != Phase.Delivered && phase != Phase.Acknowledged && phase != Phase.Disclosed) {
            revert WrongPhase(phase);
        }
        if (!locked) {
            bool windowOver =
                phase != Phase.Delivered && block.timestamp >= uint256(r.disclosureAt) + t.challengeWindow;
            if (msg.sender != OPERATOR || !windowOver) revert SettlementNotAllowed();
        }
        if (r.pendingFindings != 0) revert FindingsPending();

        uint256 bonusPool = uint256(r.collected) - r.baseFee;
        uint256 budget = r.totalNominal < bonusPool ? r.totalNominal : bonusPool;
        r.rewardBudget = uint128(budget);
        r.leftover = uint128(bonusPool - budget);
        r.phase = Phase.Settled;
        emit Settled(id, budget, r.leftover);
    }

    /// @notice Pays a finalized finding's reward to its claimant. Anyone can trigger the payment.
    /// @dev If the nominal rewards exceed the bonus pool every reward is scaled by the same factor.
    function withdrawReward(uint256 id, bytes32 key) external nonReentrant {
        Request storage r = _requests[id];
        if (r.phase != Phase.Settled) revert NotSettled();
        Finding storage f = _findings[id][key];
        if (f.status != FindingStatus.Finalized) revert FindingNotFinalized();
        if (f.paid) revert RewardAlreadyPaid();
        f.paid = true;
        uint256 amount = _rewardOf(r, f);
        emit RewardPaid(id, key, f.claimant, amount);
        _payOut(id, r, f.claimant, amount);
    }

    /// @notice Pays `account` its refund: everything it contributed if the request failed, or its
    ///         pro-rata share of the leftover after settlement. Anyone can trigger the payment.
    function claimRefund(uint256 id, address account) external nonReentrant {
        Request storage r = _requests[id];
        if (refundClaimed[id][account]) revert RefundAlreadyClaimed();
        uint256 amount = refundOf(id, account);
        if (amount == 0) revert NoRefund();
        refundClaimed[id][account] = true;
        emit Refunded(id, account, amount);
        _payOut(id, r, account, amount);
    }

    /// @notice Pays the leftover to the controller when the request uses the fix-bounty policy.
    function claimLeftover(uint256 id) external nonReentrant {
        Request storage r = _requests[id];
        if (r.phase != Phase.Settled) revert NotSettled();
        if (_terms[id].leftover != LeftoverPolicy.FixBounty || r.leftoverClaimed || r.leftover == 0) {
            revert NoRefund();
        }
        r.leftoverClaimed = true;
        emit LeftoverClaimed(id, r.controller, r.leftover);
        _payOut(id, r, r.controller, r.leftover);
    }

    function _rewardOf(Request storage r, Finding storage f) private view returns (uint256) {
        if (r.totalNominal == 0) return 0;
        return (uint256(f.nominal) * r.rewardBudget) / r.totalNominal;
    }

    /// @dev Every payment out of a request's pool goes through here, so a request can never pay
    ///      out more than it collected even if the accounting above were wrong.
    function _payOut(uint256 id, Request storage r, address to, uint256 amount) private {
        uint256 paid = uint256(r.paidOut) + amount;
        if (paid > r.collected) revert AccountingError();
        r.paidOut = uint128(paid);
        _push(_terms[id].token, to, amount);
    }

    function _pull(address token, uint256 amount) private returns (uint256 received) {
        if (token == address(0)) {
            if (msg.value != amount) revert ValueMismatch();
            return amount;
        }
        if (msg.value != 0) revert ValueMismatch();
        uint256 before = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        received = IERC20(token).balanceOf(address(this)) - before;
    }

    function _push(address token, address to, uint256 amount) private {
        if (amount == 0) return;
        if (token == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed();
        } else {
            IERC20(token).safeTransfer(to, amount);
        }
    }

    // ------------------------------------------------------------------ views

    function getTerms(uint256 id) external view returns (Terms memory) {
        return _terms[id];
    }

    function getRequest(uint256 id) external view returns (Request memory) {
        return _requests[id];
    }

    function phaseOf(uint256 id) external view returns (Phase) {
        return _requests[id].phase;
    }

    /// @notice Collected amount, goal, and progress in basis points (capped at 10000).
    function fundingProgress(uint256 id) external view returns (uint256 collected, uint256 goal, uint256 bps) {
        collected = _requests[id].collected;
        goal = _terms[id].goal;
        bps = goal == 0 ? 0 : (collected >= goal ? BPS : (collected * BPS) / goal);
    }

    /// @notice Number of registered invariants and the tier of each one.
    function invariantTiers(uint256 id) external view returns (bytes memory) {
        return _invariantTiers[id];
    }

    /// @notice Refund currently owed to `account` (zero once claimed).
    function refundOf(uint256 id, address account) public view returns (uint256) {
        Request storage r = _requests[id];
        if (refundClaimed[id][account]) return 0;
        uint256 contributed = contributionOf[id][account];
        if (r.phase == Phase.Failed) return contributed;
        if (r.phase == Phase.Settled && _terms[id].leftover == LeftoverPolicy.RefundProRata && r.collected != 0) {
            return (uint256(r.leftover) * contributed) / r.collected;
        }
        return 0;
    }

    /// @notice Reward a finalized finding pays (final once the request is settled).
    function rewardOf(uint256 id, bytes32 key) external view returns (uint256) {
        Request storage r = _requests[id];
        if (r.phase != Phase.Settled) return 0;
        return _rewardOf(r, _findings[id][key]);
    }

    /// @notice A submitted finding. Findings exist on-chain only after their disclosure date.
    function getFinding(uint256 id, bytes32 key) external view returns (Finding memory) {
        return _findings[id][key];
    }

    function findingCount(uint256 id) external view returns (uint256) {
        return _findingKeys[id].length;
    }

    /// @notice Public registry: every disclosed finding of a request.
    function findingsOfRequest(uint256 id) public view returns (DisclosedFinding[] memory out) {
        bytes32[] storage keys = _findingKeys[id];
        out = new DisclosedFinding[](keys.length);
        for (uint256 i = 0; i < keys.length; ++i) {
            out[i] = DisclosedFinding({requestId: id, key: keys[i], finding: _findings[id][keys[i]]});
        }
    }

    function requestsOfTarget(address target) external view returns (uint256[] memory) {
        return _requestsByTarget[target];
    }

    /// @notice Public registry: every disclosed finding recorded against a target contract.
    /// @dev View helper for off-chain readers; it is never called by state-changing code.
    function findingsOf(address target) external view returns (DisclosedFinding[] memory out) {
        uint256[] storage ids = _requestsByTarget[target];
        uint256 total;
        for (uint256 i = 0; i < ids.length; ++i) {
            total += _findingKeys[ids[i]].length;
        }
        out = new DisclosedFinding[](total);
        uint256 k;
        for (uint256 i = 0; i < ids.length; ++i) {
            DisclosedFinding[] memory part = findingsOfRequest(ids[i]);
            for (uint256 j = 0; j < part.length; ++j) {
                out[k++] = part[j];
            }
        }
    }
}
