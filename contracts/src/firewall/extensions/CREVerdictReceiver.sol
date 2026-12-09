// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";

import {IBreachZeroGuard} from "../IBreachZeroGuard.sol";

/// @title IReceiver
/// @notice The interface a Chainlink Runtime Environment (CRE) forwarder delivers reports to.
/// @dev Copied from Chainlink's "Building Consumer Contracts" guide (docs.chain.link, CRE,
///      page dated 2026-05-08). The forwarder asks for it through ERC-165 before it delivers.
interface IReceiver is IERC165 {
    /// @param metadata Workflow identity, see the layout notes in `CREVerdictReceiver`.
    /// @param report The workflow's payload.
    function onReport(bytes calldata metadata, bytes calldata report) external;
}

/// @title CREVerdictReceiver
/// @notice Delivers hold verdicts of the BreachZero contract firewall from a Chainlink Runtime
///         Environment workflow. The workflow decides to approve or cancel a pending hold, its
///         report reaches this contract through Chainlink's forwarder, and this contract calls
///         `approveHold` or `cancelHold` on the guard. It is meant to BE the guard's
///         `verdictSigner`, in place of a single key.
///
/// What it can do: exactly those two calls, on the guards listed at deployment, and only when
/// the configured forwarder delivers a report of the configured workflow. Everything the guard
/// enforces about verdicts still applies and shows through as the guard's own error: a hold is
/// decided once, a forced hold cannot be cancelled, and after the release time a cancel is too
/// late.
///
/// What it cannot do: it has no owner, no setter and no upgrade path; it has no payable
/// function, no `receive` and no way to send ETH or tokens; it makes no call other than the two
/// above. Who may deliver verdicts therefore changes in one way only: the guard's governance
/// points `verdictSigner` at another address, through the guard's configuration timelock.
///
/// The report is `abi.encode(uint256 chainId, address guard, uint256 holdId, uint8 action,
/// bytes32 reason, bytes32 holdDigest, uint64 validUntil)`, exactly 224 bytes, with `action` 1
/// for approve and 2 for cancel. Each field is there for a reason:
///
/// - `chainId` and `guard`. A signed CRE report is not bound to a chain or to a receiver by the
///   forwarder: anyone may hand the same signed report to the forwarder of another chain, or
///   name another receiver. These two fields are what tie a verdict to one contract.
/// - `holdDigest`. Hold ids are a counter, so after a chain reorganisation the same id can
///   belong to another hold. The digest is `keccak256(abi.encode(account, amount, requestedAt,
///   scope))` of the hold the workflow looked at (`holdDigest` computes it, and so does the
///   guard's own `holdDigest(id)`); the verdict only applies while the hold with that id still
///   is that hold. It is checked here and passed on to the guard, which checks it again.
/// - `validUntil`. A signed report can be delivered by anyone, at any later time. A verdict is
///   an opinion about a moment; after `validUntil` (unix seconds, compared with chain time) it
///   is refused.
///
/// @dev NOT TESTED AGAINST CHAINLINK. This contract has only ever received reports from a mock
///      forwarder written for its tests (`test/firewall/extensions/utils/MockKeystoneForwarder.sol`).
///      No CRE workflow, no simulation with the `cre` CLI and no deployed `KeystoneForwarder`
///      has delivered to it.
///
///      CHAINLINK LAYOUT ASSUMPTIONS, all of them, in this one place. They were read from
///      Chainlink's documentation and from `KeystoneForwarder.sol` in
///      smartcontractkit/chainlink-evm (commit b6427ea1), not taken from a running system:
///
///      1. The forwarder calls `onReport(bytes metadata, bytes report)` and first checks
///         `supportsInterface(type(IReceiver).interfaceId)` (0x805f2132) with a 30k gas limit.
///      2. `metadata` starts with `abi.encodePacked(bytes32 workflowId, bytes10 workflowName,
///         address workflowOwner)`, 62 bytes. The production forwarder passes 64 bytes: the
///         same 62 followed by a two-byte report id. Anything of 62 bytes or more is accepted
///         here and only the first 62 are read.
///      3. `workflowName` is not the plain name: it is the first ten characters of the hex
///         SHA-256 of the name, as ASCII (`encodeWorkflowName`).
///      4. The forwarder discards the revert data of a failed delivery, records it as failed
///         and lets anyone retry it; a delivery that succeeded is not repeated for the same
///         receiver, workflow execution and report id.
///      5. The `MockKeystoneForwarder` that `cre workflow simulate` uses supplies no workflow
///         metadata, so a receiver that pins a workflow identity rejects simulated reports.
///
///      Pinning. `forwarder` is mandatory. Of the workflow identity, pin at least the owner
///      for anything but a simulation: with nothing pinned, ANY workflow of ANY owner that the
///      forwarder serves can deliver verdicts. `workflowId` changes whenever the workflow is
///      redeployed, and this contract cannot be updated, so pinning the id means deploying a
///      new receiver (and waiting out the guard's timelock) for every workflow update; pinning
///      owner and name avoids that.
contract CREVerdictReceiver is IReceiver {
    // ------------------------------------------------------------------ report format

    uint8 public constant ACTION_APPROVE = 1;
    uint8 public constant ACTION_CANCEL = 2;
    /// @dev Seven ABI words: chainId, guard, holdId, action, reason, holdDigest, validUntil.
    uint256 private constant _REPORT_LENGTH = 224;

    // ------------------------------------------------------------------ Chainlink metadata layout (assumption 2)

    uint256 private constant _WORKFLOW_ID_END = 32;
    uint256 private constant _WORKFLOW_NAME_END = 42;
    uint256 private constant _WORKFLOW_OWNER_END = 62;
    /// @dev Characters of the hex digest that make up an encoded workflow name (assumption 3).
    uint256 private constant _WORKFLOW_NAME_LENGTH = 10;
    bytes16 private constant _HEX = "0123456789abcdef";

    uint256 private constant _MAX_GUARDS = 32;

    // ------------------------------------------------------------------ configuration, fixed at deployment

    /// @notice The only address whose reports are accepted.
    address public immutable FORWARDER;
    /// @notice The workflow owner reports must come from, or zero when the owner is not checked.
    address public immutable WORKFLOW_OWNER;
    /// @notice The encoded workflow name, or zero when the name is not checked.
    bytes10 public immutable WORKFLOW_NAME;
    /// @notice The workflow id, or zero when the id is not checked.
    bytes32 public immutable WORKFLOW_ID;

    /// @notice Whether this receiver delivers verdicts to `guard`. Written by the constructor only.
    mapping(address guard => bool) public servesGuard;
    address[] private _guards;

    // ------------------------------------------------------------------ events and errors

    event VerdictDelivered(
        address indexed guard, uint256 indexed holdId, uint8 action, bytes32 reason, bytes32 workflowId
    );

    error ConfigurationInvalid(bytes32 reason);
    error NotForwarder(address sender);
    /// @notice The metadata is shorter than the workflow identity this receiver has to check.
    error MetadataMalformed();
    /// @notice The report comes from a workflow this receiver is not pinned to. `field` is
    ///         "workflowId", "workflowOwner" or "workflowName".
    error WorkflowNotAllowed(bytes32 field);
    error ReportMalformed();
    error WrongChain(uint256 chainId);
    error UnknownAction(uint256 action);
    error GuardNotServed(address guard);
    error VerdictExpired(uint64 validUntil);
    /// @notice The hold with this id is not the hold the verdict was given for.
    error HoldMismatch(uint256 holdId);

    /// @param forwarder Chainlink's forwarder on this chain (a mock on a development chain).
    /// @param workflowOwner Owner address of the workflow, or zero to accept any owner.
    /// @param workflowName Encoded name of the workflow (`encodeWorkflowName`), or zero to accept
    ///        any name. A name is only meaningful per owner, so it needs `workflowOwner`.
    /// @param workflowId Id of the workflow, or zero to accept any id.
    /// @param guards_ The protected contracts this receiver is the verdict signer of.
    constructor(
        address forwarder,
        address workflowOwner,
        bytes10 workflowName,
        bytes32 workflowId,
        address[] memory guards_
    ) {
        if (forwarder == address(0)) revert ConfigurationInvalid("forwarder");
        if (workflowName != bytes10(0) && workflowOwner == address(0)) revert ConfigurationInvalid("workflowName");
        if (guards_.length == 0 || guards_.length > _MAX_GUARDS) revert ConfigurationInvalid("guards");
        FORWARDER = forwarder;
        WORKFLOW_OWNER = workflowOwner;
        WORKFLOW_NAME = workflowName;
        WORKFLOW_ID = workflowId;
        for (uint256 i = 0; i < guards_.length; ++i) {
            address guard = guards_[i];
            if (guard == address(0) || servesGuard[guard]) revert ConfigurationInvalid("guards");
            servesGuard[guard] = true;
            _guards.push(guard);
        }
    }

    // ------------------------------------------------------------------ delivery

    /// @inheritdoc IReceiver
    /// @dev A revert of the guard is passed on unchanged. Behind Chainlink's forwarder that
    ///      marks the delivery as failed; nothing is retried from here.
    function onReport(bytes calldata metadata, bytes calldata report) external {
        if (msg.sender != FORWARDER) revert NotForwarder(msg.sender);
        bytes32 workflowId = _checkWorkflow(metadata);
        (address guard, uint256 holdId, uint8 action, bytes32 reason, bytes32 digest, uint64 validUntil) =
            decodeVerdict(report);
        if (!servesGuard[guard]) revert GuardNotServed(guard);
        if (block.timestamp > validUntil) revert VerdictExpired(validUntil);
        if (holdDigest(guard, holdId) != digest) revert HoldMismatch(holdId);

        // The guard checks the digest once more, against the hold as it is when the verdict lands.
        if (action == ACTION_APPROVE) {
            IBreachZeroGuard(guard).approveHold(holdId, digest);
        } else {
            IBreachZeroGuard(guard).cancelHold(holdId, reason, digest);
        }
        emit VerdictDelivered(guard, holdId, action, reason, workflowId);
    }

    /// @notice Decodes a verdict report and checks its form: exact length, this chain, a clean
    ///         address, a known action, a timestamp that fits. It does not check that the guard
    ///         is served, that the verdict is still valid or that the hold matches.
    function decodeVerdict(bytes calldata report)
        public
        view
        returns (address guard, uint256 holdId, uint8 action, bytes32 reason, bytes32 digest, uint64 validUntil)
    {
        if (report.length != _REPORT_LENGTH) revert ReportMalformed();
        // Decoded as plain words so that a value out of range is a named error here and not an
        // empty revert of the ABI decoder.
        (
            uint256 chainId,
            uint256 guardWord,
            uint256 holdId_,
            uint256 actionWord,
            bytes32 reason_,
            bytes32 digest_,
            uint256 validUntilWord
        ) = abi.decode(report, (uint256, uint256, uint256, uint256, bytes32, bytes32, uint256));
        if (chainId != block.chainid) revert WrongChain(chainId);
        if (guardWord > type(uint160).max || validUntilWord > type(uint64).max) revert ReportMalformed();
        if (actionWord != ACTION_APPROVE && actionWord != ACTION_CANCEL) revert UnknownAction(actionWord);
        return (address(uint160(guardWord)), holdId_, uint8(actionWord), reason_, digest_, uint64(validUntilWord));
    }

    /// @notice What identifies hold `holdId` of `guard` beyond its number: the hash of the fields
    ///         that never change after it was opened. A workflow reads this when it reviews a
    ///         hold and puts it into its report.
    function holdDigest(address guard, uint256 holdId) public view returns (bytes32) {
        IBreachZeroGuard.Hold memory hold = IBreachZeroGuard(guard).getHold(holdId);
        return keccak256(abi.encode(hold.account, hold.amount, hold.requestedAt, hold.scope));
    }

    // ------------------------------------------------------------------ views

    function guards() external view returns (address[] memory) {
        return _guards;
    }

    /// @notice False when neither the workflow owner nor the workflow id is pinned: then any
    ///         workflow the forwarder serves can deliver verdicts. Meant for a simulation only.
    function workflowPinned() external view returns (bool) {
        return WORKFLOW_OWNER != address(0) || WORKFLOW_ID != bytes32(0);
    }

    /// @notice The `bytes10` a workflow name becomes in the report metadata (assumption 3):
    ///         SHA-256 of the name, as lowercase hex, first ten characters, as ASCII.
    function encodeWorkflowName(string calldata name) external pure returns (bytes10 encoded) {
        bytes32 digest = sha256(bytes(name));
        bytes memory characters = new bytes(_WORKFLOW_NAME_LENGTH);
        for (uint256 i = 0; i < _WORKFLOW_NAME_LENGTH; ++i) {
            // Character i is the high or the low half of byte i / 2 of the digest.
            uint8 nibble = uint8(digest[i / 2]);
            nibble = i % 2 == 0 ? nibble >> 4 : nibble & 0x0f;
            characters[i] = _HEX[nibble];
        }
        return bytes10(characters);
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == type(IReceiver).interfaceId || interfaceId == type(IERC165).interfaceId;
    }

    // ------------------------------------------------------------------ plumbing

    /// @dev Checks whichever parts of the workflow identity are pinned and returns the workflow
    ///      id for the event (zero when the metadata does not carry one).
    function _checkWorkflow(bytes calldata metadata) private view returns (bytes32 workflowId) {
        bool pinned = WORKFLOW_ID != bytes32(0) || WORKFLOW_OWNER != address(0);
        if (metadata.length < _WORKFLOW_OWNER_END) {
            if (pinned) revert MetadataMalformed();
            return bytes32(0);
        }
        workflowId = bytes32(metadata[:_WORKFLOW_ID_END]);
        if (!pinned) return workflowId;

        if (WORKFLOW_ID != bytes32(0) && workflowId != WORKFLOW_ID) revert WorkflowNotAllowed("workflowId");
        if (WORKFLOW_OWNER != address(0)) {
            address workflowOwner = address(bytes20(metadata[_WORKFLOW_NAME_END:_WORKFLOW_OWNER_END]));
            if (workflowOwner != WORKFLOW_OWNER) revert WorkflowNotAllowed("workflowOwner");
            // The constructor only accepts a name together with an owner.
            if (WORKFLOW_NAME != bytes10(0)) {
                bytes10 workflowName = bytes10(metadata[_WORKFLOW_ID_END:_WORKFLOW_NAME_END]);
                if (workflowName != WORKFLOW_NAME) revert WorkflowNotAllowed("workflowName");
            }
        }
    }
}
