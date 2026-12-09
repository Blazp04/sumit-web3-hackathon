// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC165Checker} from "@openzeppelin/contracts/utils/introspection/ERC165Checker.sol";

import {IReceiver} from "../../../../src/firewall/extensions/CREVerdictReceiver.sol";

/// @notice MOCK, for tests only. Stands in for Chainlink's `KeystoneForwarder`: it delivers a
///         report to a receiver the way the real `route` function does (ERC-165 check first,
///         then `onReport` with the workflow metadata), and does NOT verify any signature.
/// @dev Written from `KeystoneForwarder.sol` in smartcontractkit/chainlink-evm (commit
///      b6427ea1). The real forwarder slices the metadata out of a signed report; here the test
///      supplies the fields and they are packed into the same 64 bytes: workflow id (32),
///      workflow name (10), workflow owner (20), report id (2).
contract MockKeystoneForwarder {
    /// @dev As in the real forwarder, so that a test can see a delivery fail the way a
    ///      production delivery would: with no reason.
    event ReportProcessed(address indexed receiver, bytes2 indexed reportId, bool result);

    error InvalidReceiver(address receiver);

    struct Workflow {
        bytes32 id;
        bytes10 name;
        address owner;
    }

    function metadataOf(Workflow memory workflow, bytes2 reportId) public pure returns (bytes memory) {
        return abi.encodePacked(workflow.id, workflow.name, workflow.owner, reportId);
    }

    /// @notice Delivers and passes a revert of the receiver on unchanged, so that a test can
    ///         assert the reason. The real forwarder never does that.
    function deliver(address receiver, Workflow calldata workflow, bytes calldata report) external {
        deliverRaw(receiver, metadataOf(workflow, bytes2(0)), report);
    }

    /// @notice As `deliver`, with the metadata bytes given as they are.
    function deliverRaw(address receiver, bytes memory metadata, bytes calldata report) public {
        if (!ERC165Checker.supportsInterface(receiver, type(IReceiver).interfaceId)) revert InvalidReceiver(receiver);
        IReceiver(receiver).onReport(metadata, report);
    }

    /// @notice Delivers the way the real forwarder does: a revert of the receiver is swallowed,
    ///         its reason is discarded and only the result is reported.
    function route(address receiver, Workflow calldata workflow, bytes2 reportId, bytes calldata report)
        external
        returns (bool success)
    {
        if (ERC165Checker.supportsInterface(receiver, type(IReceiver).interfaceId)) {
            bytes memory payload = abi.encodeCall(IReceiver.onReport, (metadataOf(workflow, reportId), report));
            (success,) = receiver.call(payload);
        }
        emit ReportProcessed(receiver, reportId, success);
    }
}
