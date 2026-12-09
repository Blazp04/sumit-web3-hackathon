// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {ERC165Checker} from "@openzeppelin/contracts/utils/introspection/ERC165Checker.sol";

import {IBreachZeroGuard} from "../../../src/firewall/IBreachZeroGuard.sol";
import {GuardedVault} from "../../../src/firewall/demo/GuardedVault.sol";
import {VaultCore} from "../../../src/firewall/demo/VaultCore.sol";
import {CREVerdictReceiver, IReceiver} from "../../../src/firewall/extensions/CREVerdictReceiver.sol";
import {FirewallFixture} from "../utils/FirewallFixture.sol";
import {MockKeystoneForwarder} from "./utils/MockKeystoneForwarder.sol";

/// @notice Hold verdicts delivered as Chainlink CRE reports: the guarded vault's verdict signer
///         is a `CREVerdictReceiver`, and a forwarder hands it the workflow's reports.
/// @dev The forwarder here is a MOCK written for these tests. It checks no signature and it is
///      not Chainlink's contract; what is tested is the receiver's side of the hand-over.
contract CREVerdictReceiverTest is FirewallFixture {
    /// @dev `type(IReceiver).interfaceId` as Chainlink's forwarder computes it.
    bytes4 internal constant IRECEIVER_ID = bytes4(keccak256("onReport(bytes,bytes)"));
    string internal constant WORKFLOW_NAME = "breachzero_verdicts";
    bytes32 internal constant WORKFLOW_ID = keccak256("breachzero_verdicts, first deployment");
    uint8 internal constant APPROVE = 1;
    uint8 internal constant CANCEL = 2;
    bytes32 internal constant REASON = "screener: outflow burst";
    uint256 internal constant HELD = 30 ether;

    MockKeystoneForwarder internal forwarder;
    CREVerdictReceiver internal receiver;
    address internal workflowOwner = makeAddr("workflowOwner");
    MockKeystoneForwarder.Workflow internal workflow;

    function setUp() public override {
        super.setUp();
        forwarder = new MockKeystoneForwarder();
        workflow =
            MockKeystoneForwarder.Workflow({id: WORKFLOW_ID, name: _encodedName(WORKFLOW_NAME), owner: workflowOwner});
        receiver = new CREVerdictReceiver(
            address(forwarder), workflowOwner, workflow.name, bytes32(0), _guards(address(vault))
        );

        // The vault hands its verdict role to the receiver, through its own timelock.
        _reconfigure(vault, _config(), _rolesWithReceiver(address(receiver)));
        assertEq(vault.guardRoles().verdictSigner, address(receiver));
    }

    function _guards(address guard) private pure returns (address[] memory guards) {
        guards = new address[](1);
        guards[0] = guard;
    }

    function _rolesWithReceiver(address receiver_) private view returns (IBreachZeroGuard.GuardRoles memory roles) {
        roles = _roles();
        roles.verdictSigner = receiver_;
    }

    /// @dev Chainlink's encoding of a workflow name, done here with the cheatcodes' own hex
    ///      conversion and not with the contract under test.
    function _encodedName(string memory name) private pure returns (bytes10) {
        bytes memory hexDigest = bytes(vm.toString(sha256(bytes(name)))); // "0x" and 64 characters
        bytes memory first = new bytes(10);
        for (uint256 i = 0; i < 10; ++i) {
            first[i] = hexDigest[i + 2];
        }
        return bytes10(first);
    }

    uint64 internal constant VALIDITY = 600;

    /// @dev What the workflow puts into a report about hold `id`: the hold's identity, computed
    ///      here from the guard's own record and not by the contract under test.
    function _digest(address guard, uint256 id) private view returns (bytes32) {
        IBreachZeroGuard.Hold memory hold = IBreachZeroGuard(guard).getHold(id);
        return keccak256(abi.encode(hold.account, hold.amount, hold.requestedAt, hold.scope));
    }

    function _validUntil() private view returns (uint64) {
        return uint64(vm.getBlockTimestamp()) + VALIDITY;
    }

    function _report(address guard, uint256 id, uint8 action, bytes32 reason) private view returns (bytes memory) {
        return abi.encode(block.chainid, guard, id, action, reason, _digest(guard, id), _validUntil());
    }

    function _requestHold(GuardedVault target, address member, uint256 amount) private returns (uint256 id) {
        vm.prank(member);
        id = target.requestWithdraw(amount);
    }

    // ------------------------------------------------------------------ verdicts

    function test_ApproveReport_ReleasesAHoldEarly() public {
        uint256 id = _requestHold(vault, whale, HELD);
        assertEq(vault.getHold(id).releaseAt, vm.getBlockTimestamp() + HOLD_DELAY);
        vm.expectRevert(
            abi.encodeWithSelector(
                IBreachZeroGuard.HoldNotReleasable.selector, id, uint64(vm.getBlockTimestamp() + HOLD_DELAY)
            )
        );
        vault.finalizeHold(id);

        bytes memory approve = _report(address(vault), id, APPROVE, REASON);
        vm.expectEmit(address(vault));
        emit IBreachZeroGuard.HoldApproved(id);
        vm.expectEmit(address(receiver));
        emit CREVerdictReceiver.VerdictDelivered(address(vault), id, APPROVE, REASON, WORKFLOW_ID);
        vm.prank(stranger); // anyone may transmit a report to the forwarder
        forwarder.deliver(address(receiver), workflow, approve);

        IBreachZeroGuard.Hold memory hold = vault.getHold(id);
        assertTrue(hold.approved);
        assertEq(hold.releaseAt, vm.getBlockTimestamp(), "released now, not in an hour");

        uint256 before_ = whale.balance;
        vault.finalizeHold(id);
        assertEq(whale.balance - before_, HELD - _fee(HELD), "paid to the member who opened the hold");
    }

    function test_CancelReport_CancelsTheHold_AndTheNextHoldIsForced() public {
        uint256 id = _requestHold(vault, whale, HELD);
        assertEq(vault.balanceOf(whale), WHALE_DEPOSIT - HELD);

        bytes memory cancel = _report(address(vault), id, CANCEL, REASON);
        vm.expectEmit(address(vault));
        emit IBreachZeroGuard.HoldCancelled(id, REASON);
        forwarder.deliver(address(receiver), workflow, cancel);

        assertEq(uint8(vault.getHold(id).status), uint8(IBreachZeroGuard.HoldStatus.Cancelled));
        assertEq(vault.balanceOf(whale), WHALE_DEPOSIT, "credited back inside the vault");
        assertEq(vault.pendingHoldTotal(), 0);

        // The member asks again. This hold is forced: the receiver's cancel report is refused
        // by the guard's own rule, which shows through as the guard's own error.
        uint256 second = _requestHold(vault, whale, HELD);
        IBreachZeroGuard.Hold memory hold = vault.getHold(second);
        assertTrue(hold.forced);
        assertEq(hold.releaseAt, vm.getBlockTimestamp() + FORCED_HOLD_DELAY);

        cancel = _report(address(vault), second, CANCEL, REASON);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotCancellable.selector, second));
        forwarder.deliver(address(receiver), workflow, cancel);
        assertEq(uint8(vault.getHold(second).status), uint8(IBreachZeroGuard.HoldStatus.Pending));

        // It can still be approved, and without any verdict it pays out after the forced delay.
        vm.warp(vm.getBlockTimestamp() + FORCED_HOLD_DELAY);
        uint256 before_ = whale.balance;
        vault.finalizeHold(second);
        assertEq(whale.balance - before_, HELD - _fee(HELD));
    }

    function test_ForcedHold_CanBeApproved() public {
        uint256 id = _requestHold(vault, whale, HELD);
        forwarder.deliver(address(receiver), workflow, _report(address(vault), id, CANCEL, REASON));
        uint256 second = _requestHold(vault, whale, HELD);

        forwarder.deliver(address(receiver), workflow, _report(address(vault), second, APPROVE, bytes32(0)));
        vault.finalizeHold(second);
        assertEq(uint8(vault.getHold(second).status), uint8(IBreachZeroGuard.HoldStatus.Released));
    }

    function test_RepeatedAndLateVerdicts_FailAtTheGuard() public {
        uint256 id = _requestHold(vault, whale, HELD);
        bytes memory approve = _report(address(vault), id, APPROVE, REASON);
        bytes memory cancel = _report(address(vault), id, CANCEL, REASON);

        forwarder.deliver(address(receiver), workflow, approve);
        // Approved means released now: a cancel that arrives afterwards is too late.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotCancellable.selector, id));
        forwarder.deliver(address(receiver), workflow, cancel);

        vault.finalizeHold(id);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, id));
        forwarder.deliver(address(receiver), workflow, approve);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, id));
        forwarder.deliver(address(receiver), workflow, cancel);

        // A hold that was never opened.
        approve = _report(address(vault), 99, APPROVE, REASON);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 99));
        forwarder.deliver(address(receiver), workflow, approve);

        // A cancel that is delivered after the hold's own delay has run out.
        uint256 second = _requestHold(vault, alice, 6 ether);
        vm.warp(vm.getBlockTimestamp() + HOLD_DELAY);
        cancel = _report(address(vault), second, CANCEL, REASON);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotCancellable.selector, second));
        forwarder.deliver(address(receiver), workflow, cancel);
    }

    function test_TheFormerVerdictKey_HasNoSayAnyMore() public {
        uint256 id = _requestHold(vault, whale, HELD);
        bytes32 digest = vault.holdDigest(id);
        vm.expectRevert(IBreachZeroGuard.NotVerdictSigner.selector);
        vm.prank(verdictSigner);
        vault.approveHold(id, digest);
        vm.expectRevert(IBreachZeroGuard.NotVerdictSigner.selector);
        vm.prank(workflowOwner);
        vault.cancelHold(id, REASON, digest);
    }

    // ------------------------------------------------------------------ who may deliver

    function test_Report_FromAnotherSender_IsRejected() public {
        uint256 id = _requestHold(vault, whale, HELD);
        bytes memory report = _report(address(vault), id, CANCEL, REASON);
        bytes memory metadata = forwarder.metadataOf(workflow, bytes2(0));

        // Directly, by anyone, the workflow owner and the guard's governance included.
        address[4] memory senders = [stranger, workflowOwner, governance, attacker];
        for (uint256 i = 0; i < senders.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.NotForwarder.selector, senders[i]));
            vm.prank(senders[i]);
            receiver.onReport(metadata, report);
        }
        // Through another forwarder than the configured one.
        MockKeystoneForwarder other = new MockKeystoneForwarder();
        vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.NotForwarder.selector, address(other)));
        other.deliver(address(receiver), workflow, report);

        assertEq(uint8(vault.getHold(id).status), uint8(IBreachZeroGuard.HoldStatus.Pending));
    }

    function test_Report_FromAnotherWorkflow_IsRejected() public {
        uint256 id = _requestHold(vault, whale, HELD);
        bytes memory report = _report(address(vault), id, CANCEL, REASON);

        // Somebody else's workflow, with the same name.
        MockKeystoneForwarder.Workflow memory foreign = workflow;
        foreign.owner = attacker;
        vm.expectRevert(
            abi.encodeWithSelector(CREVerdictReceiver.WorkflowNotAllowed.selector, bytes32("workflowOwner"))
        );
        forwarder.deliver(address(receiver), foreign, report);

        // Another workflow of the right owner.
        foreign = workflow;
        foreign.name = _encodedName("price_feed_updater");
        vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.WorkflowNotAllowed.selector, bytes32("workflowName")));
        forwarder.deliver(address(receiver), foreign, report);

        // The workflow id is not pinned on this receiver: a redeployed workflow keeps working.
        foreign = workflow;
        foreign.id = keccak256("breachzero_verdicts, second deployment");
        forwarder.deliver(address(receiver), foreign, report);
        assertEq(uint8(vault.getHold(id).status), uint8(IBreachZeroGuard.HoldStatus.Cancelled));
    }

    function test_Report_WithAPinnedWorkflowId() public {
        CREVerdictReceiver pinned =
            new CREVerdictReceiver(address(forwarder), address(0), bytes10(0), WORKFLOW_ID, _guards(address(vault)));
        _reconfigure(vault, _config(), _rolesWithReceiver(address(pinned)));
        uint256 id = _requestHold(vault, whale, HELD);
        bytes memory report = _report(address(vault), id, APPROVE, REASON);
        assertTrue(pinned.workflowPinned());

        MockKeystoneForwarder.Workflow memory foreign = workflow;
        foreign.id = keccak256("another workflow");
        vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.WorkflowNotAllowed.selector, bytes32("workflowId")));
        forwarder.deliver(address(pinned), foreign, report);

        // Owner and name are not looked at when only the id is pinned.
        foreign = workflow;
        foreign.owner = attacker;
        foreign.name = bytes10(0);
        forwarder.deliver(address(pinned), foreign, report);
        assertTrue(vault.getHold(id).approved);
    }

    function test_Metadata_LengthsOfTheRealAndTheSimulatedForwarder() public {
        uint256 id = _requestHold(vault, whale, HELD);
        bytes memory report = _report(address(vault), id, APPROVE, REASON);
        bytes memory identity = abi.encodePacked(workflow.id, workflow.name, workflow.owner);
        assertEq(identity.length, 62);
        assertEq(forwarder.metadataOf(workflow, bytes2(0x0001)).length, 64, "what the production forwarder passes");

        // A pinned receiver needs the 62 bytes of workflow identity.
        vm.expectRevert(CREVerdictReceiver.MetadataMalformed.selector);
        forwarder.deliverRaw(address(receiver), "", report);
        bytes memory short = new bytes(61);
        vm.expectRevert(CREVerdictReceiver.MetadataMalformed.selector);
        forwarder.deliverRaw(address(receiver), short, report);

        forwarder.deliverRaw(address(receiver), identity, report);
        forwarder.deliverRaw(address(receiver), abi.encodePacked(identity, bytes2(0xbeef)), report);
        assertTrue(vault.getHold(id).approved);
    }

    /// @dev `cre workflow simulate` delivers through a mock forwarder that supplies no workflow
    ///      metadata. Only a receiver with nothing pinned accepts that, and it says so.
    function test_UnpinnedReceiver_AcceptsAnyWorkflow_AndSaysSo() public {
        CREVerdictReceiver unpinned =
            new CREVerdictReceiver(address(forwarder), address(0), bytes10(0), bytes32(0), _guards(address(vault)));
        _reconfigure(vault, _config(), _rolesWithReceiver(address(unpinned)));
        assertFalse(unpinned.workflowPinned());
        assertTrue(receiver.workflowPinned());

        uint256 id = _requestHold(vault, whale, HELD);
        bytes memory approve = _report(address(vault), id, APPROVE, REASON);
        vm.expectEmit(address(unpinned));
        emit CREVerdictReceiver.VerdictDelivered(address(vault), id, APPROVE, REASON, bytes32(0));
        forwarder.deliverRaw(address(unpinned), "", approve);

        // Any workflow of any owner gets through. The forwarder is still required.
        uint256 second = _requestHold(vault, alice, 6 ether);
        MockKeystoneForwarder.Workflow memory foreign =
            MockKeystoneForwarder.Workflow({id: keccak256("x"), name: bytes10("0123456789"), owner: attacker});
        forwarder.deliver(address(unpinned), foreign, _report(address(vault), second, CANCEL, REASON));
        assertEq(uint8(vault.getHold(second).status), uint8(IBreachZeroGuard.HoldStatus.Cancelled));
        bytes memory again = _report(address(vault), id, APPROVE, REASON);
        vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.NotForwarder.selector, attacker));
        vm.prank(attacker);
        unpinned.onReport("", again);
    }

    // ------------------------------------------------------------------ what a report may say

    function test_Report_ForAGuardTheReceiverDoesNotServe_IsRejected() public {
        // A second vault that even names the receiver as its verdict signer.
        vm.prank(governance);
        GuardedVault other =
            new GuardedVault(feeRecipient, _rolesWithReceiver(address(receiver)), _config(), CONFIG_DELAY);
        _seed(VaultCore(address(other)));
        _nextBlock();
        uint256 id = _requestHold(other, whale, HELD);

        bytes memory cancel = _report(address(other), id, CANCEL, REASON);
        vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.GuardNotServed.selector, address(other)));
        forwarder.deliver(address(receiver), workflow, cancel);
        // Something that is not a guard at all is not even asked about the hold.
        vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.GuardNotServed.selector, address(open)));
        forwarder.deliver(
            address(receiver),
            workflow,
            abi.encode(block.chainid, address(open), uint256(1), APPROVE, REASON, bytes32(0), _validUntil())
        );
        assertFalse(receiver.servesGuard(address(other)));
        assertTrue(receiver.servesGuard(address(vault)));
        assertEq(receiver.guards().length, 1);
        assertEq(uint8(other.getHold(id).status), uint8(IBreachZeroGuard.HoldStatus.Pending));
    }

    function test_Report_FromAnotherChain_IsRejected() public {
        uint256 id = _requestHold(vault, whale, HELD);
        // The same guard address, the same hold id, signed by the same workflow, for chain 1.
        bytes memory report =
            abi.encode(uint256(1), address(vault), id, CANCEL, REASON, _digest(address(vault), id), _validUntil());
        assertTrue(block.chainid != 1);
        vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.WrongChain.selector, 1));
        forwarder.deliver(address(receiver), workflow, report);
    }

    function test_MalformedReports_AreRejected() public {
        uint256 id = _requestHold(vault, whale, HELD);
        bytes32 digest = _digest(address(vault), id);
        uint64 validUntil = _validUntil();
        bytes memory good = _report(address(vault), id, CANCEL, REASON);
        assertEq(good.length, 224);

        // Too short, too long, and the five-field form without the hold digest and the expiry.
        bytes[4] memory wrongLength = [
            bytes(""),
            hex"01",
            abi.encodePacked(good, bytes1(0)),
            abi.encode(block.chainid, address(vault), id, CANCEL, REASON)
        ];
        for (uint256 i = 0; i < wrongLength.length; ++i) {
            vm.expectRevert(CREVerdictReceiver.ReportMalformed.selector);
            forwarder.deliver(address(receiver), workflow, wrongLength[i]);
        }

        // An address with bits above the twentieth byte.
        uint256 dirty = uint256(uint160(address(vault))) | (1 << 160);
        vm.expectRevert(CREVerdictReceiver.ReportMalformed.selector);
        forwarder.deliver(
            address(receiver),
            workflow,
            abi.encode(block.chainid, dirty, id, uint256(CANCEL), REASON, digest, validUntil)
        );
        // An expiry that does not fit a timestamp.
        vm.expectRevert(CREVerdictReceiver.ReportMalformed.selector);
        forwarder.deliver(
            address(receiver),
            workflow,
            abi.encode(block.chainid, address(vault), id, CANCEL, REASON, digest, uint256(type(uint64).max) + 1)
        );

        // Actions other than 1 and 2. 257 would be "approve" if only its low byte were read.
        uint256[4] memory actions = [uint256(0), 3, 257, type(uint256).max];
        for (uint256 i = 0; i < actions.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.UnknownAction.selector, actions[i]));
            forwarder.deliver(
                address(receiver),
                workflow,
                abi.encode(block.chainid, address(vault), id, actions[i], REASON, digest, validUntil)
            );
        }
        assertEq(uint8(vault.getHold(id).status), uint8(IBreachZeroGuard.HoldStatus.Pending));

        (address guard, uint256 holdId, uint8 action, bytes32 reason, bytes32 decodedDigest, uint64 decodedUntil) =
            receiver.decodeVerdict(good);
        assertEq(guard, address(vault));
        assertEq(holdId, id);
        assertEq(action, CANCEL);
        assertEq(reason, REASON);
        assertEq(decodedDigest, digest);
        assertEq(decodedUntil, validUntil);
    }

    // ------------------------------------------------------------------ which hold, and until when

    function test_HoldDigest_IsTheIdentityOfTheHold() public {
        uint256 id = _requestHold(vault, whale, HELD);
        assertEq(
            receiver.holdDigest(address(vault), id),
            keccak256(abi.encode(whale, uint128(HELD), uint64(vm.getBlockTimestamp()), SCOPE_WITHDRAW))
        );
        assertEq(receiver.holdDigest(address(vault), id), _digest(address(vault), id));

        // Approving a hold changes its release time and its flag, not its identity.
        bytes32 before_ = receiver.holdDigest(address(vault), id);
        forwarder.deliver(address(receiver), workflow, _report(address(vault), id, APPROVE, REASON));
        assertEq(receiver.holdDigest(address(vault), id), before_);
    }

    /// @dev Hold ids are a counter. A workflow that reviewed "hold 1" on a block that was later
    ///      replaced has reviewed some other hold than the one that now carries that number.
    function test_Verdict_ForAnotherHoldWithTheSameId_IsRejected() public {
        // What the workflow saw: alice asking for 6 ETH, as hold number 1.
        bytes32 reviewed =
            keccak256(abi.encode(alice, uint128(6 ether), uint64(vm.getBlockTimestamp()), SCOPE_WITHDRAW));
        // What is on the chain: the whale asking for 30 ETH, as hold number 1.
        uint256 id = _requestHold(vault, whale, HELD);
        assertEq(id, 1);

        bytes memory approve = abi.encode(block.chainid, address(vault), id, APPROVE, REASON, reviewed, _validUntil());
        vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.HoldMismatch.selector, id));
        forwarder.deliver(address(receiver), workflow, approve);
        assertFalse(vault.getHold(id).approved);

        // Any single field off is enough: the right account and time with another amount.
        reviewed = keccak256(abi.encode(whale, uint128(HELD - 1), uint64(vm.getBlockTimestamp()), SCOPE_WITHDRAW));
        vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.HoldMismatch.selector, id));
        forwarder.deliver(
            address(receiver),
            workflow,
            abi.encode(block.chainid, address(vault), id, CANCEL, REASON, reviewed, _validUntil())
        );
    }

    function test_Verdict_PastItsValidity_IsRejected() public {
        uint256 id = _requestHold(vault, whale, HELD);
        bytes memory cancel = _report(address(vault), id, CANCEL, REASON);
        uint64 validUntil = _validUntil();

        // Nobody delivers it for a while. The hold is still pending and still cancellable.
        vm.warp(uint256(validUntil) + 1);
        assertLt(vm.getBlockTimestamp(), vault.getHold(id).releaseAt);
        vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.VerdictExpired.selector, validUntil));
        forwarder.deliver(address(receiver), workflow, cancel);
        assertEq(uint8(vault.getHold(id).status), uint8(IBreachZeroGuard.HoldStatus.Pending));

        // Exactly at the limit it still counts.
        uint256 second = _requestHold(vault, alice, 6 ether);
        bytes memory approve = _report(address(vault), second, APPROVE, REASON);
        vm.warp(vm.getBlockTimestamp() + VALIDITY);
        forwarder.deliver(address(receiver), workflow, approve);
        assertTrue(vault.getHold(second).approved);
    }

    // ------------------------------------------------------------------ the forwarder's view

    function test_Erc165_AnnouncesTheReceiverInterface() public view {
        assertEq(IRECEIVER_ID, bytes4(0x805f2132));
        assertEq(type(IReceiver).interfaceId, IRECEIVER_ID);
        assertTrue(receiver.supportsInterface(IRECEIVER_ID));
        assertTrue(receiver.supportsInterface(type(IERC165).interfaceId));
        assertFalse(receiver.supportsInterface(0xffffffff));
        assertFalse(receiver.supportsInterface(0x12345678));
        // The check Chainlink's forwarder makes, with its 30k gas limit per call.
        assertTrue(ERC165Checker.supportsInterface(address(receiver), IRECEIVER_ID));
    }

    /// @dev Chainlink's forwarder swallows the receiver's revert and records a failed delivery.
    function test_Route_LikeTheRealForwarder_ReportsOnlySuccessOrFailure() public {
        uint256 id = _requestHold(vault, whale, HELD);

        bytes memory unknownHold = _report(address(vault), 99, APPROVE, REASON);
        vm.expectEmit(address(forwarder));
        emit MockKeystoneForwarder.ReportProcessed(address(receiver), bytes2(0x0001), false);
        bool delivered = forwarder.route(address(receiver), workflow, bytes2(0x0001), unknownHold);
        assertFalse(delivered);

        delivered =
            forwarder.route(address(receiver), workflow, bytes2(0x0002), _report(address(vault), id, APPROVE, REASON));
        assertTrue(delivered);
        assertTrue(vault.getHold(id).approved);

        // Something that is not a receiver is never called.
        assertFalse(
            forwarder.route(address(vault), workflow, bytes2(0x0003), _report(address(vault), id, APPROVE, REASON))
        );
        vm.expectRevert(abi.encodeWithSelector(MockKeystoneForwarder.InvalidReceiver.selector, address(vault)));
        forwarder.deliver(address(vault), workflow, "");
    }

    // ------------------------------------------------------------------ no other power

    function test_Receiver_HasNoWayToTakeOrMoveFunds() public {
        vm.deal(address(this), 3 ether);
        (bool ok,) = address(receiver).call{value: 1 ether}("");
        assertFalse(ok, "no receive function");
        (ok,) = address(receiver).call{value: 1 ether}(hex"12345678");
        assertFalse(ok, "no fallback");
        (ok,) = address(receiver).call{value: 1 ether}(
            abi.encodeCall(
                IReceiver.onReport, (forwarder.metadataOf(workflow, 0), _report(address(vault), 1, APPROVE, REASON))
            )
        );
        assertFalse(ok, "onReport takes no ETH");
        assertEq(address(receiver).balance, 0);

        // The whole external surface: one function that changes state, the rest reads.
        string memory artifact = vm.readFile("out/CREVerdictReceiver.sol/CREVerdictReceiver.json");
        string[] memory signatures = vm.parseJsonKeys(artifact, ".methodIdentifiers");
        assertEq(signatures.length, 14);
        uint256 nonpayable;
        for (uint256 i = 0; vm.keyExistsJson(artifact, _abiEntry(i, "type")); ++i) {
            if (!vm.keyExistsJson(artifact, _abiEntry(i, "stateMutability"))) continue; // events, errors
            bytes32 kind = keccak256(bytes(vm.parseJsonString(artifact, _abiEntry(i, "stateMutability"))));
            assertTrue(kind != keccak256("payable"), "nothing is payable");
            if (kind == keccak256("nonpayable")) ++nonpayable;
            bytes32 entry = keccak256(bytes(vm.parseJsonString(artifact, _abiEntry(i, "type"))));
            assertTrue(entry != keccak256("receive") && entry != keccak256("fallback"));
        }
        assertEq(nonpayable, 2, "the constructor and onReport");
    }

    function _abiEntry(uint256 index, string memory field) private pure returns (string memory) {
        return string.concat(".abi[", vm.toString(index), "].", field);
    }

    // ------------------------------------------------------------------ configuration

    function test_Constructor_FixesTheConfiguration() public view {
        assertEq(receiver.FORWARDER(), address(forwarder));
        assertEq(receiver.WORKFLOW_OWNER(), workflowOwner);
        assertEq(receiver.WORKFLOW_NAME(), workflow.name);
        assertEq(receiver.WORKFLOW_ID(), bytes32(0));
        assertEq(receiver.ACTION_APPROVE(), APPROVE);
        assertEq(receiver.ACTION_CANCEL(), CANCEL);
        assertEq(receiver.guards()[0], address(vault));
    }

    function test_Constructor_Validation() public {
        address[] memory one = _guards(address(vault));
        vm.expectRevert(abi.encodeWithSelector(CREVerdictReceiver.ConfigurationInvalid.selector, bytes32("forwarder")));
        new CREVerdictReceiver(address(0), workflowOwner, bytes10(0), bytes32(0), one);
        // A workflow name means nothing without the owner it belongs to.
        vm.expectRevert(
            abi.encodeWithSelector(CREVerdictReceiver.ConfigurationInvalid.selector, bytes32("workflowName"))
        );
        new CREVerdictReceiver(address(forwarder), address(0), workflow.name, bytes32(0), one);

        bytes memory guardsInvalid =
            abi.encodeWithSelector(CREVerdictReceiver.ConfigurationInvalid.selector, bytes32("guards"));
        vm.expectRevert(guardsInvalid);
        new CREVerdictReceiver(address(forwarder), workflowOwner, bytes10(0), bytes32(0), new address[](0));
        vm.expectRevert(guardsInvalid);
        new CREVerdictReceiver(address(forwarder), workflowOwner, bytes10(0), bytes32(0), _guards(address(0)));
        address[] memory twice = new address[](2);
        twice[0] = address(vault);
        twice[1] = address(vault);
        vm.expectRevert(guardsInvalid);
        new CREVerdictReceiver(address(forwarder), workflowOwner, bytes10(0), bytes32(0), twice);
        address[] memory tooMany = new address[](33);
        for (uint256 i = 0; i < tooMany.length; ++i) {
            tooMany[i] = address(uint160(i + 1));
        }
        vm.expectRevert(guardsInvalid);
        new CREVerdictReceiver(address(forwarder), workflowOwner, bytes10(0), bytes32(0), tooMany);
    }

    function test_EncodeWorkflowName_MatchesChainlinksExample() public view {
        // From Chainlink's "Building Consumer Contracts" guide:
        // "my_workflow" -> SHA-256 "b76f3ae1de..." -> 0x62373666336165316465.
        assertEq(receiver.encodeWorkflowName("my_workflow"), bytes10(0x62373666336165316465));
        assertEq(receiver.encodeWorkflowName("my_workflow"), bytes10("b76f3ae1de"));
        assertEq(receiver.encodeWorkflowName(WORKFLOW_NAME), _encodedName(WORKFLOW_NAME));
        assertEq(receiver.encodeWorkflowName(""), _encodedName(""));
    }
}
