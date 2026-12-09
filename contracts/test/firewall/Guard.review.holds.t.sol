// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {GuardedVault} from "../../src/firewall/demo/GuardedVault.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {CallbackAccount, Multicaller} from "./utils/Multicaller.sol";
import {NoHoldsHarness, NoReceive} from "./utils/ReviewHelpers.sol";

/// @notice Review findings M1 (the verdict signer could freeze an account), L3 (a hold that
///         cannot be paid had no exit) and L5 (a verdict named a hold by its id only), as
///         regression tests on the reviewer's scenarios.
contract GuardReviewHoldsTest is FirewallFixture {
    function _request(address account, uint256 amount) private returns (uint256 id) {
        vm.prank(account);
        id = vault.requestWithdraw(amount);
    }

    function _status(uint256 id) private view returns (IBreachZeroGuard.HoldStatus) {
        return vault.getHold(id).status;
    }

    function _forcedNext(address account) private view returns (bool forced) {
        (forced,) = vault.nextHoldTerms(account);
    }

    function _expectNotCancellable(uint256 id) private {
        bytes32 digest = vault.holdDigest(id);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotCancellable.selector, id));
        vm.prank(verdictSigner);
        vault.cancelHold(id, "again", digest);
    }

    // ------------------------------------------------------------------ M1: the freeze

    /// @notice The reviewer's ten rounds: an account that needs 48 hours to ask again (a treasury
    ///         behind a timelock) was cancelled every time, because the memory of the
    ///         cancellation ran out after 24. Now there is one round: the hold it opens two days
    ///         later is forced, the verdict signer cannot touch it, and it is paid.
    function test_M1_AnAccountThatIsSlowToAskAgain_IsNotFrozen() public {
        uint256 before = alice.balance;
        uint256 id = _request(alice, ALICE_DEPOSIT);
        IBreachZeroGuard.Hold memory hold = vault.getHold(id);
        assertFalse(hold.forced);

        // The verdict signer waits until one second before the release, then cancels.
        vm.warp(hold.releaseAt - 1);
        vm.roll(vm.getBlockNumber() + 1);
        _cancelHold(vault, id, "risk");
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT);

        // Alice's re-request executes 48 hours later (her timelock).
        vm.warp(vm.getBlockTimestamp() + 48 hours);
        vm.roll(vm.getBlockNumber() + 1);
        assertTrue(_forcedNext(alice), "the cancellation has NOT been forgotten");
        id = _request(alice, ALICE_DEPOSIT);
        hold = vault.getHold(id);
        assertTrue(hold.forced);
        assertEq(hold.releaseAt, vm.getBlockTimestamp() + FORCED_HOLD_DELAY);

        vm.warp(hold.releaseAt - 1);
        _expectNotCancellable(id);
        vm.warp(hold.releaseAt);
        vault.finalizeHold(id);
        assertEq(alice.balance, before + ALICE_DEPOSIT - _fee(ALICE_DEPOSIT));
        assertEq(vault.holdCount(), 2, "two requests, not ten");
    }

    /// @notice The configuration the reviewer used to make the window to react an hour wide next
    ///         to a seven day hold: there is no such setting any more. Whenever Alice looks
    ///         again, her next hold is forced.
    function test_M1_NoSettingMakesTheEntitlementLapse() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.holdDelay = 7 days;
        config.forcedHoldDelay = 7 days;
        _reconfigure(vault, config, _roles());

        uint256 id = _request(alice, ALICE_DEPOSIT);
        vm.warp(vault.getHold(id).releaseAt - 1);
        _cancelHold(vault, id, "risk");

        // Alice checks back two hours later, a week later, a quarter later.
        uint256[3] memory waits = [uint256(2 hours), 7 days, 90 days];
        for (uint256 i = 0; i < waits.length; ++i) {
            vm.warp(vm.getBlockTimestamp() + waits[i]);
            assertTrue(_forcedNext(alice));
        }
        id = _request(alice, ALICE_DEPOSIT);
        assertTrue(vault.getHold(id).forced);
        _expectNotCancellable(id);
        vm.warp(vault.getHold(id).releaseAt);
        vault.finalizeHold(id);
        assertEq(vault.balanceOf(alice), 0);
        assertEq(uint8(_status(id)), uint8(IBreachZeroGuard.HoldStatus.Released));
    }

    /// @notice The verdict signer and the guardian together, on the reviewer's configuration
    ///         (hold delay 7 days, pauses of 2 hours). A cancellation one second before the
    ///         release with a pause in the same block used to restart the game for ever: the
    ///         account could not ask while the memory ran. Now the pause costs two hours and the
    ///         hold after it is forced: one round, and paid inside the documented bound.
    function test_M1_CancelThenPause_NoLongerFreezes() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.holdDelay = 7 days;
        config.forcedHoldDelay = 7 days;
        config.maxPauseDuration = 2 hours;
        config.pauseCooldown = 2 hours;
        _reconfigure(vault, config, _roles());

        uint256 start = vm.getBlockTimestamp();
        uint256 before = alice.balance;
        uint256 id = _request(alice, ALICE_DEPOSIT);
        assertFalse(vault.getHold(id).forced);

        vm.warp(vault.getHold(id).releaseAt - 1);
        vm.roll(vm.getBlockNumber() + 1);
        _cancelHold(vault, id, "stall");
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, 2 hours);
        uint64 until = vault.pausedUntil(SCOPE_WITHDRAW);

        // Alice asks again at once, and is not let in while the pause lasts.
        assertTrue(_forcedNext(alice));
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ScopeIsPaused.selector, SCOPE_WITHDRAW, until));
        vm.prank(alice);
        vault.requestWithdraw(ALICE_DEPOSIT);

        // The first second she can. The entitlement is still there.
        vm.warp(until);
        vm.roll(vm.getBlockNumber() + 1);
        assertTrue(_forcedNext(alice), "the pause did not use the entitlement up");
        id = _request(alice, ALICE_DEPOSIT);
        assertTrue(vault.getHold(id).forced);
        _expectNotCancellable(id);

        // The guardian pauses once more, right before the release. Then it is paid.
        vm.warp(vault.getHold(id).releaseAt - 1);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, 2 hours);
        vm.warp(vault.pausedUntil(SCOPE_WITHDRAW));
        vault.finalizeHold(id);
        assertEq(alice.balance, before + ALICE_DEPOSIT - _fee(ALICE_DEPOSIT));

        uint256 took = vm.getBlockTimestamp() - start;
        assertLe(took, uint256(7 days) + 7 days + 3 * uint256(2 hours), "holdDelay + forcedHoldDelay + 3 pauses");
    }

    /// @notice The reviewer's schedule against the demo configuration: a pause in front of the
    ///         first request and one in front of the payout, 8 h 59 m 57 s. The suite used to
    ///         claim 8 h. The bound the guard documents now is
    ///         `holdDelay + forcedHoldDelay + 3 * maxPauseDuration` = 10 h, and this schedule is
    ///         inside it. (The schedule that gets to within two seconds of the bound, with a
    ///         third pause between the cancellation and the second request, is
    ///         `test_Forced_WorstCase_VerdictSignerAndGuardianTogether` in Guard.holds.t.sol.)
    function test_M1_DemoWorstCase_TheReviewersSchedule_IsInsideTheDocumentedBound() public {
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);
        vm.warp(vm.getBlockTimestamp() + 1);
        uint256 start = vm.getBlockTimestamp(); // the whale wants out now
        vm.expectRevert();
        vm.prank(whale);
        vault.requestWithdraw(10 ether);

        vm.warp(vault.pausedUntil(SCOPE_WITHDRAW));
        uint256 first = _request(whale, 10 ether);
        vm.warp(vault.getHold(first).releaseAt - 1);
        _cancelHold(vault, first, "stall");

        uint256 second = _request(whale, 10 ether); // in the same second as the cancellation
        vm.warp(vault.getHold(second).releaseAt - 1);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);
        vm.warp(vault.pausedUntil(SCOPE_WITHDRAW));
        vault.finalizeHold(second);

        uint256 took = vm.getBlockTimestamp() - start;
        assertEq(took, uint256(HOLD_DELAY) + FORCED_HOLD_DELAY + 2 * uint256(MAX_PAUSE) - 3, "8 h 59 m 57 s");
        assertLe(took, uint256(HOLD_DELAY) + FORCED_HOLD_DELAY + 3 * uint256(MAX_PAUSE));
    }

    // ------------------------------------------------------------------ M1: the entitlement and cancelOwnHold

    /// @notice Taking one's own hold back is not a verdict: the next hold is an ordinary one.
    function test_OwnCancel_DoesNotSetTheEntitlement() public {
        uint256 id = _request(alice, 10 ether);
        vm.prank(alice);
        vault.cancelOwnHold(id);
        assertFalse(_forcedNext(alice));
        assertFalse(vault.getHold(_request(alice, 10 ether)).forced);
    }

    /// @notice Nor does it use up an entitlement the account has: an ordinary hold taken back
    ///         while a forced one is owed leaves the forced one owed.
    function test_OwnCancel_OfAnOrdinaryHold_DoesNotClearTheEntitlement() public {
        uint256 kept = _request(alice, 5 ether); // an ordinary hold, opened first
        uint256 cancelled = _request(alice, 10 ether);
        _cancelHold(vault, cancelled, "risk");
        assertTrue(_forcedNext(alice));

        vm.prank(alice);
        vault.cancelOwnHold(kept);
        assertTrue(_forcedNext(alice), "still owed");
        uint256 next = _request(alice, 15 ether);
        assertTrue(vault.getHold(next).forced);
        _expectNotCancellable(next);
    }

    /// @notice The hole a sticky flag could open. The verdict signer cancels; the account opens
    ///         its forced hold (which uses the entitlement up) and then takes that hold back, to
    ///         change the amount, say. If that left it with nothing, its next hold would be an
    ///         ordinary one and the verdict signer could cancel again: a forced hold wasted by
    ///         its own owner, and the cancel-and-wait game back on. A forced hold that its
    ///         account takes back therefore leaves the account entitled to one.
    function test_OwnCancel_OfAForcedHold_LeavesTheAccountEntitled() public {
        uint256 first = _request(alice, 10 ether);
        _cancelHold(vault, first, "risk");

        uint256 forced = _request(alice, 10 ether);
        assertTrue(vault.getHold(forced).forced);
        assertFalse(_forcedNext(alice), "the forced hold used the entitlement");

        vm.prank(alice);
        vault.cancelOwnHold(forced);
        assertTrue(_forcedNext(alice), "and gave it back when it was taken back");
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT);

        // As often as the account likes: it never ends up cancellable.
        for (uint256 i = 0; i < 3; ++i) {
            uint256 again = _request(alice, 20 ether + i);
            assertTrue(vault.getHold(again).forced);
            _expectNotCancellable(again);
            vm.prank(alice);
            vault.cancelOwnHold(again);
        }
        uint256 last = _request(alice, ALICE_DEPOSIT);
        assertTrue(vault.getHold(last).forced);
        _expectNotCancellable(last);
        vm.warp(vault.getHold(last).releaseAt);
        vault.finalizeHold(last);
        assertEq(vault.balanceOf(alice), 0);
    }

    /// @notice The other order: own cancel first, verdict second. The verdict still counts once.
    function test_OwnCancel_ThenAVerdict_ThenTheForcedHold() public {
        uint256 id = _request(alice, 10 ether);
        vm.prank(alice);
        vault.cancelOwnHold(id);

        id = _request(alice, 10 ether);
        assertFalse(vault.getHold(id).forced);
        _cancelHold(vault, id, "risk");
        assertTrue(_forcedNext(alice));

        id = _request(alice, 10 ether);
        assertTrue(vault.getHold(id).forced);
        // The entitlement covers one hold: the one after it is ordinary, and cancellable.
        uint256 extra = _request(alice, 1 ether);
        assertFalse(vault.getHold(extra).forced);
        _cancelHold(vault, extra, "risk");
        assertTrue(_forcedNext(alice), "a second verdict, a second forced hold");
    }

    /// @notice The entitlement is never somebody else's.
    function test_Entitlement_IsPerAccount() public {
        uint256 id = _request(alice, 10 ether);
        _cancelHold(vault, id, "risk");
        assertFalse(_forcedNext(bob));
        assertFalse(vault.getHold(_request(bob, 1 ether)).forced);
        assertTrue(_forcedNext(alice));
    }

    // ------------------------------------------------------------------ L3: a hold that cannot be paid

    /// @notice The reviewer's wallet without a receive function. Its hold could never be paid,
    ///         the verdict signer could not cancel it after the delay and the wallet itself never
    ///         could: 10 ETH in `pendingHoldTotal` for good. Now the wallet takes it back.
    function test_L3_AHoldThatCannotBePaid_IsTakenBackByItsAccount() public {
        NoReceive wallet = new NoReceive();
        vm.deal(address(wallet), 10 ether);
        wallet.run(address(vault), 10 ether, abi.encodeCall(VaultCore.deposit, ()));
        wallet.run(address(vault), 0, abi.encodeCall(GuardedVault.requestWithdraw, (10 ether)));

        vm.warp(vm.getBlockTimestamp() + HOLD_DELAY);
        vm.roll(vm.getBlockNumber() + 1);
        vm.expectRevert(VaultCore.TransferFailed.selector);
        vault.finalizeHold(1);

        // The verdict signer still has no say after the delay.
        bytes32 digest = vault.holdDigest(1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotCancellable.selector, 1));
        vm.prank(verdictSigner);
        vault.cancelHold(1, "return it", digest);

        // A year later it still cannot be paid, and the wallet takes it back.
        vm.warp(vm.getBlockTimestamp() + 365 days);
        vm.expectRevert(VaultCore.TransferFailed.selector);
        vault.finalizeHold(1);

        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.HoldCancelled(1, "account");
        vm.expectEmit(true, true, true, true, address(vault));
        emit GuardedVault.WithdrawalReturned(address(wallet), 10 ether);
        wallet.run(address(vault), 0, abi.encodeCall(IBreachZeroGuard.cancelOwnHold, (1)));

        assertEq(vault.pendingHoldTotal(), 0);
        assertEq(vault.balanceOf(address(wallet)), 10 ether, "credited back");
        assertEq(uint8(_status(1)), uint8(IBreachZeroGuard.HoldStatus.Cancelled));
        (bool forced,) = vault.nextHoldTerms(address(wallet));
        assertFalse(forced, "taking a hold back is not a verdict");
    }

    function test_CancelOwnHold_OnlyTheAccount() public {
        uint256 id = _request(alice, 10 ether);
        address[5] memory others = [bob, governance, verdictSigner, guardian, stranger];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(IBreachZeroGuard.NotHoldAccount.selector);
            vm.prank(others[i]);
            vault.cancelOwnHold(id);
        }
        assertEq(uint8(_status(id)), uint8(IBreachZeroGuard.HoldStatus.Pending));
    }

    function test_CancelOwnHold_OnlyAPendingHold() public {
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 1));
        vm.prank(alice);
        vault.cancelOwnHold(1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 0));
        vm.prank(alice);
        vault.cancelOwnHold(0);

        uint256 id = _request(alice, 10 ether);
        vm.prank(alice);
        vault.cancelOwnHold(id);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, id));
        vm.prank(alice);
        vault.cancelOwnHold(id); // not twice

        id = _request(alice, 10 ether);
        vm.warp(vault.getHold(id).releaseAt);
        vault.finalizeHold(id);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, id));
        vm.prank(alice);
        vault.cancelOwnHold(id); // not after it was paid
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT - 10 ether);
    }

    /// @notice Any time while it is pending: before the release, after it, approved, forced,
    ///         with the scope paused and with the guard switched off.
    function test_CancelOwnHold_AnyTimeWhileItIsPending() public {
        // before the release time
        uint256 id = _request(alice, 1 ether);
        vm.prank(alice);
        vault.cancelOwnHold(id);

        // after it
        id = _request(alice, 1 ether);
        vm.warp(vault.getHold(id).releaseAt + 1 days);
        vm.prank(alice);
        vault.cancelOwnHold(id);

        // approved by a verdict
        id = _request(alice, 1 ether);
        _approveHold(vault, id);
        vm.prank(alice);
        vault.cancelOwnHold(id);

        // forced
        id = _request(alice, 1 ether);
        _cancelHold(vault, id, "risk");
        id = _request(alice, 1 ether);
        assertTrue(vault.getHold(id).forced);
        vm.prank(alice);
        vault.cancelOwnHold(id);

        // with the scope paused: a pause stops money from leaving, not from staying
        id = _request(alice, 1 ether);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);
        vm.prank(alice);
        vault.cancelOwnHold(id);
        vm.prank(guardian);
        vault.unpause(SCOPE_WITHDRAW);

        // with the guard switched off
        id = _request(alice, 1 ether);
        IBreachZeroGuard.GuardConfig memory off = _config();
        off.enabled = false;
        _reconfigure(vault, off, _roles());
        vm.prank(alice);
        vault.cancelOwnHold(id);

        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT);
        assertEq(vault.pendingHoldTotal(), 0);
        assertEq(address(vault).balance, TVL);
    }

    /// @notice Not from inside a guarded call or a payout: the returned amount would land in the
    ///         middle of the vault's own bookkeeping.
    function test_CancelOwnHold_CannotBeEnteredFromAGuardedCall() public {
        CallbackAccount account = new CallbackAccount();
        vm.deal(address(account), 20 ether);
        account.call(address(vault), 20 ether, abi.encodeCall(VaultCore.deposit, ()));
        _nextBlock();
        account.call(address(vault), 0, abi.encodeCall(GuardedVault.requestWithdraw, (5 ether))); // hold 1
        account.call(address(vault), 0, abi.encodeCall(GuardedVault.requestWithdraw, (5 ether))); // hold 2

        // from the payout of a direct withdrawal
        account.arm(address(vault), abi.encodeCall(IBreachZeroGuard.cancelOwnHold, (1)));
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        account.call(address(vault), 0, _withdrawData(1 ether));

        // from the payout of another hold
        vm.warp(vault.getHold(2).releaseAt);
        account.arm(address(vault), abi.encodeCall(IBreachZeroGuard.cancelOwnHold, (1)));
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vault.finalizeHold(2);

        account.disarm();
        account.call(address(vault), 0, abi.encodeCall(IBreachZeroGuard.cancelOwnHold, (1)));
        assertEq(vault.balanceOf(address(account)), 15 ether);
    }

    // ------------------------------------------------------------------ a host without a hold path

    /// @notice A host can declare that it has no hold path (`_guardHasHolds`, used by the proxy
    ///         retrofit to leave the hold code out). The switch only removes: every hold entry
    ///         point answers what it would answer for a hold that does not exist, and such a host
    ///         cannot open a hold that nothing could ever end.
    function test_NoHoldPath_TheEntryPointsAnswerNotPending_AndNoHoldCanBeOpened() public {
        NoHoldsHarness harness = new NoHoldsHarness{value: 100 ether}();
        harness.init(_roles(), _config(), CONFIG_DELAY);

        vm.expectRevert(abi.encodeWithSignature("Panic(uint256)", 0x01));
        vm.prank(alice);
        harness.hold(1 ether);
        vm.expectRevert(abi.encodeWithSignature("Panic(uint256)", 0x01));
        harness.holdFor("harness", alice, 1 ether);
        assertEq(harness.holdCount(), 0);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 1));
        harness.finalizeHold(1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 1));
        vm.prank(alice);
        harness.cancelOwnHold(1);
        vm.expectRevert(IBreachZeroGuard.NotVerdictSigner.selector);
        harness.approveHold(1, bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 1));
        vm.prank(verdictSigner);
        harness.approveHold(1, bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 1));
        vm.prank(verdictSigner);
        harness.cancelHold(1, "x", bytes32(0));
        assertEq(uint8(harness.getHold(1).status), uint8(IBreachZeroGuard.HoldStatus.None));

        // Everything else is the guard as usual: the caps, for one.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, 21 ether, 20 ether));
        harness.adminPay(alice, 21 ether);
    }

    // ------------------------------------------------------------------ L5: which hold a verdict is for

    /// @notice The reviewer's reorg. The verdict service reviews hold 1 (Alice, benign) and signs
    ///         its approval. A one-block reorg puts the attacker's request first, so id 1 is now
    ///         the attacker's 500 ETH. The very same signed transaction used to approve it: a
    ///         same-block exit past every cap, that nobody reviewed. Now it names Alice's hold by
    ///         digest and does not apply to anybody else's.
    function test_L5_AVerdictIsForOneHold_AReorgDoesNotMoveItToAnother() public {
        vm.prank(attacker);
        vault.deposit{value: 500 ether}();
        uint256 fork = vm.snapshotState();

        // History A: what the verdict service saw.
        _request(alice, 10 ether);
        assertEq(vault.getHold(1).account, alice);
        bytes32 reviewed = vault.holdDigest(1);
        bytes memory verdict = abi.encodeCall(IBreachZeroGuard.approveHold, (1, reviewed)); // signed and broadcast

        // History B: the same block, re-ordered.
        vm.revertToState(fork);
        _request(attacker, 500 ether);
        _request(alice, 10 ether);

        vm.prank(verdictSigner);
        (bool ok, bytes memory out) = address(vault).call(verdict);
        assertFalse(ok);
        assertEq(out, abi.encodeWithSelector(IBreachZeroGuard.HoldMismatch.selector, 1));
        IBreachZeroGuard.Hold memory hold = vault.getHold(1);
        assertEq(hold.account, attacker);
        assertFalse(hold.approved);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotReleasable.selector, 1, hold.releaseAt));
        vault.finalizeHold(1);

        // The hold the service did review is now number 2, and its digest is the one it signed.
        assertEq(vault.holdDigest(2), reviewed);
        vm.prank(verdictSigner);
        vault.approveHold(2, reviewed);
        assertTrue(vault.getHold(2).approved);
    }

    function test_L5_ACancellationIsForOneHoldToo() public {
        uint256 first = _request(alice, 10 ether);
        uint256 second = _request(bob, 10 ether);
        bytes32 digestOfFirst = vault.holdDigest(first);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldMismatch.selector, second));
        vm.prank(verdictSigner);
        vault.cancelHold(second, "risk", digestOfFirst);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldMismatch.selector, first));
        vm.prank(verdictSigner);
        vault.cancelHold(first, "risk", bytes32(0));
        assertFalse(_forcedNext(alice));
        assertFalse(_forcedNext(bob));

        vm.prank(verdictSigner);
        vault.cancelHold(first, "risk", digestOfFirst);
        assertEq(uint8(_status(first)), uint8(IBreachZeroGuard.HoldStatus.Cancelled));
        assertEq(uint8(_status(second)), uint8(IBreachZeroGuard.HoldStatus.Pending));
    }

    /// @dev The digest, spelled out: the four fields that never change after the hold was opened.
    function test_L5_HoldDigest_IsTheDocumentedHash() public {
        uint256 id = _request(alice, 10 ether);
        IBreachZeroGuard.Hold memory hold = vault.getHold(id);
        bytes32 expected = keccak256(abi.encode(alice, uint128(10 ether), uint64(vm.getBlockTimestamp()), SCOPE_WITHDRAW));
        assertEq(vault.holdDigest(id), expected);
        assertEq(vault.holdDigest(id), keccak256(abi.encode(hold.account, hold.amount, hold.requestedAt, hold.scope)));

        // It does not change when the hold is approved (the release time does).
        _nextBlock();
        _approveHold(vault, id);
        assertEq(vault.holdDigest(id), expected);
        // A different amount, account or moment is a different digest; no hold is the zero record.
        assertTrue(vault.holdDigest(_request(alice, 10 ether)) != expected);
        assertTrue(vault.holdDigest(_request(bob, 10 ether)) != expected);
        assertEq(vault.holdDigest(99), keccak256(abi.encode(address(0), uint128(0), uint64(0), bytes32(0))));
    }

    /// @notice DOCUMENTED BEHAVIOUR (the reviewer's "one key against a quorum"). A verdict that
    ///         approves a hold releases it at once, and a released hold is not counted against
    ///         any cap or threshold: 1,000 ETH goes in and out of a 200 ETH vault inside one
    ///         block. That is what a verdict is, and it is why the verdict key matters. The
    ///         notes of `approveHold` say so.
    function test_L5_Documented_AnApprovedHoldLeavesAtOnceAndOutsideTheCaps() public {
        Multicaller account = new Multicaller();
        Multicaller.Call[] memory calls = new Multicaller.Call[](2);
        calls[0] = Multicaller.Call(address(vault), 1_000 ether, abi.encodeCall(VaultCore.deposit, ()));
        calls[1] = Multicaller.Call(address(vault), 0, abi.encodeCall(GuardedVault.requestWithdraw, (1_000 ether)));
        vm.prank(attacker);
        account.run{value: 1_000 ether}(calls);

        _approveHold(vault, 1);
        vault.finalizeHold(1);
        assertEq(address(account).balance, 1_000 ether - _fee(1_000 ether));
        assertEq(address(vault).balance, TVL);
    }
}
