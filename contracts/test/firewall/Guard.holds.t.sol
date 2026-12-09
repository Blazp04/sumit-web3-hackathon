// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {GuardedVault} from "../../src/firewall/demo/GuardedVault.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {GuardHarness} from "./utils/GuardHarness.sol";
import {CallbackAccount} from "./utils/Multicaller.sol";

/// @notice Layer 4: request, approve, cancel, finalize, and the forced hold that keeps a verdict
///         from becoming a freeze.
contract GuardHoldsTest is FirewallFixture {
    uint256 internal constant AMOUNT = 60 ether; // above T2 and above every cap of a 200 ETH vault

    function _request(address account, uint256 amount) private returns (uint256 id) {
        vm.prank(account);
        id = vault.requestWithdraw(amount);
    }

    function _status(uint256 id) private view returns (IBreachZeroGuard.HoldStatus) {
        return vault.getHold(id).status;
    }

    // ------------------------------------------------------------------ request

    function test_Request_DebitsTheAccountAndMovesNothing() public {
        uint64 releaseAt = uint64(vm.getBlockTimestamp()) + HOLD_DELAY;
        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.HoldRequested(1, whale, SCOPE_WITHDRAW, AMOUNT, releaseAt, false);
        uint256 id = _request(whale, AMOUNT);

        assertEq(id, 1);
        assertEq(vault.holdCount(), 1);
        assertEq(vault.pendingHoldTotal(), AMOUNT);
        assertEq(vault.balanceOf(whale), WHALE_DEPOSIT - AMOUNT);
        assertEq(vault.totalDeposits(), TVL - AMOUNT);
        assertEq(address(vault).balance, TVL, "a request moves no ETH");

        IBreachZeroGuard.Hold memory hold = vault.getHold(id);
        assertEq(hold.account, whale);
        assertEq(hold.amount, AMOUNT);
        assertEq(hold.requestedAt, vm.getBlockTimestamp());
        assertEq(hold.releaseAt, releaseAt);
        assertEq(hold.scope, SCOPE_WITHDRAW);
        assertEq(uint8(hold.status), uint8(IBreachZeroGuard.HoldStatus.Pending));
        assertFalse(hold.forced);
        assertFalse(hold.approved);

        (bool forced, uint32 delay) = vault.nextHoldTerms(whale);
        assertFalse(forced);
        assertEq(delay, HOLD_DELAY);
    }

    function test_Request_IdsCountUpAndTotalsAddUp() public {
        assertEq(_request(whale, 10 ether), 1);
        assertEq(_request(alice, 7 ether), 2);
        assertEq(_request(whale, 1 ether), 3);
        assertEq(vault.holdCount(), 3);
        assertEq(vault.pendingHoldTotal(), 18 ether);
        assertEq(uint8(_status(4)), uint8(IBreachZeroGuard.HoldStatus.None));
    }

    function test_Request_Zero_Reverts() public {
        vm.expectRevert(IBreachZeroGuard.HoldAmountZero.selector);
        vm.prank(whale);
        vault.requestWithdraw(0);
    }

    function test_Request_MoreThanTheBalance_Reverts() public {
        vm.expectRevert(VaultCore.InsufficientBalance.selector);
        vm.prank(alice);
        vault.requestWithdraw(ALICE_DEPOSIT + 1);
    }

    function test_Request_AmountBeyond128Bits_Panics() public {
        GuardHarness harness = new GuardHarness();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        vm.expectRevert(abi.encodeWithSignature("Panic(uint256)", 0x11));
        harness.holdFor("harness", alice, uint256(type(uint128).max) + 1);
    }

    // ------------------------------------------------------------------ finalize

    function test_Finalize_BeforeTheDelay_Reverts() public {
        uint256 id = _request(whale, AMOUNT);
        uint64 releaseAt = vault.getHold(id).releaseAt;

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotReleasable.selector, id, releaseAt));
        vault.finalizeHold(id);

        vm.warp(releaseAt - 1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotReleasable.selector, id, releaseAt));
        vm.prank(whale);
        vault.finalizeHold(id);
    }

    /// @dev Anyone may finalize; the money goes to the account in the hold and nowhere else.
    function test_Finalize_AfterTheDelay_ByAThirdParty_PaysTheAccount() public {
        uint256 id = _request(whale, AMOUNT);
        vm.warp(vault.getHold(id).releaseAt);
        vm.roll(vm.getBlockNumber() + 300);
        uint256 whaleBefore = whale.balance;
        uint256 feesBefore = feeRecipient.balance;

        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.HoldReleased(id, whale, AMOUNT);
        vm.expectEmit(true, true, true, true, address(vault));
        emit VaultCore.Withdrawn(whale, AMOUNT, _fee(AMOUNT));
        vm.prank(stranger);
        vault.finalizeHold(id);

        assertEq(whale.balance, whaleBefore + AMOUNT - _fee(AMOUNT));
        assertEq(feeRecipient.balance, feesBefore + _fee(AMOUNT));
        assertEq(stranger.balance, 0);
        assertEq(address(vault).balance, TVL - AMOUNT);
        assertEq(vault.pendingHoldTotal(), 0);
        assertEq(uint8(_status(id)), uint8(IBreachZeroGuard.HoldStatus.Released));

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, id));
        vault.finalizeHold(id);
    }

    function test_Finalize_UnknownHold_Reverts() public {
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 7));
        vault.finalizeHold(7);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 0));
        vault.finalizeHold(0);
    }

    /// @dev 60 ETH is more than the transaction cap (40), the block cap (50) and T2 (25) allow
    ///      directly. A hold that waited is not measured against any of them, and does not use
    ///      up the caps of the block it is paid in.
    function test_Finalize_BypassesCapsAndThresholds() public {
        uint256 id = _request(whale, AMOUNT);
        vm.warp(vault.getHold(id).releaseAt);
        vm.roll(vm.getBlockNumber() + 300);
        vault.finalizeHold(id);

        (IBreachZeroGuard.CapUsage memory perTx, IBreachZeroGuard.CapUsage memory perBlock, IBreachZeroGuard.CapUsage memory perWindow)
        = vault.capUsage();
        assertEq(perTx.used, 0);
        assertEq(perBlock.used, 0);
        assertEq(perWindow.used, 0);

        // The direct path in the same block still has its full cap, of the smaller balance.
        _attestedCall(address(vault), whale, _withdrawData(20 ether), 0);
        (, perBlock,) = vault.capUsage();
        assertEq(perBlock.used, 20 ether);
        assertEq(perBlock.cap, 35 ether);
    }

    /// @dev What a release may take out is bounded by the hold itself.
    function test_Finalize_PayingOutMoreThanTheHold_Reverts() public {
        GuardHarness harness = new GuardHarness{value: 100 ether}();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        vm.prank(alice);
        uint256 id = harness.hold(10 ether);
        vm.warp(vm.getBlockTimestamp() + HOLD_DELAY);

        harness.setOverpay(1);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.InvariantViolated.selector, bytes32("guard.hold.payout"))
        );
        harness.finalizeHold(id);

        harness.setOverpay(0);
        uint256 before = alice.balance;
        harness.finalizeHold(id);
        assertEq(alice.balance, before + 10 ether);
    }

    function test_Finalize_RunsTheInvariants() public {
        GuardHarness harness = new GuardHarness{value: 100 ether}();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        vm.prank(alice);
        uint256 id = harness.hold(10 ether);
        vm.warp(vm.getBlockTimestamp() + HOLD_DELAY);
        harness.setBrokenInvariant(true);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.InvariantViolated.selector, bytes32("switch")));
        harness.finalizeHold(id);
    }

    function test_Finalize_RespectsAPauseOfItsScope() public {
        uint256 id = _request(whale, AMOUNT);
        vm.warp(vault.getHold(id).releaseAt);

        // A pause of another scope is not in the way of this hold.
        vm.prank(guardian);
        vault.guardianPause(SCOPE_DEPOSIT, MAX_PAUSE);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);
        uint64 until = vault.pausedUntil(SCOPE_WITHDRAW);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ScopeIsPaused.selector, SCOPE_WITHDRAW, until));
        vault.finalizeHold(id);

        // The pause runs out by itself and the guardian cannot renew it before the cooldown.
        vm.warp(until);
        vm.expectRevert(
            abi.encodeWithSelector(
                IBreachZeroGuard.PauseCoolingDown.selector, SCOPE_WITHDRAW, until + PAUSE_COOLDOWN
            )
        );
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, 1);
        vault.finalizeHold(id);
        assertEq(uint8(_status(id)), uint8(IBreachZeroGuard.HoldStatus.Released));
    }

    function test_Finalize_CannotBeEnteredFromAGuardedCall_NorTheOtherWayRound() public {
        CallbackAccount account = new CallbackAccount();
        vm.deal(address(account), 20 ether);
        account.call(address(vault), 20 ether, abi.encodeCall(VaultCore.deposit, ()));
        _nextBlock();
        uint256 id = abi.decode(
            account.call(address(vault), 0, abi.encodeCall(GuardedVault.requestWithdraw, (10 ether))), (uint256)
        );
        vm.warp(vault.getHold(id).releaseAt);
        vm.roll(vm.getBlockNumber() + 1);

        // finalize from inside a withdrawal
        account.arm(address(vault), abi.encodeCall(IBreachZeroGuard.finalizeHold, (id)));
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        account.call(address(vault), 0, _withdrawData(1 ether));

        // a withdrawal from inside the payout of finalize
        account.arm(address(vault), _withdrawData(1 ether));
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vault.finalizeHold(id);

        account.disarm();
        vault.finalizeHold(id);
        assertEq(address(account).balance, 10 ether - _fee(10 ether));
    }

    // ------------------------------------------------------------------ approve

    function test_Approve_ReleasesEarly() public {
        uint256 id = _request(whale, AMOUNT);
        _nextBlock();
        bytes32 digest = vault.holdDigest(id);

        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.HoldApproved(id);
        vm.prank(verdictSigner);
        vault.approveHold(id, digest);

        IBreachZeroGuard.Hold memory hold = vault.getHold(id);
        assertTrue(hold.approved);
        assertEq(hold.releaseAt, vm.getBlockTimestamp());
        assertEq(uint8(hold.status), uint8(IBreachZeroGuard.HoldStatus.Pending));

        uint256 before = whale.balance;
        vault.finalizeHold(id);
        assertEq(whale.balance, before + AMOUNT - _fee(AMOUNT));
    }

    function test_Approve_OnlyTheVerdictSigner() public {
        uint256 id = _request(whale, AMOUNT);
        bytes32 digest = vault.holdDigest(id);
        address[4] memory others = [governance, attester, guardian, whale];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(IBreachZeroGuard.NotVerdictSigner.selector);
            vm.prank(others[i]);
            vault.approveHold(id, digest);
        }
    }

    function test_Approve_OnlyAPendingHold() public {
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 1));
        vm.prank(verdictSigner);
        vault.approveHold(1, bytes32(0));

        uint256 id = _request(whale, AMOUNT);
        bytes32 digest = vault.holdDigest(id);
        _cancelHold(vault, id, "x");
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, id));
        vm.prank(verdictSigner);
        vault.approveHold(id, digest);
    }

    /// @dev Approval brings the release forward. It never pushes back one that is already due.
    function test_Approve_AfterTheDelay_DoesNotMoveTheReleaseTime() public {
        uint256 id = _request(whale, AMOUNT);
        uint64 releaseAt = vault.getHold(id).releaseAt;
        vm.warp(releaseAt + 100);
        _approveHold(vault, id);
        assertEq(vault.getHold(id).releaseAt, releaseAt);
    }

    // ------------------------------------------------------------------ cancel

    function test_Cancel_CreditsTheBalanceBack() public {
        uint256 id = _request(whale, AMOUNT);
        _nextBlock();
        bytes32 digest = vault.holdDigest(id);

        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.HoldCancelled(id, "flash loan in trace");
        vm.expectEmit(true, true, true, true, address(vault));
        emit GuardedVault.WithdrawalReturned(whale, AMOUNT);
        vm.prank(verdictSigner);
        vault.cancelHold(id, "flash loan in trace", digest);

        assertEq(vault.balanceOf(whale), WHALE_DEPOSIT);
        assertEq(vault.totalDeposits(), TVL);
        assertEq(vault.pendingHoldTotal(), 0);
        assertEq(address(vault).balance, TVL);
        assertEq(uint8(_status(id)), uint8(IBreachZeroGuard.HoldStatus.Cancelled));

        vm.warp(vm.getBlockTimestamp() + HOLD_DELAY);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, id));
        vault.finalizeHold(id);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, id));
        vm.prank(verdictSigner);
        vault.cancelHold(id, "again", digest);
    }

    function test_Cancel_OnlyTheVerdictSigner() public {
        uint256 id = _request(whale, AMOUNT);
        bytes32 digest = vault.holdDigest(id);
        address[4] memory others = [governance, attester, guardian, whale];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(IBreachZeroGuard.NotVerdictSigner.selector);
            vm.prank(others[i]);
            vault.cancelHold(id, "x", digest);
        }
    }

    /// @dev Once the delay has passed the verdict signer has lost its say.
    function test_Cancel_AfterTheDelay_Reverts() public {
        uint256 id = _request(whale, AMOUNT);
        bytes32 digest = vault.holdDigest(id);
        vm.warp(vault.getHold(id).releaseAt);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotCancellable.selector, id));
        vm.prank(verdictSigner);
        vault.cancelHold(id, "too late", digest);
        vault.finalizeHold(id);
    }

    function test_Cancel_AfterAnApproval_Reverts() public {
        uint256 id = _request(whale, AMOUNT);
        bytes32 digest = vault.holdDigest(id);
        _approveHold(vault, id);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotCancellable.selector, id));
        vm.prank(verdictSigner);
        vault.cancelHold(id, "changed my mind", digest);
    }

    /// @dev A pause stops money from leaving. It does not stop a verdict from returning a hold.
    function test_Cancel_WorksWhileTheScopeIsPaused() public {
        uint256 id = _request(whale, AMOUNT);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);
        _cancelHold(vault, id, "x");
        assertEq(vault.balanceOf(whale), WHALE_DEPOSIT);
    }

    // ------------------------------------------------------------------ forced holds

    /// @dev The property behind "delays, never confiscates": the verdict signer gets one
    ///      cancellation. The account's next hold is forced: longer, and out of the signer's reach.
    function test_Forced_AfterACancellation_CannotBeCancelledAndWaitsLonger() public {
        uint256 first = _request(whale, AMOUNT);
        _cancelHold(vault, first, "x");
        _nextBlock();

        (bool forced, uint32 delay) = vault.nextHoldTerms(whale);
        assertTrue(forced);
        assertEq(delay, FORCED_HOLD_DELAY);

        uint64 releaseAt = uint64(vm.getBlockTimestamp()) + FORCED_HOLD_DELAY;
        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.HoldRequested(2, whale, SCOPE_WITHDRAW, AMOUNT, releaseAt, true);
        uint256 second = _request(whale, AMOUNT);
        assertTrue(vault.getHold(second).forced);
        bytes32 digest = vault.holdDigest(second);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotCancellable.selector, second));
        vm.prank(verdictSigner);
        vault.cancelHold(second, "again", digest);

        // It waits the forced delay, not the ordinary one.
        vm.warp(vm.getBlockTimestamp() + HOLD_DELAY);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotReleasable.selector, second, releaseAt));
        vault.finalizeHold(second);

        vm.warp(releaseAt);
        uint256 before = whale.balance;
        vault.finalizeHold(second);
        assertEq(whale.balance, before + AMOUNT - _fee(AMOUNT));
    }

    function test_Forced_CanStillBeApprovedEarly() public {
        uint256 first = _request(whale, AMOUNT);
        _cancelHold(vault, first, "x");
        uint256 second = _request(whale, AMOUNT);
        _approveHold(vault, second);
        vault.finalizeHold(second);
        assertEq(uint8(_status(second)), uint8(IBreachZeroGuard.HoldStatus.Released));
    }

    /// @dev The entitlement to a forced hold belongs to the cancelled account and to its NEXT hold,
    ///      whenever that is opened. No clock is involved: a year later it is still there, and one
    ///      hold uses it up.
    function test_Forced_OnlyTheCancelledAccount_ItsNextHoldWheneverThatIs_AndOnlyThatOne() public {
        uint256 first = _request(whale, AMOUNT);
        _cancelHold(vault, first, "x");

        // Another account is not affected.
        (bool forced,) = vault.nextHoldTerms(alice);
        assertFalse(forced);
        assertFalse(vault.getHold(_request(alice, 1 ether)).forced);

        // A year on the whale's next hold is still forced.
        vm.warp(vm.getBlockTimestamp() + 365 days);
        vm.roll(vm.getBlockNumber() + 1);
        uint32 delay;
        (forced, delay) = vault.nextHoldTerms(whale);
        assertTrue(forced);
        assertEq(delay, FORCED_HOLD_DELAY);
        assertTrue(vault.getHold(_request(whale, 1 ether)).forced);

        // That hold used the entitlement up: the one after it is an ordinary hold again.
        (forced, delay) = vault.nextHoldTerms(whale);
        assertFalse(forced);
        assertEq(delay, HOLD_DELAY);
        assertFalse(vault.getHold(_request(whale, 1 ether)).forced);
    }

    /// @dev The worst a hostile verdict signer and a hostile guardian can do together to an
    ///      account that asks again as soon as it can: one cancellation, the forced delay, and one
    ///      pause in front of each of the three things that have to happen while the scope is open
    ///      (first request, second request, payout). The bound in the guard's notes,
    ///      `holdDelay + forcedHoldDelay + 3 * maxPauseDuration`, is 10 hours for the demo
    ///      configuration; the schedule below gets within two seconds of it.
    function test_Forced_WorstCase_VerdictSignerAndGuardianTogether() public {
        // The guardian pauses one second before the whale decides to leave.
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);
        vm.warp(vm.getBlockTimestamp() + 1);
        uint256 start = vm.getBlockTimestamp();
        vm.expectRevert();
        vm.prank(whale);
        vault.requestWithdraw(AMOUNT);

        // First request the moment the pause ends; the verdict signer cancels it one second
        // before its release.
        vm.warp(vault.pausedUntil(SCOPE_WITHDRAW));
        uint256 first = _request(whale, AMOUNT);
        vm.warp(vault.getHold(first).releaseAt - 1);
        _cancelHold(vault, first, "stall");

        // The whale's next transaction lands a second later. By then the cooldown of the first
        // pause is over and the guardian is in front of it with a second one.
        vm.warp(vm.getBlockTimestamp() + 1);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);
        vm.expectRevert();
        vm.prank(whale);
        vault.requestWithdraw(AMOUNT);

        // Second request the moment that pause ends: forced, so nobody can cancel it.
        vm.warp(vault.pausedUntil(SCOPE_WITHDRAW));
        uint256 second = _request(whale, AMOUNT);
        IBreachZeroGuard.Hold memory hold = vault.getHold(second);
        assertTrue(hold.forced);
        assertEq(hold.releaseAt, vm.getBlockTimestamp() + FORCED_HOLD_DELAY);

        // A third pause one second before the release.
        vm.warp(hold.releaseAt - 1);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);
        uint64 until = vault.pausedUntil(SCOPE_WITHDRAW);
        vm.warp(until - 1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ScopeIsPaused.selector, SCOPE_WITHDRAW, until));
        vault.finalizeHold(second);

        // There is no fourth: the guardian is cooling down and the hold is paid.
        vm.warp(until);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.PauseCoolingDown.selector, SCOPE_WITHDRAW, until + PAUSE_COOLDOWN)
        );
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, 1);
        vault.finalizeHold(second);
        assertEq(uint8(_status(second)), uint8(IBreachZeroGuard.HoldStatus.Released));

        uint256 took = vm.getBlockTimestamp() - start;
        uint256 bound = uint256(HOLD_DELAY) + FORCED_HOLD_DELAY + 3 * uint256(MAX_PAUSE);
        assertEq(bound, 10 hours);
        assertEq(took, bound - 2, "three pauses, not one");
        assertLe(took, bound);
    }

    // ------------------------------------------------------------------ the screener is offline

    /// @dev With no attestation service small withdrawals keep working, and a large one goes out
    ///      through a hold that its owner finalizes after the delay. Nobody's signature is needed.
    function test_NoScreener_SmallPassesLargeGoesThroughAHold() public {
        vm.prank(alice);
        vault.withdraw(2 ether);

        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, alice, VaultCore.withdraw.selector)
        );
        vm.prank(alice);
        vault.withdraw(20 ether);

        uint256 id = _request(alice, 20 ether);
        vm.warp(vault.getHold(id).releaseAt);
        vm.roll(vm.getBlockNumber() + 300);
        uint256 before = alice.balance;
        vm.prank(alice);
        vault.finalizeHold(id);
        assertEq(alice.balance, before + 20 ether - _fee(20 ether));
    }

    function test_Request_WhileTheScopeIsPaused_Reverts() public {
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);
        uint64 until = vault.pausedUntil(SCOPE_WITHDRAW);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ScopeIsPaused.selector, SCOPE_WITHDRAW, until));
        vm.prank(whale);
        vault.requestWithdraw(AMOUNT);
    }

    /// @dev A released hold is an ordinary withdrawal that waited: the fee is the one in force
    ///      when it is paid.
    function test_Finalize_ChargesTheFeeInForceAtRelease() public {
        uint256 id = _request(whale, AMOUNT);
        _attestedCall(address(vault), governance, abi.encodeCall(VaultCore.setFee, (200)), 0);
        vm.warp(vault.getHold(id).releaseAt);
        uint256 before = whale.balance;
        vault.finalizeHold(id);
        assertEq(whale.balance, before + AMOUNT - (AMOUNT * 200) / 10_000);
    }
}
