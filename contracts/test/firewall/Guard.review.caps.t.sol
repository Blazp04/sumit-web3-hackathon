// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {DemoToken} from "../../src/firewall/demo/DemoToken.sol";
import {GuardedVault} from "../../src/firewall/demo/GuardedVault.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {GuardHarness} from "./utils/GuardHarness.sol";
import {CallbackAccount, Multicaller} from "./utils/Multicaller.sol";

/// @notice Review findings M2 (the cap bases counted pending holds and same-transaction
///         deposits) and L2 (window base, boundary burst, dust base), on the reviewer's
///         scenarios, and the boundaries of the cap model that replaced the three bases: one
///         base per window, frozen when the window opens.
contract GuardReviewCapsTest is FirewallFixture {
    function _caps(IBreachZeroGuard guard) private view returns (uint256 perTx, uint256 perBlock, uint256 perWindow) {
        (IBreachZeroGuard.CapUsage memory a, IBreachZeroGuard.CapUsage memory b, IBreachZeroGuard.CapUsage memory c) =
            guard.capUsage();
        return (a.cap, b.cap, c.cap);
    }

    function _used(IBreachZeroGuard guard) private view returns (uint256 perBlock, uint256 perWindow) {
        (, IBreachZeroGuard.CapUsage memory b, IBreachZeroGuard.CapUsage memory c) = guard.capUsage();
        return (b.used, c.used);
    }

    function _windowEnd(IBreachZeroGuard guard) private view returns (uint256) {
        (,, IBreachZeroGuard.CapUsage memory c) = guard.capUsage();
        return c.resetsAt;
    }

    /// @dev `member` takes 4.99 ETH (under T1, no attestation) up to `count` times, each its own
    ///      transaction, all in the current block. Returns how many went through.
    function _drip(address member, uint256 count) private returns (uint256 done) {
        for (uint256 i = 0; i < count; ++i) {
            vm.prank(member);
            try vault.withdraw(4.99 ether) {
                ++done;
            } catch {
                break;
            }
        }
    }

    function _capsOnlyConfig() private pure returns (IBreachZeroGuard.GuardConfig memory config) {
        config = _config();
        // A caps-only deployment: no screener, no hold threshold, and the smallest floor there is.
        config.attestThreshold = type(uint128).max;
        config.holdThreshold = type(uint128).max;
        config.capFloor = 1;
    }

    // ------------------------------------------------------------------ M2 A: capital parked in a hold

    /// @notice Control, as in the review: 200 ETH of deposits, block cap 50 ETH. The eleventh
    ///         4.99 ETH withdrawal of the block is refused.
    function test_M2_Control_BlockCapStopsTheEleventhWithdrawal() public {
        assertEq(_drip(whale, 30), 10);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 54.89 ether, 50 ether)
        );
        vm.prank(whale);
        vault.withdraw(4.99 ether);
    }

    /// @notice The reviewer's scenario A. An accomplice deposits 800 ETH and asks for it back
    ///         through the hold path in the same transaction. The 800 ETH sat in the vault for
    ///         the length of the hold and counted towards every cap base: 149.7 ETH left in one
    ///         block against a nominal 50. Now the parked 800 ETH count for nothing: the caps are
    ///         those of the members' 200 ETH and the control result stands.
    function test_M2A_CapitalParkedInAHold_DoesNotRaiseAnyCap() public {
        Multicaller accomplice = new Multicaller();
        Multicaller.Call[] memory calls = new Multicaller.Call[](2);
        calls[0] = Multicaller.Call(address(vault), 800 ether, abi.encodeCall(VaultCore.deposit, ()));
        calls[1] = Multicaller.Call(address(vault), 0, abi.encodeCall(GuardedVault.requestWithdraw, (800 ether)));
        vm.prank(attacker);
        accomplice.run{value: 800 ether}(calls);
        assertEq(vault.pendingHoldTotal(), 800 ether);
        assertEq(vault.totalDeposits(), TVL, "the members' deposits are unchanged");
        _nextBlock();

        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(vault);
        assertEq(perTx, 40 ether);
        assertEq(perBlock, 50 ether, "block cap: 25% of 200 ETH, not of 1,000 ETH");
        assertEq(perWindow, 100 ether, "window cap: 50% of 200 ETH, not of 1,000 ETH");

        // 30 x 4.99 ETH were tried in one block before. Ten go through, as without the accomplice.
        assertEq(_drip(whale, 30), 10);
        assertEq(vault.totalDeposits(), TVL - 49.9 ether);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 54.89 ether, 50 ether)
        );
        vm.prank(whale);
        vault.withdraw(4.99 ether);

        // The parked capital still comes back after the ordinary hold delay: it was never the
        // guard's business to keep it.
        vm.warp(vm.getBlockTimestamp() + HOLD_DELAY);
        vm.roll(vm.getBlockNumber() + 1);
        vault.finalizeHold(1);
        assertEq(address(accomplice).balance, 800 ether - _fee(800 ether));
    }

    /// @notice The same with the hold opened in one window and still pending when the next one
    ///         opens: the new window's base leaves the pending 800 ETH out.
    function test_M2A_CapitalParkedInAHold_IsLeftOutOfTheNextWindowsBase() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.holdDelay = 2 * WINDOW; // long enough to be pending across a window boundary
        config.forcedHoldDelay = 2 * WINDOW;
        _reconfigure(vault, config, _roles());

        Multicaller accomplice = new Multicaller();
        Multicaller.Call[] memory calls = new Multicaller.Call[](2);
        calls[0] = Multicaller.Call(address(vault), 800 ether, abi.encodeCall(VaultCore.deposit, ()));
        calls[1] = Multicaller.Call(address(vault), 0, abi.encodeCall(GuardedVault.requestWithdraw, (800 ether)));
        vm.prank(attacker);
        accomplice.run{value: 800 ether}(calls);
        _nextWindow();

        assertEq(address(vault).balance, 1_000 ether);
        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(vault);
        assertEq(perTx, 40 ether, "quoted for a window that would open now");
        assertEq(perBlock, 50 ether);
        assertEq(perWindow, 100 ether);
        assertEq(_drip(whale, 30), 10);
        (perTx, perBlock, perWindow) = _caps(vault);
        assertEq(perBlock, 50 ether, "and the same once it is open");
        assertEq(perWindow, 100 ether);
    }

    // ------------------------------------------------------------------ M2 B: a deposit in the same transaction

    /// @notice The reviewer's scenario B, on a caps-only configuration. The first guarded call of
    ///         the transaction was the accomplice's 800 ETH deposit, so the transaction base was
    ///         1,150 ETH and "20% per transaction" let a member take 150 ETH of the 350 the vault
    ///         held a moment earlier. The base is now what the vault held BEFORE the value of the
    ///         call that opened the window, and nothing in the window raises it.
    function test_M2B_ADepositInTheSameTransaction_DoesNotRaiseTheTxCap() public {
        _reconfigure(vault, _capsOnlyConfig(), _roles());

        Multicaller member = new Multicaller(); // holds 150 ETH of deposits, like the whale
        vm.deal(address(member), 150 ether);
        Multicaller.Call[] memory one = new Multicaller.Call[](1);
        one[0] = Multicaller.Call(address(vault), 150 ether, abi.encodeCall(VaultCore.deposit, ()));
        member.run(one);
        _nextWindow(); // old money: part of the next window's base, not netted in it
        assertEq(address(vault).balance, 350 ether);

        // Control: 20% of 350 ETH is 70 ETH; 150 ETH in one transaction is refused.
        one[0] = Multicaller.Call(address(vault), 0, _withdrawData(150 ether));
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, 150 ether, 70 ether)
        );
        member.run(one);

        // One transaction: accomplice deposits and parks 800 ETH, member withdraws 150 ETH. The
        // accomplice's deposit is the call that opens the window.
        CallbackAccount accomplice = new CallbackAccount();
        Multicaller.Call[] memory calls = new Multicaller.Call[](3);
        calls[0] = Multicaller.Call(
            address(accomplice),
            800 ether,
            abi.encodeCall(CallbackAccount.call, (address(vault), 800 ether, abi.encodeCall(VaultCore.deposit, ())))
        );
        calls[1] = Multicaller.Call(
            address(accomplice),
            0,
            abi.encodeCall(
                CallbackAccount.call, (address(vault), 0, abi.encodeCall(GuardedVault.requestWithdraw, (800 ether)))
            )
        );
        calls[2] = Multicaller.Call(address(vault), 0, _withdrawData(150 ether));
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, 150 ether, 70 ether)
        );
        vm.prank(attacker);
        member.run{value: 800 ether}(calls);

        // Without the hold request (the 800 ETH simply deposited in front) it is the same.
        calls[1] = Multicaller.Call(address(vault), 0, abi.encodeCall(IBreachZeroGuard.capUsage, ()));
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, 150 ether, 70 ether)
        );
        vm.prank(attacker);
        member.run{value: 800 ether}(calls);

        // What the cap does allow in that transaction: 70 ETH.
        calls[2] = Multicaller.Call(address(vault), 0, _withdrawData(70 ether));
        vm.prank(attacker);
        member.run{value: 800 ether}(calls);
        assertEq(address(member).balance, 70 ether - _fee(70 ether));
    }

    /// @notice Tried by the reviewer and refuted then, restated for the new model: borrowed ETH
    ///         pushed through a payable guarded function that refunds it. It no longer raises any
    ///         base (the window's base was fixed before the value arrived) and it no longer uses
    ///         any budget either (the refund is the caller's own inflow). It moves nothing.
    function test_M2_FlashValueThroughARefundingFunction_ChangesNothing() public {
        GuardHarness harness = new GuardHarness{value: 100 ether}();
        harness.init(_roles(), _capsOnlyConfig(), CONFIG_DELAY);
        _nextBlock();

        vm.prank(attacker);
        harness.takeAndRefund{value: 9_900 ether}(9_900 ether);
        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(harness);
        assertEq(perTx, 20 ether, "20% of the 100 ETH the contract had");
        assertEq(perBlock, 25 ether);
        assertEq(perWindow, 50 ether);
        (uint256 blockUsed, uint256 windowUsed) = _used(harness);
        assertEq(blockUsed, 0);
        assertEq(windowUsed, 0);

        // And it cannot be combined with a real outflow: one wei more than it brought is counted.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, 21 ether, 20 ether));
        vm.prank(attacker);
        harness.takeAndRefund{value: 9_900 ether}(9_921 ether);
    }

    // ------------------------------------------------------------------ M2 C: ETH owed to a pending hold

    /// @notice The reviewer's scenario C, no attacker capital at all. The whale (150 of the 200
    ///         ETH) is leaving through a hold. A window that opened while that hold was pending
    ///         was sized at 50% of 200 ETH = 100 ETH, twice what the others own, and every wei of
    ///         their 50 ETH left inside it. Now the window opens on the 50 ETH that are not owed
    ///         to the hold: its cap is 25 ETH and 25 ETH is what leaves.
    function test_M2C_APendingHold_DoesNotCountTowardsTheBase() public {
        vm.prank(whale);
        vault.requestWithdraw(WHALE_DEPOSIT);
        vm.warp(vm.getBlockTimestamp() + HOLD_DELAY);
        vm.roll(vm.getBlockNumber() + 1);

        // Any guarded call opens the window. Here: 1 wei, in the block in which the hold is paid.
        vm.prank(bob);
        vault.withdraw(1);
        vault.finalizeHold(1);
        assertEq(address(vault).balance, 50 ether - 1);

        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(vault);
        assertEq(perWindow, 25 ether, "sized on what is not owed to the whale's hold");
        assertEq(perBlock, 12.5 ether);
        assertEq(perTx, CAP_FLOOR);

        // Alice and Bob try to empty the vault within the same window, 4.99 ETH at a time.
        uint256 out;
        for (uint256 blocks = 0; blocks < 60 && vault.totalDeposits() > 0; ++blocks) {
            _nextBlock();
            for (uint256 i = 0; i < 2; ++i) {
                address member = i == 0 ? alice : bob;
                uint256 amount = vault.balanceOf(member) > 4.99 ether ? 4.99 ether : vault.balanceOf(member);
                if (amount == 0) continue;
                vm.prank(member);
                try vault.withdraw(amount) {
                    out += amount;
                } catch {}
            }
        }
        assertEq(out, 5 * 4.99 ether, "five withdrawals, then the window cap");
        assertEq(vault.totalDeposits(), 50 ether - 1 - out, "half of the remaining deposits is still there");
        (, uint256 windowUsed) = _used(vault);
        assertEq(windowUsed, out + 1);
        assertLt(_windowEnd(vault) - vm.getBlockTimestamp(), WINDOW, "still the same window");
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.WindowOutflowCapExceeded.selector, out + 1 + 4.99 ether, 25 ether)
        );
        vm.prank(alice);
        vault.withdraw(4.99 ether);
    }

    /// @notice WHERE THE DECIDED DESIGN WAS NOT ENOUGH. A base that is only frozen when the window
    ///         opens still counts a hold that is opened a moment LATER, for the rest of that
    ///         window. Here the whale asks for its 150 ETH just after the window opened on 200,
    ///         the verdict signer approves, and the 150 ETH leave. With a frozen base and nothing
    ///         else the window cap would still be 100 ETH against the 50 ETH that are left: the
    ///         reviewer's finding again, one request later. The caps are therefore measured
    ///         against the frozen base or, when that is less, against what is in the contract and
    ///         not owed to a hold (plus what the window already counted out).
    function test_M2C_AHoldOpenedInsideTheWindow_StopsCountingAtOnce() public {
        vm.prank(bob);
        vault.withdraw(1); // the window opens on 200 ETH
        (,, uint256 perWindow) = _caps(vault);
        assertEq(perWindow, 100 ether);

        vm.prank(whale);
        vault.requestWithdraw(WHALE_DEPOSIT);
        (uint256 perTx, uint256 perBlock, uint256 perWindowAfter) = _caps(vault);
        assertEq(perWindowAfter, 25 ether, "the 150 ETH on their way out no longer count");
        assertEq(perBlock, 12.5 ether);
        assertEq(perTx, CAP_FLOOR);

        _approveHold(vault, 1);
        vault.finalizeHold(1);
        assertEq(address(vault).balance, 50 ether - 1);
        (,, perWindowAfter) = _caps(vault);
        assertEq(perWindowAfter, 25 ether, "and paying the hold changes nothing about that");

        // What the others can take in this window is half of their 50 ETH, not all of it.
        vm.prank(alice);
        vault.withdraw(4.99 ether);
        vm.prank(bob);
        vault.withdraw(4.99 ether);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 14.97 ether + 1, 12.5 ether)
        );
        vm.prank(alice);
        vault.withdraw(4.99 ether);
        _nextBlock();
        assertEq(_drip(alice, 10), 2, "the block cap again");
        _nextBlock();
        vm.prank(alice);
        vault.withdraw(4.99 ether); // 24.95 ETH and 1 wei of 25
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.WindowOutflowCapExceeded.selector, 29.94 ether + 1, 25 ether)
        );
        vm.prank(alice);
        vault.withdraw(4.99 ether);
    }

    /// @notice What that must not turn into: a way to wear the caps down. A hold that is taken
    ///         back (or cancelled) counts again, at once, however often it is done; the caps are
    ///         only lower while the money really is on its way out.
    function test_M2C_OpeningAndCancellingHolds_DoesNotWearTheBaseDown() public {
        vm.prank(bob);
        vault.withdraw(1 ether);
        for (uint256 i = 0; i < 5; ++i) {
            vm.prank(whale);
            uint256 id = vault.requestWithdraw(WHALE_DEPOSIT);
            (,, uint256 during) = _caps(vault);
            assertEq(during, 25 ether);
            if (i == 0) {
                _cancelHold(vault, id, "x"); // by a verdict (the holds after this one are forced)
            } else {
                vm.prank(whale);
                vault.cancelOwnHold(id); // by the account
            }
            (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(vault);
            assertEq(perTx, 40 ether);
            assertEq(perBlock, 50 ether);
            assertEq(perWindow, 100 ether, "back to the base the window opened with");
        }
        // And never above it: a deposit on top of a cancelled hold does not lift the caps.
        vm.prank(spare);
        vault.deposit{value: 500 ether}();
        (,, uint256 afterDeposit) = _caps(vault);
        assertEq(afterDeposit, 100 ether);
    }

    // ------------------------------------------------------------------ L2: documented limits

    /// @notice DOCUMENTED. T1 and T2 work inside one transaction. Ten transactions in one block
    ///         move 49.9 ETH with no attestation and no hold; what binds across transactions is
    ///         the block cap and the window cap, here the block cap at the eleventh.
    function test_L2_Documented_ThresholdsArePerTransaction_TheBlockCapBindsAcrossThem() public {
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, 49.9 ether, 40 ether));
        vm.prank(whale);
        vault.withdraw(49.9 ether);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldRequired.selector, 30 ether, uint256(T2)));
        vm.prank(whale);
        vault.withdraw(30 ether);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, whale, VaultCore.withdraw.selector)
        );
        vm.prank(whale);
        vault.withdraw(5 ether);

        uint256 before = whale.balance;
        assertEq(_drip(whale, 11), 10);
        assertEq(whale.balance - before, 49.9 ether - _fee(49.9 ether));
        assertEq(vault.holdCount(), 0);
    }

    /// @notice DOCUMENTED. Windows are fixed, not sliding. The end of one window and the start of
    ///         the next together let out the cap of the first (100 ETH, half of 200) and the cap
    ///         of the second (half of what was left): 149.7 ETH in four consecutive blocks. The
    ///         bound is "two windows' worth", and the second window's worth is measured on what
    ///         the first one left.
    function test_L2_Documented_FixedWindows_UpToTwoWindowsWorthAcrossABoundary() public {
        // Somebody's 1 wei withdrawal opened the window almost an hour ago.
        vm.prank(bob);
        vault.withdraw(1);
        uint256 windowEnd = _windowEnd(vault);

        uint256 startBalance = address(vault).balance;
        uint256 startTime = windowEnd - 24;
        vm.warp(startTime);
        vm.roll(vm.getBlockNumber() + 290);
        assertEq(_drip(whale, 40), 10, "block cap 50 ETH");
        vm.warp(windowEnd - 12);
        vm.roll(vm.getBlockNumber() + 1);
        assertEq(_drip(whale, 40), 10, "window cap 100 ETH");
        (, uint256 windowUsed) = _used(vault);
        assertEq(windowUsed, 99.8 ether + 1);

        vm.warp(windowEnd); // the next window opens on what is left: 100.2 ETH
        vm.roll(vm.getBlockNumber() + 1);
        assertEq(_drip(whale, 40), 5, "block cap 25.05 ETH");
        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(vault);
        assertEq(perWindow, (startBalance - 99.8 ether) / 2);
        assertEq(perBlock, (startBalance - 99.8 ether) / 4);
        assertEq(perTx, (startBalance - 99.8 ether) / 5);
        vm.warp(windowEnd + 12);
        vm.roll(vm.getBlockNumber() + 1);
        assertEq(_drip(whale, 40), 5, "window cap 50.1 ETH");

        uint256 out = startBalance - address(vault).balance;
        assertEq(out, 149.7 ether, "30 withdrawals in 36 seconds");
        assertLe(out, 100 ether + perWindow, "the cap of one window plus the cap of the next");
        assertEq(vm.getBlockTimestamp() - startTime, 36);
    }

    /// @notice The reviewer's dust window. With `capFloor = 0` a window that an attacker opened on
    ///         5 wei pinned every cap at 2 wei for 30 days. Validation no longer accepts a zero
    ///         floor while a cap is on.
    function test_L2_AZeroFloor_IsRefused_SoADustBaseCannotPinTheCapsAtNothing() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.windowSeconds = 30 days;
        config.capFloor = 0;
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigInvalid.selector, bytes32("capFloor")));
        new GuardedVault(feeRecipient, _roles(), config, CONFIG_DELAY);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigInvalid.selector, bytes32("capFloor")));
        vm.prank(governance);
        vault.scheduleConfig(config, _roles());
    }

    /// @notice DOCUMENTED, and what is left of it. A window that opens on dust (the first one
    ///         after deployment always does) has the floor as its caps until it ends, here for
    ///         30 days on a vault that then holds 1,000 ETH. What changed: those who deposit
    ///         during that window take their own deposit back without touching the caps, so the
    ///         floor only limits what leaves BEYOND what each account put in.
    function test_L2_Documented_AWindowOpenedOnDust_HasTheFloor_ButOwnDepositsComeBackOut() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.windowSeconds = 30 days;
        vm.prank(governance);
        GuardedVault fresh = new GuardedVault(feeRecipient, _roles(), config, CONFIG_DELAY);

        vm.prank(attacker);
        fresh.deposit{value: 5}(); // opens the first window, on nothing
        _nextBlock();
        vm.prank(whale);
        fresh.deposit{value: 1_000 ether}();
        _nextBlock();
        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(fresh);
        assertEq(perTx, CAP_FLOOR);
        assertEq(perBlock, CAP_FLOOR);
        assertEq(perWindow, CAP_FLOOR);

        // The reviewer's third 4.99 ETH withdrawal was refused (window cap 10 ETH). The whale is
        // taking back what it deposited in this window: none of it is counted.
        vm.startPrank(whale);
        fresh.withdraw(4.99 ether);
        fresh.withdraw(4.99 ether);
        fresh.withdraw(4.99 ether);
        vm.stopPrank();
        (, uint256 windowUsed) = _used(fresh);
        assertEq(windowUsed, 0);

        // 29 days later it is still the same window and still the floor.
        vm.warp(vm.getBlockTimestamp() + 29 days);
        vm.roll(vm.getBlockNumber() + 200_000);
        (,, perWindow) = _caps(fresh);
        assertEq(perWindow, CAP_FLOOR);
        // The window after it is sized on what the vault holds.
        vm.warp(vm.getBlockTimestamp() + 2 days);
        (perTx, perBlock, perWindow) = _caps(fresh);
        assertEq(perWindow, (address(fresh).balance * WINDOW_CAP_BPS) / 10_000);
        assertGt(perWindow, 490 ether);
    }

    /// @notice DOCUMENTED. Capital that is in the contract when a window opens is part of that
    ///         window's base, whoever owns it and however briefly it stays: 800 ETH parked an
    ///         hour earlier lift the caps of a 200 ETH vault to those of a 1,000 ETH one.
    ///         `capCeiling` is the bound on that.
    function test_L2_Documented_ParkedCapitalRaisesTheNextWindow_TheCeilingBoundsIt() public {
        vm.prank(attacker);
        vault.deposit{value: 800 ether}();
        _nextWindow();
        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(vault);
        assertEq(perTx, 200 ether);
        assertEq(perBlock, 250 ether);
        assertEq(perWindow, 500 ether);

        IBreachZeroGuard.GuardConfig memory config = _config();
        config.capCeiling = 60 ether;
        _reconfigure(vault, config, _roles());
        (perTx, perBlock, perWindow) = _caps(vault);
        assertEq(perTx, 60 ether);
        assertEq(perBlock, 60 ether);
        assertEq(perWindow, 60 ether);

        // 13 x 4.99 ETH would be 64.87 ETH: the thirteenth is over the ceiling.
        assertEq(_drip(whale, 20), 12);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 64.87 ether, 60 ether)
        );
        vm.prank(whale);
        vault.withdraw(4.99 ether);
    }

    // ------------------------------------------------------------------ the window: opening and rollover

    /// @notice A window opens with the first guarded call, whatever it is. A deposit opens it, and
    ///         the value of that deposit is not part of the base.
    function test_Window_OpenedByAnInflow_ItsOwnValueIsNotInTheBase() public {
        uint256 opened = vm.getBlockTimestamp();
        vm.prank(spare);
        vault.deposit{value: 800 ether}();
        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(vault);
        assertEq(perTx, 40 ether);
        assertEq(perBlock, 50 ether);
        assertEq(perWindow, 100 ether);
        assertEq(_windowEnd(vault), opened + WINDOW);

        // Not later in the window either.
        _nextBlock();
        vm.prank(spare);
        vault.deposit{value: 800 ether}();
        (,, perWindow) = _caps(vault);
        assertEq(perWindow, 100 ether);
        assertEq(_windowEnd(vault), opened + WINDOW, "a later call does not move the window");
    }

    /// @notice The window is over at its end to the second. One second earlier it is the old
    ///         window with the old base and the old usage; at the end a new one opens on what is
    ///         there then.
    function test_Window_Rollover_ToTheSecond() public {
        uint256 opened = vm.getBlockTimestamp();
        _attestedCall(address(vault), whale, _withdrawData(20 ether), 0);
        vm.prank(spare);
        vault.deposit{value: 300 ether}();

        vm.warp(opened + WINDOW - 1);
        vm.roll(vm.getBlockNumber() + 1);
        (, uint256 windowUsed) = _used(vault);
        assertEq(windowUsed, 20 ether);
        vm.prank(bob);
        vault.withdraw(1 ether);
        (,, uint256 perWindow) = _caps(vault);
        assertEq(perWindow, 100 ether);
        (, windowUsed) = _used(vault);
        assertEq(windowUsed, 21 ether);
        assertEq(_windowEnd(vault), opened + WINDOW);

        vm.warp(opened + WINDOW);
        vm.roll(vm.getBlockNumber() + 1);
        // Before any call, quoted for the window that would open now: 479 ETH.
        (,, perWindow) = _caps(vault);
        assertEq(perWindow, 239.5 ether);
        (, windowUsed) = _used(vault);
        assertEq(windowUsed, 0);
        vm.prank(bob);
        vault.withdraw(1 ether);
        (,, perWindow) = _caps(vault);
        assertEq(perWindow, 239.5 ether, "the base is taken before the call that opens the window");
        (, windowUsed) = _used(vault);
        assertEq(windowUsed, 1 ether);
        assertEq(_windowEnd(vault), opened + 2 * uint256(WINDOW));
    }

    /// @notice On some chains `block.number` stands still while the clock runs (it is another
    ///         chain's block number). The window does not go by it: at its end a new window
    ///         opens and starts counting from zero, in whatever "block" that is. The block cap
    ///         does go by `block.number`, and keeps counting across the boundary.
    function test_Window_Rollover_WhileTheBlockNumberStandsStill() public {
        uint256 opened = vm.getBlockTimestamp();
        _attestedCall(address(vault), whale, _withdrawData(20 ether), 0);
        (uint256 blockUsed, uint256 windowUsed) = _used(vault);
        assertEq(windowUsed, 20 ether);

        vm.warp(opened + WINDOW); // the clock moves, the block number does not
        (blockUsed, windowUsed) = _used(vault);
        assertEq(windowUsed, 0, "quoted for the window that would open now");
        assertEq(blockUsed, 20 ether, "the block has not changed");
        _attestedCall(address(vault), whale, _withdrawData(20 ether), 0);
        (blockUsed, windowUsed) = _used(vault);
        assertEq(windowUsed, 20 ether, "the new window counts its own outflow only");
        assertEq(blockUsed, 40 ether, "the block counts both");
        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(vault);
        assertEq(perWindow, 90 ether, "half of the 180 ETH the new window opened on");
        assertEq(perBlock, 45 ether);
        assertEq(perTx, 36 ether);

        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), whale, data, 0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 46 ether, 45 ether));
        vm.prank(whale);
        vault.attestedCall(att, signature, data);
    }

    /// @notice A window does not open before somebody calls: after a quiet day the next window
    ///         starts with the next guarded call, not on a grid.
    function test_Window_OpensWithTheNextCall_NotOnAGrid() public {
        vm.prank(bob);
        vault.withdraw(1 ether);
        vm.warp(vm.getBlockTimestamp() + 1 days + 17);
        vm.roll(vm.getBlockNumber() + 1);
        uint256 opened = vm.getBlockTimestamp();
        assertEq(_windowEnd(vault), opened + WINDOW, "quoted from now");
        vm.prank(bob);
        vault.withdraw(1 ether);
        assertEq(_windowEnd(vault), opened + WINDOW);
    }

    /// @notice A base of zero: the floor is every cap, and it is a real cap.
    function test_Window_ABaseOfZero_TheFloorIsEveryCap() public {
        GuardHarness harness = new GuardHarness();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        harness.pay(stranger, 0); // opens a window on an empty contract
        vm.deal(address(harness), 500 ether); // arrives behind the guard's back, mid-window
        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(harness);
        assertEq(perTx, CAP_FLOOR);
        assertEq(perBlock, CAP_FLOOR);
        assertEq(perWindow, CAP_FLOOR);

        harness.pay(stranger, 4 ether);
        harness.pay(stranger, 4 ether);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 12 ether, CAP_FLOOR));
        harness.pay(stranger, 4 ether);
        harness.pay(stranger, 2 ether);
        _nextBlock();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.WindowOutflowCapExceeded.selector, 10 ether + 1, CAP_FLOOR));
        harness.pay(stranger, 1);
    }

    /// @notice A change of `windowSeconds` applies from the next window on; the open one keeps
    ///         the end it was opened with. A ceiling, like the percentages, applies at once.
    function test_Window_AConfigurationChange_DoesNotMoveTheOpenWindow() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.windowSeconds = 7 days;
        _reconfigure(vault, config, _roles());
        uint256 opened = vm.getBlockTimestamp();
        vm.prank(bob);
        vault.withdraw(1 ether);
        assertEq(_windowEnd(vault), opened + 7 days);

        config.windowSeconds = WINDOW;
        config.capCeiling = 30 ether;
        _reconfigure(vault, config, _roles()); // a day later, inside the 7 day window
        assertEq(_windowEnd(vault), opened + 7 days, "not cut short");
        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(vault);
        assertEq(perTx, 30 ether);
        assertEq(perBlock, 30 ether);
        assertEq(perWindow, 30 ether);
        // The ceiling binds an outflow that the plain percentage (40, 50, 100 ETH) would allow.
        for (uint256 i = 0; i < 5; ++i) {
            vm.prank(whale);
            vault.withdraw(4.99 ether);
        }
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.WindowOutflowCapExceeded.selector, 1 ether + 6 * 4.99 ether, 30 ether)
        );
        vm.prank(whale);
        vault.withdraw(4.99 ether);

        vm.warp(opened + 7 days);
        vm.roll(vm.getBlockNumber() + 1);
        uint256 reopened = vm.getBlockTimestamp();
        vm.prank(bob);
        vault.withdraw(1 ether);
        assertEq(_windowEnd(vault), reopened + WINDOW, "the next window has the new length");
    }

    // ------------------------------------------------------------------ the ceiling

    function test_Ceiling_BoundsEveryCap_AndTheFloorStillHolds() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.capCeiling = 45 ether; // between the tx cap (40) and the block cap (50)
        _reconfigure(vault, config, _roles());
        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(vault);
        assertEq(perTx, 40 ether, "below the ceiling: unchanged");
        assertEq(perBlock, 45 ether);
        assertEq(perWindow, 45 ether);

        assertEq(_drip(whale, 20), 9);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 49.9 ether, 45 ether));
        vm.prank(whale);
        vault.withdraw(4.99 ether);
        _nextBlock();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.WindowOutflowCapExceeded.selector, 49.9 ether, 45 ether));
        vm.prank(whale);
        vault.withdraw(4.99 ether);

        // A ceiling equal to the floor makes every cap that one number.
        config.capCeiling = CAP_FLOOR;
        _reconfigure(vault, config, _roles());
        (perTx, perBlock, perWindow) = _caps(vault);
        assertEq(perTx, CAP_FLOOR);
        assertEq(perBlock, CAP_FLOOR);
        assertEq(perWindow, CAP_FLOOR);
    }

    // ------------------------------------------------------------------ the kill switch, mid-window

    /// @notice Switched off and on again inside one window (a 30 day window, a one hour
    ///         timelock): the window, its base and what it had counted are as they were. What
    ///         left while the guard was off was never counted.
    function test_KillSwitch_OffAndOnInsideOneWindow_KeepsTheWindow() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.windowSeconds = 30 days;
        vm.prank(governance);
        GuardedVault longVault = new GuardedVault(feeRecipient, _roles(), config, 1 hours);
        _seed(VaultCore(address(longVault)));
        vm.warp(vm.getBlockTimestamp() + 30 days);
        vm.roll(vm.getBlockNumber() + 1);

        uint256 opened = vm.getBlockTimestamp();
        vm.prank(bob);
        longVault.withdraw(4 ether);
        (,, uint256 perWindow) = _caps(longVault);
        assertEq(perWindow, 100 ether);

        IBreachZeroGuard.GuardConfig memory off = _config();
        off.windowSeconds = 30 days;
        off.enabled = false;
        _reconfigure(longVault, off, _roles());
        assertFalse(longVault.guardConfig().enabled);
        vm.prank(whale);
        longVault.withdraw(120 ether); // no guard: no cap, no threshold, nothing counted
        _reconfigure(longVault, config, _roles());
        assertTrue(longVault.guardConfig().enabled);

        assertEq(_windowEnd(longVault), opened + 30 days, "the same window");
        (, uint256 windowUsed) = _used(longVault);
        assertEq(windowUsed, 4 ether);
        // The caps follow what is there: 76 ETH are left, plus the 4 ETH this window counted.
        (uint256 perTx, uint256 perBlock, uint256 perWindowNow) = _caps(longVault);
        assertEq(perWindowNow, 40 ether);
        assertEq(perBlock, 20 ether);
        assertEq(perTx, 16 ether);
        vm.prank(alice);
        longVault.withdraw(4 ether);
        (, windowUsed) = _used(longVault);
        assertEq(windowUsed, 8 ether);
    }

    // ------------------------------------------------------------------ 104 bits

    /// @notice A token balance far beyond 104 bits: the base is clamped, nothing overflows or
    ///         truncates, small outflows pass and an outflow beyond the clamped cap is refused.
    ///         (From the reviewer's "attacked and held" list.)
    function test_Packing_CountersClampAt104Bits_NoTruncation() public {
        GuardHarness harness = new GuardHarness();
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.attestThreshold = type(uint128).max;
        config.holdThreshold = type(uint128).max;
        config.txCapBps = 10_000;
        config.blockCapBps = 10_000;
        config.windowCapBps = 10_000;
        config.capFloor = type(uint128).max; // a floor beyond 104 bits is clamped as well
        harness.init(_roles(), config, CONFIG_DELAY);
        DemoToken token = new DemoToken();
        harness.setAssetToken(token);
        token.mint(address(harness), 1 << 130);
        _nextBlock();

        uint256 max = type(uint104).max;
        vm.prank(alice);
        harness.payToken(alice, max - 5);
        (uint256 perTx, uint256 perBlock, uint256 perWindow) = _caps(harness);
        assertEq(perTx, max);
        assertEq(perBlock, max);
        assertEq(perWindow, max);
        (uint256 blockUsed, uint256 windowUsed) = _used(harness);
        assertEq(blockUsed, max - 5);
        assertEq(windowUsed, max - 5);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, max + 1, max));
        vm.prank(alice);
        harness.payToken(alice, 6);
        vm.prank(alice);
        harness.payToken(alice, 5);
        (blockUsed,) = _used(harness);
        assertEq(blockUsed, max, "the counter is full to the last unit and did not wrap");

        _nextBlock();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, max + 1, max));
        vm.prank(alice);
        harness.payToken(alice, max + 1);
    }

    /// @notice With a cap switched off its counter still runs, and saturates instead of wrapping:
    ///         a cap that is switched on later inside the same window finds the counter full.
    function test_Packing_ACounterWhoseCapIsOff_SaturatesAndDoesNotWrap() public {
        GuardHarness harness = new GuardHarness();
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.attestThreshold = type(uint128).max;
        config.holdThreshold = type(uint128).max;
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (0, 10_000, 0);
        config.windowSeconds = 30 days;
        config.capFloor = type(uint128).max;
        harness.init(_roles(), config, 1 hours);
        DemoToken token = new DemoToken();
        harness.setAssetToken(token);
        token.mint(address(harness), 1 << 130);

        uint256 max = type(uint104).max;
        for (uint256 i = 0; i < 3; ++i) {
            vm.prank(alice);
            harness.payToken(alice, max); // each one a full block cap; in truth the window is at 3 * max
            _nextBlock();
        }

        config.windowCapBps = 10_000;
        _reconfigure(harness, config, _roles()); // an hour later, inside the same 30 day window
        (, uint256 windowUsed) = _used(harness);
        assertEq(windowUsed, max, "saturated, not wrapped round to a small number");
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.WindowOutflowCapExceeded.selector, max + 1, max));
        vm.prank(alice);
        harness.payToken(alice, 1);
    }

    /// @notice An account's inflow credit is kept in 88 bits. A larger inflow is credited up to
    ///         that and no further: what goes back out beyond it is counted, which is the strict
    ///         side to err on.
    function test_Packing_CreditClampsAt88Bits_TheRestIsCounted() public {
        GuardHarness harness = new GuardHarness();
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.attestThreshold = type(uint128).max;
        config.holdThreshold = type(uint128).max;
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (10_000, 10_000, 10_000);
        harness.init(_roles(), config, CONFIG_DELAY);
        DemoToken token = new DemoToken();
        harness.setAssetToken(token);
        token.mint(address(harness), 1 << 100);
        token.mint(alice, 1 << 90);

        uint256 max = type(uint88).max;
        vm.startPrank(alice);
        token.approve(address(harness), type(uint256).max);
        harness.takeToken(1 << 90);
        vm.roll(vm.getBlockNumber() + 1);
        harness.payToken(alice, max);
        vm.stopPrank();
        (, uint256 windowUsed) = _used(harness);
        assertEq(windowUsed, 0, "2^88 - 1 of it came back uncounted");
        vm.prank(alice);
        harness.payToken(alice, (1 << 90) - max);
        (, windowUsed) = _used(harness);
        assertEq(windowUsed, (1 << 90) - max, "the rest of her own deposit is counted");
    }

    /// @notice Two inflows that together exceed 88 bits leave the credit at the limit. They do not
    ///         wrap it round to a small number, and they do not spill over into the fields next
    ///         to it.
    function test_Packing_CreditSaturatesAcrossInflows_AndDoesNotWrap() public {
        GuardHarness harness = new GuardHarness();
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.attestThreshold = type(uint128).max;
        config.holdThreshold = type(uint128).max;
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (10_000, 10_000, 10_000);
        harness.init(_roles(), config, CONFIG_DELAY);
        DemoToken token = new DemoToken();
        harness.setAssetToken(token);
        token.mint(address(harness), 1 << 100);
        token.mint(alice, 1 << 91);

        uint256 max = type(uint88).max;
        vm.startPrank(alice);
        token.approve(address(harness), type(uint256).max);
        harness.takeToken(1 << 87);
        harness.takeToken(max); // 2^87 + 2^88 - 1 in all: more than the field holds
        vm.roll(vm.getBlockNumber() + 1);
        harness.payToken(alice, max);
        vm.stopPrank();
        (, uint256 windowUsed) = _used(harness);
        assertEq(windowUsed, 0, "the credit is the limit, not what is left after wrapping");
        vm.prank(alice);
        harness.payToken(alice, 1);
        (, windowUsed) = _used(harness);
        assertEq(windowUsed, 1);
        (bool forced,) = harness.nextHoldTerms(alice);
        assertFalse(forced, "the flag next to the credit was not touched");
    }

    /// @notice The same for the inflow of one block: two inflows that together exceed 88 bits arm
    ///         the ban. Wrapping would leave a small number behind, and the ban unarmed.
    function test_Packing_BlockInflowSaturates_AndStillArmsTheBan() public {
        GuardHarness harness = new GuardHarness();
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.attestThreshold = type(uint88).max;
        config.holdThreshold = type(uint128).max;
        (config.txCapBps, config.blockCapBps, config.windowCapBps, config.windowSeconds) = (0, 0, 0, 0);
        harness.init(_roles(), config, CONFIG_DELAY);
        DemoToken token = new DemoToken();
        harness.setAssetToken(token);
        token.mint(address(harness), 1 << 100);
        token.mint(alice, 1 << 91);

        vm.startPrank(alice);
        token.approve(address(harness), type(uint256).max);
        harness.takeToken(1 << 87);
        harness.payToken(alice, 1); // 2^87 in this block: below the threshold
        harness.takeToken(type(uint88).max);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, alice));
        harness.payToken(alice, 1);
        vm.stopPrank();
    }

    /// @notice What an account put in during a block is kept in 88 bits as well, and the round
    ///         trip ban arms when that reaches `attestThreshold`. A threshold of 2^88 - 1 can
    ///         still be reached; one above it cannot, so there the ban never arms (documented).
    function test_Packing_TheBanArmsUpTo88Bits_AndNeverAboveThem() public {
        uint128 max = type(uint88).max;
        uint128[2] memory thresholds = [max, max + 1];
        for (uint256 i = 0; i < 2; ++i) {
            GuardHarness harness = new GuardHarness();
            IBreachZeroGuard.GuardConfig memory config = _config();
            config.attestThreshold = thresholds[i];
            config.holdThreshold = type(uint128).max;
            (config.txCapBps, config.blockCapBps, config.windowCapBps, config.windowSeconds) = (0, 0, 0, 0);
            harness.init(_roles(), config, CONFIG_DELAY);
            DemoToken token = new DemoToken();
            harness.setAssetToken(token);
            token.mint(address(harness), 1 << 100);
            token.mint(alice, 1 << 90);

            vm.startPrank(alice);
            token.approve(address(harness), type(uint256).max);
            harness.takeToken(1 << 90);
            if (i == 0) vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, alice));
            harness.payToken(alice, 1);
            vm.stopPrank();
        }
    }
}
