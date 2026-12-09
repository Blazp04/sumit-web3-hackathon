// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {DemoToken} from "../../src/firewall/demo/DemoToken.sol";
import {GuardedVault} from "../../src/firewall/demo/GuardedVault.sol";
import {IDemoVault} from "../../src/firewall/demo/IDemoVault.sol";
import {SplitWithdrawer} from "../../src/firewall/demo/SplitWithdrawer.sol";
import {SybilSplitter} from "../../src/firewall/demo/SybilSplitter.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {GuardHarness} from "./utils/GuardHarness.sol";
import {CallbackAccount, Multicaller} from "./utils/Multicaller.sol";

/// @notice Layer 2: the reentrancy lock, the measured outflow, the per-transaction accumulator,
///         the three caps, the hold threshold and the same-block round trip ban.
/// @dev With 200 ETH in the vault when a window opens the demo configuration gives 40 ETH per
///      transaction, 50 ETH per block and 100 ETH per hour, a 10 ETH floor, T1 = 5 ETH and
///      T2 = 25 ETH. The members deposited in an earlier window, so everything they take out here
///      is counted in full; what netting changes is in `Guard.review.caps.t.sol`.
contract GuardCapsTest is FirewallFixture {
    bytes4 internal constant WITHDRAW = VaultCore.withdraw.selector;

    function _required(address account) private pure returns (bytes memory) {
        return abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, account, WITHDRAW);
    }

    /// @dev `account` withdraws `amount` with an attestation.
    function _attestedWithdraw(address account, uint256 amount) private {
        _attestedCall(address(vault), account, _withdrawData(amount), 0);
    }

    // ------------------------------------------------------------------ reentrancy lock

    function test_Lock_ReentrantCall_Reverts() public {
        CallbackAccount account = new CallbackAccount();
        vm.deal(address(account), 10 ether);
        account.call(address(vault), 4 ether, abi.encodeCall(VaultCore.deposit, ()));
        _nextBlock();

        // back into the same function
        account.arm(address(vault), _withdrawData(1 ether));
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        account.call(address(vault), 0, _withdrawData(1 ether));

        // into a function of another scope: the lock belongs to the contract, not to a scope
        account.arm(address(vault), abi.encodeCall(VaultCore.claimLoyaltyRebate, ()));
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        account.call(address(vault), 0, _withdrawData(1 ether));

        // through attestedCall
        bytes memory data = _withdrawData(1 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), address(account), data, 0);
        account.arm(address(vault), abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, data)));
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        account.call(address(vault), 0, _withdrawData(1 ether));

        // The lock is released when a guarded call ends: the next transaction is unaffected.
        account.disarm();
        account.call(address(vault), 0, _withdrawData(1 ether));
        assertEq(vault.balanceOf(address(account)), 3 ether);
    }

    /// @dev Only entry points are guarded. A guarded function that calls a guarded function of
    ///      its own contract runs into the lock.
    function test_Lock_NestedGuardedFunctions_Revert() public {
        GuardHarness harness = new GuardHarness();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        harness.nested();
    }

    function test_Invariants_RunAfterEveryGuardedCall() public {
        GuardHarness harness = new GuardHarness{value: 10 ether}();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        harness.take{value: 1}();
        harness.setBrokenInvariant(true);
        _nextBlock();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.InvariantViolated.selector, bytes32("switch")));
        harness.take{value: 1}();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.InvariantViolated.selector, bytes32("switch")));
        harness.pay(stranger, 1);
    }

    // ------------------------------------------------------------------ splitting

    function test_Split_OneTransaction_OnTheOpenTwin_IsJustASlowWithdrawal() public {
        vm.startPrank(attacker);
        SplitWithdrawer splitter = new SplitWithdrawer(IDemoVault(address(open)));
        splitter.prime{value: 20 ether}();
        splitter.run(1 ether, 20);
        vm.stopPrank();
        assertEq(address(splitter).balance, 20 ether - _fee(20 ether));
        assertEq(open.balanceOf(address(splitter)), 0);
    }

    /// @dev Twenty withdrawals of 1 ETH are one withdrawal of 20 ETH to the guard: the call that
    ///      takes the transaction to T1 needs an attestation.
    function test_Split_OneTransaction_OnTheGuardedTwin_CrossesT1() public {
        vm.startPrank(attacker);
        SplitWithdrawer splitter = new SplitWithdrawer(IDemoVault(address(vault)));
        splitter.prime{value: 20 ether}();
        vm.stopPrank();
        _nextBlock();

        vm.expectRevert(_required(address(splitter)));
        vm.prank(attacker);
        splitter.run(1 ether, 20);

        // Exactly at T1 with the fifth call.
        vm.expectRevert(_required(address(splitter)));
        vm.prank(attacker);
        splitter.run(1 ether, 5);

        // Below T1 in total the same contract passes with no signature.
        vm.prank(attacker);
        splitter.run(1 ether, 4);
        assertEq(address(splitter).balance, 4 ether - _fee(4 ether));

        // The accumulator is per transaction: a new transaction starts from zero.
        _nextBlock();
        vm.prank(attacker);
        splitter.run(1 ether, 4);
        assertEq(vault.balanceOf(address(splitter)), 12 ether);
    }

    function test_Sybil_OnTheOpenTwin_Passes() public {
        vm.startPrank(attacker);
        SybilSplitter sybil = new SybilSplitter(IDemoVault(address(open)), 5);
        sybil.prime{value: 25 ether}();
        sybil.run(4 ether);
        vm.stopPrank();
        assertEq(address(sybil).balance, 20 ether - _fee(20 ether));
    }

    /// @dev Five members withdrawing 1 ETH each in one transaction share one accumulator.
    function test_Sybil_OnTheGuardedTwin_ChildrenShareTheAccumulator() public {
        vm.startPrank(attacker);
        SybilSplitter sybil = new SybilSplitter(IDemoVault(address(vault)), 5);
        sybil.prime{value: 25 ether}();
        vm.stopPrank();
        _nextBlock();
        assertEq(vault.balanceOf(address(sybil.children(0))), 5 ether);

        // 4 + 4 crosses T1 at the second child.
        vm.expectRevert(_required(address(sybil.children(1))));
        vm.prank(attacker);
        sybil.run(4 ether);

        // 1 + 1 + 1 + 1 + 1 crosses it at the fifth.
        vm.expectRevert(_required(address(sybil.children(4))));
        vm.prank(attacker);
        sybil.run(1 ether);

        vm.prank(attacker);
        sybil.run(0.9 ether);
        assertEq(address(sybil).balance, 4.5 ether - 5 * _fee(0.9 ether));
    }

    /// @dev An attestation covers the call it was issued for, not the transaction: after one
    ///      attested call the next outflow in the same transaction needs its own.
    function test_Split_AfterAnAttestedCall_EveryFurtherOutflowNeedsItsOwn() public {
        Multicaller batch = new Multicaller();
        vm.deal(address(batch), 40 ether);
        Multicaller.Call[] memory calls = new Multicaller.Call[](1);
        calls[0] = Multicaller.Call(address(vault), 40 ether, abi.encodeCall(VaultCore.deposit, ()));
        batch.run(calls);
        _nextBlock();

        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), address(batch), data, 0);
        calls = new Multicaller.Call[](2);
        calls[0] = Multicaller.Call(address(vault), 0, abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, data)));
        calls[1] = Multicaller.Call(address(vault), 0, _withdrawData(0.1 ether));
        vm.expectRevert(_required(address(batch)));
        batch.run(calls);
    }

    // ------------------------------------------------------------------ transaction cap and hold threshold

    function test_TxCap_Exceeded_Reverts() public {
        bytes memory data = _withdrawData(45 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), whale, data, 0);
        // The caps are checked before the thresholds, so this is not HoldRequired.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, 45 ether, 40 ether));
        vm.prank(whale);
        vault.attestedCall(att, signature, data);
    }

    function test_HoldThreshold_AtOrAboveT2_NeedsAHold() public {
        bytes memory data = _withdrawData(30 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), whale, data, 0);
        // No attestation gets a direct exit of this size through.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldRequired.selector, 30 ether, T2));
        vm.prank(whale);
        vault.attestedCall(att, signature, data);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldRequired.selector, T2, T2));
        vm.prank(whale);
        vault.withdraw(T2);

        _attestedWithdraw(whale, T2 - 1);
        assertEq(vault.balanceOf(whale), WHALE_DEPOSIT - (T2 - 1));
    }

    /// @dev T2 is compared with the transaction's total too.
    function test_HoldThreshold_SplitInsideOneTransaction() public {
        Multicaller batch = new Multicaller();
        vm.deal(address(batch), 40 ether);
        Multicaller.Call[] memory calls = new Multicaller.Call[](1);
        calls[0] = Multicaller.Call(address(vault), 40 ether, abi.encodeCall(VaultCore.deposit, ()));
        batch.run(calls);
        _nextBlock();

        (IBreachZeroGuard.Attestation memory first, bytes memory firstSignature) =
            _attest(address(vault), address(batch), _withdrawData(20 ether), 0);
        (IBreachZeroGuard.Attestation memory second, bytes memory secondSignature) =
            _attest(address(vault), address(batch), _withdrawData(5 ether), 0);
        calls = new Multicaller.Call[](2);
        calls[0] = Multicaller.Call(
            address(vault), 0, abi.encodeCall(IBreachZeroGuard.attestedCall, (first, firstSignature, _withdrawData(20 ether)))
        );
        calls[1] = Multicaller.Call(
            address(vault), 0, abi.encodeCall(IBreachZeroGuard.attestedCall, (second, secondSignature, _withdrawData(5 ether)))
        );
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldRequired.selector, 25 ether, T2));
        batch.run(calls);
    }

    // ------------------------------------------------------------------ block cap

    /// @dev The split, done as separate transactions in one block: each one is below T1 and
    ///      needs no signature, and together they stop at the block cap.
    function test_BlockCap_SeparateTransactionsInOneBlock() public {
        for (uint256 i = 0; i < 12; ++i) {
            vm.prank(whale);
            vault.withdraw(4 ether);
        }
        (, IBreachZeroGuard.CapUsage memory perBlock,) = vault.capUsage();
        assertEq(perBlock.used, 48 ether);
        assertEq(perBlock.cap, 50 ether);
        assertEq(perBlock.resetsAt, vm.getBlockNumber() + 1);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 52 ether, 50 ether));
        vm.prank(whale);
        vault.withdraw(4 ether);

        // Another member is stopped by the same counter.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 51 ether, 50 ether));
        vm.prank(bob);
        vault.withdraw(3 ether);

        // Up to the cap exactly is fine.
        vm.prank(bob);
        vault.withdraw(2 ether);
    }

    /// @dev A new block starts a new block budget. Its size does not change: every cap of a
    ///      window is measured against the base the window opened with, not against what is left.
    function test_BlockCap_ResetsWithTheNextBlock_AgainstTheSameBase() public {
        _attestedWithdraw(whale, 20 ether);
        _attestedWithdraw(whale, 20 ether);
        bytes memory data = _withdrawData(20 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), whale, data, 0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 60 ether, 50 ether));
        vm.prank(whale);
        vault.attestedCall(att, signature, data);

        _nextBlock();
        // 160 ETH left, and the block cap is still a quarter of the 200 the window opened on.
        vm.prank(whale);
        vault.attestedCall(att, signature, data);
        (IBreachZeroGuard.CapUsage memory perTx, IBreachZeroGuard.CapUsage memory perBlock, IBreachZeroGuard.CapUsage memory perWindow)
        = vault.capUsage();
        assertEq(perBlock.used, 20 ether);
        assertEq(perBlock.cap, 50 ether);
        assertEq(perTx.cap, 40 ether);
        assertEq(perWindow.cap, 100 ether);
        assertEq(perWindow.used, 60 ether);
    }

    /// @dev Somebody else's money coming in does not make room for more going out: not in the
    ///      block, not in the window. (The depositor itself can take its own deposit back without
    ///      using anyone's budget; that is netting, tested separately.)
    function test_BlockCap_ADepositByOthersMakesNoRoom() public {
        _attestedWithdraw(whale, 20 ether);
        _attestedWithdraw(whale, 20 ether);
        vm.prank(spare);
        vault.deposit{value: 500 ether}();
        (IBreachZeroGuard.CapUsage memory perTx, IBreachZeroGuard.CapUsage memory perBlock, IBreachZeroGuard.CapUsage memory perWindow)
        = vault.capUsage();
        assertEq(perTx.cap, 40 ether, "700 ETH in the vault, the caps are those of 200");
        assertEq(perBlock.cap, 50 ether);
        assertEq(perWindow.cap, 100 ether);

        vm.prank(whale);
        vault.withdraw(4 ether);
        vm.prank(whale);
        vault.withdraw(4 ether);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 52 ether, 50 ether));
        vm.prank(whale);
        vault.withdraw(4 ether);
    }

    // ------------------------------------------------------------------ window cap

    function test_WindowCap_AcrossBlocks() public {
        uint256 windowStart = vm.getBlockTimestamp();
        // The window opens on 200 ETH: 40 per transaction, 50 per block, 100 per window, for
        // the whole window. Block 1:
        _attestedWithdraw(whale, 20 ether);
        _attestedWithdraw(whale, 20 ether);
        _nextBlock();
        // Block 2:
        _attestedWithdraw(whale, 20 ether);
        _attestedWithdraw(whale, 20 ether);
        _nextBlock();
        // Block 3: the window is at 80 of 100.
        _attestedWithdraw(whale, 20 ether);

        (,, IBreachZeroGuard.CapUsage memory perWindow) = vault.capUsage();
        assertEq(perWindow.used, 100 ether);
        assertEq(perWindow.cap, 100 ether);
        assertEq(perWindow.resetsAt, windowStart + WINDOW);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.WindowOutflowCapExceeded.selector, 104 ether, 100 ether));
        vm.prank(alice);
        vault.withdraw(4 ether);

        // Still closed one second before the window ends, in a fresh block.
        vm.roll(vm.getBlockNumber() + 1);
        vm.warp(windowStart + WINDOW - 1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.WindowOutflowCapExceeded.selector, 104 ether, 100 ether));
        vm.prank(alice);
        vault.withdraw(4 ether);

        // A new window opens on what the vault holds at that moment: 100 ETH, so 50 ETH per window.
        vm.warp(windowStart + WINDOW);
        vm.prank(alice);
        vault.withdraw(4 ether);
        (,, perWindow) = vault.capUsage();
        assertEq(perWindow.used, 4 ether);
        assertEq(perWindow.cap, 50 ether);
        assertEq(perWindow.resetsAt, windowStart + 2 * uint256(WINDOW));
    }

    // ------------------------------------------------------------------ cap floor

    /// @dev In a small vault the percentages would be tiny (2.4, 3 and 6 ETH here). The floor
    ///      keeps ordinary exits possible; it is also the least the caps ever allow out.
    function test_CapFloor_AppliesWhenThePercentageIsSmaller() public {
        vm.prank(governance);
        GuardedVault small = new GuardedVault(feeRecipient, _roles(), _config(), CONFIG_DELAY);
        vm.prank(alice);
        small.deposit{value: 12 ether}();
        _nextWindow(); // the next window opens on the 12 ETH, and Alice's deposit is no longer netted

        (IBreachZeroGuard.CapUsage memory perTx, IBreachZeroGuard.CapUsage memory perBlock, IBreachZeroGuard.CapUsage memory perWindow)
        = small.capUsage();
        assertEq(perTx.cap, CAP_FLOOR);
        assertEq(perBlock.cap, CAP_FLOOR);
        assertEq(perWindow.cap, CAP_FLOOR);

        vm.prank(alice);
        small.withdraw(4 ether); // above 20% of 12 ETH, below the floor
        vm.prank(alice);
        small.withdraw(4 ether);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 12 ether, CAP_FLOOR));
        vm.prank(alice);
        small.withdraw(4 ether);

        _nextBlock();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.WindowOutflowCapExceeded.selector, 12 ether, CAP_FLOOR));
        vm.prank(alice);
        small.withdraw(4 ether);
    }

    function test_CapFloor_BoundsOneTransaction() public {
        vm.prank(governance);
        GuardedVault small = new GuardedVault(feeRecipient, _roles(), _config(), CONFIG_DELAY);
        vm.prank(alice);
        small.deposit{value: 12 ether}();
        _nextWindow();

        bytes memory data = _withdrawData(11 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(small), alice, data, 0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, 11 ether, CAP_FLOOR));
        vm.prank(alice);
        small.attestedCall(att, signature, data);

        _attestedCall(address(small), alice, _withdrawData(10 ether), 0);
        assertEq(small.balanceOf(alice), 2 ether);
    }

    // ------------------------------------------------------------------ cap introspection, caps off

    function test_CapUsage_OnAQuietContract() public view {
        (IBreachZeroGuard.CapUsage memory perTx, IBreachZeroGuard.CapUsage memory perBlock, IBreachZeroGuard.CapUsage memory perWindow)
        = vault.capUsage();
        assertEq(vault.guardedAssets(), TVL);
        assertEq(perTx.used, 0);
        assertEq(perTx.cap, 40 ether);
        assertEq(perTx.resetsAt, 0);
        assertEq(perBlock.used, 0);
        assertEq(perBlock.cap, 50 ether);
        assertEq(perBlock.resetsAt, vm.getBlockNumber() + 1);
        assertEq(perWindow.used, 0);
        assertEq(perWindow.cap, 100 ether);
        assertEq(perWindow.resetsAt, vm.getBlockTimestamp() + WINDOW);
    }

    function test_ZeroBps_TurnsACapOff() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (0, 0, 0);
        config.holdThreshold = 1_000 ether;
        _reconfigure(vault, config, _roles());

        (IBreachZeroGuard.CapUsage memory perTx, IBreachZeroGuard.CapUsage memory perBlock, IBreachZeroGuard.CapUsage memory perWindow)
        = vault.capUsage();
        assertEq(perTx.cap, 0);
        assertEq(perBlock.cap, 0);
        assertEq(perWindow.cap, 0);

        // No cap, and the floor is not a cap by itself. The attestation threshold still applies.
        vm.expectRevert(_required(whale));
        vm.prank(whale);
        vault.withdraw(150 ether);
        _attestedWithdraw(whale, 150 ether);
        assertEq(address(vault).balance, 50 ether);
    }

    // ------------------------------------------------------------------ same-block round trip

    /// @dev The ban arms when an account has put in T1 or more during the block.
    function test_RoundTrip_SameBlock_Reverts_NextBlockPasses() public {
        vm.prank(alice);
        vault.deposit{value: T1}();

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, alice));
        vm.prank(alice);
        vault.withdraw(1 ether);

        // Somebody else is not affected by alice's deposit.
        vm.prank(bob);
        vault.withdraw(1 ether);

        // The legitimate case: the withdrawal comes in a later block.
        vm.roll(vm.getBlockNumber() + 1);
        vm.prank(alice);
        vault.withdraw(1 ether);
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT + T1 - 1 ether);
    }

    /// @dev Less than T1 does not arm it: a round trip that small is not what the ban is for (and
    ///      on a shared sender such as a router it would let one wei block everybody). What comes
    ///      back out was the account's own inflow of this window and is counted against no cap.
    function test_RoundTrip_BelowT1_DoesNotArmTheBan() public {
        vm.prank(alice);
        vault.deposit{value: T1 - 1}();
        vm.prank(alice);
        vault.withdraw(1 ether);
        (, IBreachZeroGuard.CapUsage memory perBlock, IBreachZeroGuard.CapUsage memory perWindow) = vault.capUsage();
        assertEq(perBlock.used, 0);
        assertEq(perWindow.used, 0);
    }

    /// @dev What counts is what the account put in during the block, however it was split.
    function test_RoundTrip_SmallInflowsOfOneBlockAddUp() public {
        vm.prank(alice);
        vault.deposit{value: 3 ether}();
        vm.prank(alice);
        vault.withdraw(0.5 ether); // 3 ETH in so far: not armed
        vm.prank(alice);
        vault.deposit{value: 2 ether}(); // 5 ETH in during this block

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, alice));
        vm.prank(alice);
        vault.withdraw(0.5 ether);

        // A new block starts from nothing.
        _nextBlock();
        vm.prank(alice);
        vault.deposit{value: 3 ether}();
        vm.prank(alice);
        vault.withdraw(0.5 ether);
    }

    function test_RoundTrip_InsideOneTransaction_Reverts() public {
        Multicaller batch = new Multicaller();
        vm.deal(address(batch), 10 ether);
        Multicaller.Call[] memory calls = new Multicaller.Call[](2);
        calls[0] = Multicaller.Call(address(vault), T1, abi.encodeCall(VaultCore.deposit, ()));
        calls[1] = Multicaller.Call(address(vault), 0, _withdrawData(1 ether));
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, address(batch)));
        batch.run(calls);

        // Below T1 the same batch passes.
        calls[0] = Multicaller.Call(address(vault), 2 ether, abi.encodeCall(VaultCore.deposit, ()));
        batch.run(calls);
        assertEq(vault.balanceOf(address(batch)), 1 ether);
    }

    /// @dev The hold path is not a way around the ban, and not blocked by it either: a hold
    ///      requested in the block of a deposit moves nothing until it is finalized.
    function test_RoundTrip_HoldInTheSameBlock_IsAllowed() public {
        vm.prank(alice);
        vault.deposit{value: T1}();
        vm.prank(alice);
        uint256 id = vault.requestWithdraw(T1);
        assertEq(uint8(vault.getHold(id).status), uint8(IBreachZeroGuard.HoldStatus.Pending));
    }

    /// @dev A call that takes ETH in and pays some out is not its own round trip, but what it took
    ///      in counts as an inflow for the rest of the block. What it paid out came from the value
    ///      it brought, so it is counted against no cap.
    function test_RoundTrip_ValueAndOutflowInOneCall() public {
        GuardHarness harness = new GuardHarness{value: 100 ether}();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        _nextBlock();

        // T1 in, 1 ETH back out in the same call: passes, although T1 arms the ban.
        vm.prank(alice);
        harness.takeAndRefund{value: T1}(1 ether);
        (, IBreachZeroGuard.CapUsage memory perBlock,) = harness.capUsage();
        assertEq(perBlock.used, 0, "the refund was the caller's own value");

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, alice));
        vm.prank(alice);
        harness.pay(alice, 1 ether);

        // Value arriving with a call marks the sender even when the body moves nothing.
        vm.prank(bob);
        harness.take{value: T1}();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, bob));
        vm.prank(bob);
        harness.pay(bob, 1);
    }

    function test_RoundTrip_BanSwitchedOff() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.banSameBlockRoundTrip = false;
        _reconfigure(vault, config, _roles());

        vm.prank(alice);
        vault.deposit{value: T1}();
        vm.prank(alice);
        vault.withdraw(1 ether);
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT + T1 - 1 ether);
    }

    // ------------------------------------------------------------------ a guarded asset other than ETH

    /// @dev `_guardAssets()` can be anything the protected contract can measure. With a token as
    ///      the guarded asset the outflow is the token balance change, and ETH sent along with
    ///      the call neither counts as outflow nor hides any.
    function test_TokenAsset_OutflowIsMeasuredOnTheToken() public {
        DemoToken token = new DemoToken();
        GuardHarness harness = new GuardHarness();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        harness.setAssetToken(token);
        token.mint(address(harness), 200 ether);
        token.mint(alice, 50 ether);
        assertEq(harness.guardedAssets(), 200 ether);
        _nextBlock();

        harness.pay(stranger, 0); // moves no tokens: no outflow whatever ETH does
        vm.prank(bob);
        harness.payToken(bob, 4 ether);
        (, IBreachZeroGuard.CapUsage memory perBlock,) = harness.capUsage();
        assertEq(perBlock.used, 4 ether);
        assertEq(perBlock.cap, 50 ether);

        // 6 tokens are at T1. Sending 6 ETH along does not net against them.
        bytes4 payToken = GuardHarness.payToken.selector;
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, whale, payToken));
        vm.prank(whale);
        harness.payToken{value: 6 ether}(whale, 6 ether);

        // A token inflow is an inflow: the same sender cannot take tokens out in that block.
        vm.startPrank(alice);
        token.approve(address(harness), 10 ether);
        harness.takeToken(10 ether);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, alice));
        harness.payToken(alice, 1 ether);
        vm.stopPrank();

        // ETH sent along is not an inflow of the token: T1 wei of it neither arms the ban nor
        // buys any room under the caps.
        vm.startPrank(bob);
        harness.payToken{value: T1}(bob, 1 ether);
        harness.payToken(bob, 1 ether);
        vm.stopPrank();
        (, perBlock,) = harness.capUsage();
        assertEq(perBlock.used, 6 ether, "4 + 1 + 1 tokens, all counted");
    }

    // ------------------------------------------------------------------ fuzz

    /// @dev Whatever members do inside one block, each call in its own transaction and every
    ///      call carrying a valid attestation, no more than the block cap leaves the vault. The
    ///      bound is computed here from what the vault held when the window opened (its first
    ///      guarded call, deposit or withdrawal), not read back from the guard. Deposits by
    ///      somebody else are mixed in to try to make room.
    function testFuzz_BlockCap_BoundsDirectWithdrawalsInOneBlock(uint256[16] memory amounts, uint8[16] memory actors)
        public
    {
        address[3] memory members = [whale, alice, bob];
        uint256 baseAtOpen = address(vault).balance;
        uint256 grossOut;
        bool sawOutflow;

        for (uint256 i = 0; i < amounts.length; ++i) {
            uint256 amount = bound(amounts[i], 0.01 ether, 60 ether);
            uint256 balanceBefore = address(vault).balance;
            if (actors[i] % 4 == 3) {
                vm.prank(spare);
                vault.deposit{value: amount}();
                continue;
            }
            address member = members[actors[i] % 4];
            bytes memory data = _withdrawData(amount);
            (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), member, data, 0);
            vm.prank(member);
            (bool ok,) = address(vault).call(abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, data)));
            if (ok) {
                sawOutflow = true;
                grossOut += balanceBefore - address(vault).balance;
            } else {
                assertEq(address(vault).balance, balanceBefore);
            }
        }

        uint256 cap = (baseAtOpen * BLOCK_CAP_BPS) / 10_000;
        assertEq(cap, 50 ether);
        assertLe(grossOut, cap, "more than the block cap left the vault in one block");
        if (sawOutflow) {
            (, IBreachZeroGuard.CapUsage memory perBlock,) = vault.capUsage();
            assertEq(perBlock.used, grossOut);
            assertEq(perBlock.cap, cap);
        }
    }

    /// @dev The same over several blocks inside one window: whatever the split over blocks and
    ///      members, no more than the window cap leaves the vault before the window ends.
    function testFuzz_WindowCap_BoundsDirectWithdrawalsInOneWindow(
        uint256[16] memory amounts,
        uint8[16] memory actors,
        uint16 newBlockMask
    ) public {
        address[3] memory members = [whale, alice, bob];
        uint256 baseAtOpen = address(vault).balance;
        uint256 windowStart;
        uint256 grossOut;
        bool opened;

        for (uint256 i = 0; i < amounts.length; ++i) {
            // At most 16 blocks of 12 seconds: all of it inside one window of an hour.
            if (newBlockMask & (1 << i) != 0) _nextBlock();
            uint256 amount = bound(amounts[i], 0.01 ether, 24 ether);
            uint256 balanceBefore = address(vault).balance;
            bool ok;
            if (actors[i] % 4 == 3) {
                vm.prank(spare);
                vault.deposit{value: amount}();
                ok = true;
            } else {
                address member = members[actors[i] % 4];
                bytes memory data = _withdrawData(amount);
                (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
                    _attest(address(vault), member, data, 0);
                vm.prank(member);
                (ok,) = address(vault).call(abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, data)));
                if (ok) grossOut += balanceBefore - address(vault).balance;
            }
            // The first guarded call that goes through opens the window, whatever it is.
            if (ok && !opened) (opened, windowStart) = (true, vm.getBlockTimestamp());
        }

        uint256 cap = (baseAtOpen * WINDOW_CAP_BPS) / 10_000;
        assertEq(cap, 100 ether);
        assertLe(grossOut, cap, "more than the window cap left the vault inside one window");
        if (opened) {
            assertLt(vm.getBlockTimestamp(), windowStart + WINDOW);
            (,, IBreachZeroGuard.CapUsage memory perWindow) = vault.capUsage();
            assertEq(perWindow.used, grossOut);
            assertEq(perWindow.cap, cap);
            assertEq(perWindow.resetsAt, windowStart + WINDOW);
        }
    }
}
