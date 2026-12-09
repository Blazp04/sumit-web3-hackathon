// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {GuardedVault} from "../../src/firewall/demo/GuardedVault.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {GuardHarness} from "./utils/GuardHarness.sol";
import {CallbackAccount, Multicaller} from "./utils/Multicaller.sol";
import {BatchingHarness} from "./utils/ReviewHelpers.sol";

/// @notice Review finding M3 (anyone could use up the shared block and window budget by washing
///         money through the contract) and the rules of the per-account netting that answers it.
/// @dev The netting must not become a way around the caps. What is tested here, one by one:
///      an account takes back, uncounted, at most what IT put in during this window; credit is
///      used once; it is nobody else's; it does not outlive its window; a hold uses it up; and one
///      payment is one credit however a host shows it to its functions.
///
///      The harness used for most of it is a caps-only deployment (no screener, no hold
///      threshold) holding 100 ETH: 20 ETH per transaction, 25 per block, 50 per window. Its
///      `pay` sends ETH to anyone on request, so nothing but the guard stands between a caller
///      and the 100 ETH: whatever the guard does not count really is free.
contract GuardReviewNettingTest is FirewallFixture {
    BatchingHarness internal harness;

    function setUp() public override {
        super.setUp();
        harness = new BatchingHarness{value: 100 ether}();
        harness.init(_roles(), _capsOnly(), CONFIG_DELAY);
    }

    function _capsOnly() private pure returns (IBreachZeroGuard.GuardConfig memory config) {
        config = _config();
        config.attestThreshold = type(uint128).max;
        config.holdThreshold = type(uint128).max;
    }

    function _used(IBreachZeroGuard guard) private view returns (uint256 perBlock, uint256 perWindow) {
        (, IBreachZeroGuard.CapUsage memory b, IBreachZeroGuard.CapUsage memory c) = guard.capUsage();
        return (b.used, c.used);
    }

    function _windowUsed(IBreachZeroGuard guard) private view returns (uint256 used) {
        (, used) = _used(guard);
    }

    function _expectTxCap(uint256 attempted) private {
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, attempted, 20 ether));
    }

    // ------------------------------------------------------------------ M3: washing

    /// @notice The reviewer's net-zero wash on a host with a payable function that refunds: ETH
    ///         that came in with the call and went straight back was measured as outflow, and
    ///         some twenty calls with no capital left behind used up the hourly window for
    ///         everybody. The refund is now the caller's own inflow and counts against nothing.
    function test_M3_RefundedValue_UsesUpNoBudget() public {
        GuardHarness demo = new GuardHarness{value: 100 ether}();
        demo.init(_roles(), _config(), CONFIG_DELAY);
        _nextBlock();

        uint256 before = attacker.balance;
        uint256 count;
        for (uint256 blocks = 0; blocks < 30; ++blocks) {
            for (uint256 i = 0; i < 3; ++i) {
                vm.prank(attacker);
                try demo.takeAndRefund{value: 4.99 ether}(4.99 ether) {
                    ++count;
                } catch {}
            }
            _nextBlock();
        }
        // Two a block went through (the third had put T1 in during the block and met the round
        // trip ban), sixty in all, where twenty used to be enough.
        assertEq(count, 60);
        assertEq(attacker.balance, before, "nothing spent, nothing left behind");
        assertEq(address(demo).balance, 100 ether, "the contract never lost a wei");
        assertEq(_windowUsed(demo), 0, "and nothing was counted");

        // Alice's 3 ETH was refused at this point.
        vm.prank(alice);
        demo.pay(alice, 3 ether);
        assertEq(_windowUsed(demo), 3 ether);
    }

    /// @notice The same through deposit and withdrawal on the demo vault, in separate
    ///         transactions and blocks: 4.99 ETH in, one block later 4.99 ETH out, again and
    ///         again. Eleven rounds used up the window. Now none of it is counted, and a member's
    ///         ordinary withdrawal afterwards has the whole budget.
    function test_M3_DepositAndWithdrawInTurns_UsesUpNoBudget() public {
        vm.prank(attacker);
        vault.deposit{value: 4.99 ether}();
        for (uint256 blocks = 0; blocks < 30; ++blocks) {
            _nextBlock();
            vm.prank(attacker);
            vault.withdraw(4.99 ether);
            vm.prank(attacker);
            vault.deposit{value: 4.99 ether}();
        }
        assertEq(_windowUsed(vault), 0);
        (,, IBreachZeroGuard.CapUsage memory perWindow) = vault.capUsage();
        assertEq(perWindow.cap, 100 ether, "the 4.99 ETH that sit in the vault have not raised it either");

        _nextBlock();
        _attestedCall(address(vault), whale, _withdrawData(20 ether), 0);
        assertEq(_windowUsed(vault), 20 ether);
    }

    // ------------------------------------------------------------------ what an account may take back

    /// @notice At most what it put in during this window, and each unit of it once.
    function test_Netting_AtMostWhatTheAccountPutIn_AndOnlyOnce() public {
        vm.prank(alice);
        harness.take{value: 10 ether}();
        _nextBlock();

        vm.startPrank(alice);
        harness.pay(alice, 4 ether);
        harness.pay(alice, 4 ether);
        assertEq(_windowUsed(harness), 0, "8 of her 10 ETH back: not counted");

        harness.pay(alice, 4 ether); // 2 ETH of credit left: the other 2 are the contract's money
        assertEq(_windowUsed(harness), 2 ether);
        harness.pay(alice, 1 ether); // the credit is gone
        assertEq(_windowUsed(harness), 3 ether);
        vm.stopPrank();

        // From here on she is like anyone else: 20 ETH per transaction, 25 per block.
        _expectTxCap(21 ether);
        vm.prank(alice);
        harness.pay(alice, 21 ether);
        vm.prank(alice);
        harness.pay(alice, 20 ether);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.BlockOutflowCapExceeded.selector, 26 ether, 25 ether));
        vm.prank(alice);
        harness.pay(alice, 3 ether);
    }

    /// @notice A partly used credit keeps the rest for later in the window, also across blocks,
    ///         and a second inflow adds to it.
    function test_Netting_PartlyUsedCredit_KeepsTheRestAndGrows() public {
        vm.prank(alice);
        harness.take{value: 10 ether}();
        _nextBlock();
        vm.prank(alice);
        harness.pay(alice, 3 ether);
        _nextBlock();
        vm.prank(alice);
        harness.take{value: 5 ether}(); // 7 + 5 = 12 ETH of credit
        _nextBlock();
        vm.prank(alice);
        harness.pay(alice, 12 ether);
        assertEq(_windowUsed(harness), 0);
        vm.prank(alice);
        harness.pay(alice, 1);
        assertEq(_windowUsed(harness), 1);
    }

    /// @notice Credit is the account's own. Somebody else's outflow is counted in full, whoever
    ///         it is paid to, and leaves the account's credit as it was.
    function test_Netting_CreditIsNotTransferable() public {
        vm.prank(alice);
        harness.take{value: 10 ether}();
        _nextBlock();

        vm.prank(bob);
        harness.pay(bob, 4 ether);
        assertEq(_windowUsed(harness), 4 ether, "bob put nothing in");
        vm.prank(bob);
        harness.pay(alice, 4 ether); // paid TO alice by bob: bob's outflow
        assertEq(_windowUsed(harness), 8 ether);

        vm.prank(alice);
        harness.pay(bob, 10 ether); // alice's own 10 ETH, wherever she sends them
        assertEq(_windowUsed(harness), 8 ether);
        vm.prank(alice);
        harness.pay(alice, 1 ether);
        assertEq(_windowUsed(harness), 9 ether);
    }

    /// @notice Credit belongs to one window. Up to the last second of the window it is there; in
    ///         the next window the same money is part of the base and taking it out is counted.
    function test_Netting_CreditDoesNotSurviveIntoTheNextWindow() public {
        uint256 opened = vm.getBlockTimestamp();
        vm.prank(alice);
        harness.take{value: 10 ether}();
        vm.prank(bob);
        harness.take{value: 10 ether}();

        vm.warp(opened + WINDOW - 1);
        vm.roll(vm.getBlockNumber() + 1);
        vm.prank(alice);
        harness.pay(alice, 4 ether);
        assertEq(_windowUsed(harness), 0, "the last second of the window");

        vm.warp(opened + WINDOW);
        vm.roll(vm.getBlockNumber() + 1);
        vm.prank(alice);
        harness.pay(alice, 4 ether); // 6 ETH of her credit were left, a second ago
        assertEq(_windowUsed(harness), 4 ether);
        vm.prank(bob);
        harness.pay(bob, 4 ether); // and bob's untouched 10 ETH count for nothing either
        assertEq(_windowUsed(harness), 8 ether);
        (,, IBreachZeroGuard.CapUsage memory perWindow) = harness.capUsage();
        assertEq(perWindow.cap, 58 ether, "half of the 116 ETH the new window opened on");

        // A deposit in the new window is new credit, and only that.
        vm.prank(alice);
        harness.take{value: 3 ether}();
        _nextBlock();
        vm.prank(alice);
        harness.pay(alice, 4 ether);
        assertEq(_windowUsed(harness), 9 ether);
    }

    /// @notice The same on a chain whose `block.number` stands still while the clock runs: the
    ///         credit is the window's, and the window is not told apart by block numbers.
    function test_Netting_CreditDoesNotSurvive_WhileTheBlockNumberStandsStill() public {
        uint256 opened = vm.getBlockTimestamp();
        vm.prank(alice);
        harness.take{value: 10 ether}();
        vm.warp(opened + WINDOW - 1); // no new block number
        vm.prank(alice);
        harness.pay(alice, 4 ether);
        assertEq(_windowUsed(harness), 0);

        vm.warp(opened + WINDOW);
        vm.prank(alice);
        harness.pay(alice, 4 ether);
        assertEq(_windowUsed(harness), 4 ether, "her 6 ETH of credit ended with the window");
        (,, IBreachZeroGuard.CapUsage memory perWindow) = harness.capUsage();
        assertEq(perWindow.cap, 53 ether, "they are in the base of the new one: half of 106 ETH");
    }

    /// @notice The thresholds are about size, not about whose money it is: taking back one's own
    ///         deposit of this window still needs an attestation at T1 and a hold at T2.
    function test_Netting_TheThresholdsStillSeeTheGrossOutflow() public {
        vm.prank(alice);
        vault.deposit{value: 40 ether}();
        _nextBlock();

        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, alice, VaultCore.withdraw.selector)
        );
        vm.prank(alice);
        vault.withdraw(6 ether);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldRequired.selector, 26 ether, uint256(T2)));
        vm.prank(alice);
        vault.withdraw(26 ether);

        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.AttestationConsumed(alice, VaultCore.withdraw.selector, 6 ether, 6 ether);
        _attestedCall(address(vault), alice, _withdrawData(6 ether), 0);
        assertEq(_windowUsed(vault), 0, "attested, and not counted");
    }

    // ------------------------------------------------------------------ several actors, one transaction

    /// @notice One transaction, two accounts: the one with credit takes its own money back, the
    ///         other one's outflow is counted. The transaction cap adds up what is COUNTED across
    ///         the transaction; `capUsage().perTx.used` is the gross outflow the thresholds see.
    function test_Netting_SeveralActorsInOneTransaction() public {
        CallbackAccount rich = new CallbackAccount(); // will have 50 ETH of credit
        CallbackAccount poor = new CallbackAccount(); // none
        vm.deal(address(rich), 50 ether);
        rich.call(address(harness), 50 ether, abi.encodeCall(GuardHarness.take, ()));
        _nextBlock();

        Multicaller bundler = new Multicaller();
        Multicaller.Call[] memory ops = new Multicaller.Call[](4);
        ops[0] = _op(rich, abi.encodeCall(GuardHarness.pay, (address(rich), 30 ether)));
        ops[1] = _op(poor, abi.encodeCall(GuardHarness.pay, (address(poor), 20 ether)));
        ops[2] = Multicaller.Call(address(harness), 0, abi.encodeCall(IBreachZeroGuard.capUsage, ()));
        ops[3] = _op(poor, abi.encodeCall(GuardHarness.pay, (address(poor), 1)));

        // 30 (own money) + 20 (counted, exactly the transaction cap) pass; one wei more does not.
        _expectTxCap(20 ether + 1);
        bundler.run(ops);

        ops[3] = _op(rich, abi.encodeCall(GuardHarness.pay, (address(rich), 20 ether))); // the rest of its credit
        bytes[] memory results = bundler.run(ops);
        (IBreachZeroGuard.CapUsage memory perTx, IBreachZeroGuard.CapUsage memory perBlock,) =
            abi.decode(results[2], (IBreachZeroGuard.CapUsage, IBreachZeroGuard.CapUsage, IBreachZeroGuard.CapUsage));
        assertEq(perTx.used, 50 ether, "gross: what T1 and T2 are compared with");
        assertEq(perTx.cap, 20 ether);
        assertEq(perBlock.used, 20 ether, "counted");
        assertEq(_windowUsed(harness), 20 ether);
        assertEq(address(rich).balance, 50 ether);
        assertEq(address(poor).balance, 20 ether);
    }

    function _op(CallbackAccount account, bytes memory harnessCall) private view returns (Multicaller.Call memory) {
        return Multicaller.Call(
            address(account), 0, abi.encodeCall(CallbackAccount.call, (address(harness), 0, harnessCall))
        );
    }

    // ------------------------------------------------------------------ credit and holds

    /// @notice THE ATTACK THE HOLD RULE PREVENTS. Deposit 800 ETH (800 ETH of credit) and ask for
    ///         them back through a hold. The hold pays the 800 ETH out later, outside the caps.
    ///         If the credit were still there, the account could ALSO take 800 ETH out directly
    ///         and uncounted, and those would be other people's. Opening the hold uses the credit
    ///         up: the direct outflow is counted, and capped.
    function test_Netting_ADepositFollowedByAHoldRequest_LeavesNoCreditBehind() public {
        vm.startPrank(attacker);
        harness.take{value: 800 ether}();
        uint256 id = harness.hold(800 ether);
        vm.stopPrank();
        _nextBlock();

        _expectTxCap(30 ether);
        vm.prank(attacker);
        harness.pay(attacker, 30 ether);
        vm.prank(attacker);
        harness.pay(attacker, 20 ether);
        assertEq(_windowUsed(harness), 20 ether, "counted like anyone's");

        // The hold still pays the 800 ETH.
        vm.warp(vm.getBlockTimestamp() + HOLD_DELAY);
        vm.roll(vm.getBlockNumber() + 1);
        uint256 before = attacker.balance;
        harness.finalizeHold(id);
        assertEq(attacker.balance, before + 800 ether);
    }

    /// @notice A hold for part of the deposit uses up that part of the credit and leaves the rest.
    function test_Netting_AHoldUsesUpTheCreditItCovers_NoMore() public {
        vm.startPrank(attacker);
        harness.take{value: 800 ether}();
        harness.hold(500 ether);
        vm.stopPrank();
        _nextBlock();

        vm.startPrank(attacker);
        harness.pay(attacker, 300 ether);
        assertEq(_windowUsed(harness), 0, "the 300 ETH that are in no hold are still its own");
        harness.pay(attacker, 1 ether);
        assertEq(_windowUsed(harness), 1 ether);
        vm.stopPrank();
    }

    /// @notice The same when the hold is opened for another account than the caller's: the
    ///         deposit of the one who gives the money up is not left standing as credit.
    function test_Netting_AHoldForSomebodyElse_UsesUpTheCallersCreditToo() public {
        vm.startPrank(attacker);
        harness.take{value: 800 ether}();
        harness.holdTo(stranger, 800 ether); // paid out to an accomplice later
        vm.stopPrank();
        _nextBlock();
        _expectTxCap(30 ether);
        vm.prank(attacker);
        harness.pay(attacker, 30 ether);

        // And the account the hold is for gives up its own credit first.
        vm.prank(alice);
        harness.take{value: 10 ether}();
        vm.prank(bob);
        harness.take{value: 10 ether}();
        vm.prank(bob);
        harness.holdTo(alice, 15 ether); // alice's 10 ETH of credit, then 5 ETH of bob's
        _nextBlock();
        vm.prank(alice);
        harness.pay(alice, 1 ether);
        assertEq(_windowUsed(harness), 1 ether);
        vm.prank(bob);
        harness.pay(bob, 5 ether);
        assertEq(_windowUsed(harness), 1 ether, "bob has 5 ETH of credit left");
        vm.prank(bob);
        harness.pay(bob, 1 ether);
        assertEq(_windowUsed(harness), 2 ether);
    }

    /// @notice Credit of an earlier window covers nothing of a hold either. Bob's 10 ETH of last
    ///         window are part of this window's base; if they still counted as covering a hold
    ///         opened for him, the caller would keep 10 ETH of its own credit next to the hold.
    function test_Netting_AHold_IsNotCoveredByCreditOfAnEarlierWindow() public {
        vm.prank(bob);
        harness.take{value: 10 ether}();
        _nextWindow();

        vm.startPrank(attacker);
        harness.take{value: 800 ether}(); // opens the next window on 110 ETH
        harness.holdTo(bob, 800 ether);
        vm.stopPrank();
        _nextBlock();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, 30 ether, 22 ether));
        vm.prank(attacker);
        harness.pay(attacker, 30 ether);
    }

    /// @notice A cancelled hold hands the amount back inside the contract, not the credit: what
    ///         the account takes out directly afterwards is counted. (Giving credit back would
    ///         let an account turn old money into credit by opening and cancelling a hold.)
    function test_Netting_ACancelledHold_DoesNotGiveCreditBack() public {
        vm.startPrank(alice);
        harness.take{value: 10 ether}();
        uint256 id = harness.hold(10 ether);
        harness.cancelOwnHold(id);
        vm.stopPrank();
        assertEq(harness.credited(alice), 10 ether, "the harness's own bookkeeping got it back");
        _nextBlock();
        vm.prank(alice);
        harness.pay(alice, 4 ether);
        assertEq(_windowUsed(harness), 4 ether);

        // Old money in a hold that is cancelled is not credit either.
        vm.prank(bob);
        id = harness.hold(15 ether);
        vm.prank(bob);
        harness.cancelOwnHold(id);
        vm.prank(bob);
        harness.pay(bob, 4 ether);
        assertEq(_windowUsed(harness), 8 ether);
    }

    // ------------------------------------------------------------------ one payment, one credit

    /// @notice A host with a multicall shows every item of the batch the same `msg.value`. The
    ///         harness's own bookkeeping falls for it (10 ETH paid, 40 ETH credited: the classic
    ///         bug). The guard must not: if it took `msg.value` at its word four times, the
    ///         attacker would have 40 ETH of inflow credit and could take the 30 ETH it never
    ///         paid out of the contract without any cap noticing. It has 10.
    function test_Netting_OnePaymentIsOneCredit_HoweverOftenAMulticallShowsIt() public {
        bytes[] memory calls = new bytes[](4);
        for (uint256 i = 0; i < 4; ++i) {
            calls[i] = abi.encodeCall(BatchingHarness.deposit, ());
        }
        vm.prank(attacker);
        harness.multicall{value: 10 ether}(calls);
        assertEq(harness.credited(attacker), 40 ether, "the host's bug");
        assertEq(address(harness).balance, 110 ether);
        _nextBlock();

        // 31 ETH out: 10 are its own, 21 are counted, and 21 is over the transaction cap.
        _expectTxCap(21 ether);
        vm.prank(attacker);
        harness.withdraw(31 ether);
        // The bug still pays (that is the host's problem), but inside the caps.
        vm.prank(attacker);
        harness.withdraw(30 ether);
        assertEq(_windowUsed(harness), 20 ether, "what it never paid is counted");
    }

    /// @notice Two payments in one transaction are two credits: the check is on what arrived, not
    ///         on how many calls there were.
    function test_Netting_TwoRealPaymentsInOneTransaction_AreBothCredited() public {
        Multicaller account = new Multicaller();
        vm.deal(address(account), 20 ether);
        Multicaller.Call[] memory calls = new Multicaller.Call[](3);
        calls[0] = Multicaller.Call(address(harness), 6 ether, abi.encodeCall(GuardHarness.take, ()));
        calls[1] = Multicaller.Call(address(harness), 0, abi.encodeCall(GuardHarness.pay, (address(account), 2 ether)));
        calls[2] = Multicaller.Call(address(harness), 6 ether, abi.encodeCall(GuardHarness.take, ()));
        account.run(calls);
        _nextBlock();

        calls = new Multicaller.Call[](1);
        calls[0] = Multicaller.Call(address(harness), 0, abi.encodeCall(GuardHarness.pay, (address(account), 10 ether)));
        account.run(calls);
        assertEq(_windowUsed(harness), 0, "6 - 2 + 6 = 10 ETH of its own");
        calls[0] = Multicaller.Call(address(harness), 0, abi.encodeCall(GuardHarness.pay, (address(account), 1)));
        account.run(calls);
        assertEq(_windowUsed(harness), 1);
    }

    /// @notice Nor is the payment credited again by a different payable function of the same
    ///         batch: what counts is what arrived, not which function saw `msg.value`.
    function test_Netting_OnePaymentIsOneCredit_AcrossDifferentFunctionsOfABatch() public {
        bytes[] memory calls = new bytes[](2);
        calls[0] = abi.encodeCall(BatchingHarness.deposit, ());
        calls[1] = abi.encodeCall(GuardHarness.takeAndRefund, (0));
        vm.prank(attacker);
        harness.multicall{value: 10 ether}(calls);
        _nextBlock();
        vm.prank(attacker);
        harness.pay(attacker, 11 ether);
        assertEq(_windowUsed(harness), 1 ether, "10 ETH arrived, 10 ETH of credit");
    }

    // ------------------------------------------------------------------ caps off, then on

    /// @notice An inflow recorded while every cap was off (the record is kept for the round trip
    ///         ban) does not become credit when a cap is switched on.
    function test_Netting_AnInflowFromBeforeTheCapsWereOn_IsNoCredit() public {
        GuardHarness plain = new GuardHarness{value: 100 ether}();
        IBreachZeroGuard.GuardConfig memory config = _capsOnly();
        (config.txCapBps, config.blockCapBps, config.windowCapBps, config.windowSeconds) = (0, 0, 0, 0);
        plain.init(_roles(), config, 1 hours);

        vm.prank(alice);
        plain.take{value: 10 ether}();
        vm.prank(alice);
        plain.pay(alice, 90 ether); // no cap at all
        vm.prank(alice);
        plain.take{value: 90 ether}();

        _reconfigure(plain, _capsOnly(), _roles());
        vm.prank(alice);
        plain.pay(alice, 4 ether);
        assertEq(_windowUsed(plain), 4 ether, "counted: the window opened on the 110 ETH that include hers");
        (,, IBreachZeroGuard.CapUsage memory perWindow) = plain.capUsage();
        assertEq(perWindow.cap, 55 ether);
    }

    // ------------------------------------------------------------------ the invariant, fuzzed

    /// @dev A model of the netting, run next to the guard over random deposits, withdrawals and
    ///      hold requests of five accounts inside one window of the demo vault. After every step:
    ///      what the guard says it counted is what the model counted (outflow beyond the
    ///      account's own unspent inflow of the window, a hold using credit up), and the vault
    ///      has not fallen further below its balance at the opening of the window than the
    ///      window cap (N4).
    function testFuzz_Netting_MatchesTheModel_AndTheWindowCapBoundsTheNetDrain(uint256 seed) public {
        address[5] memory actors = [whale, alice, bob, spare, attacker];
        uint256[5] memory credit;
        uint256 counted;
        uint256 balanceAtOpen = address(vault).balance;

        for (uint256 i = 0; i < 24; ++i) {
            seed = uint256(keccak256(abi.encode(seed, i)));
            uint256 who = seed % 5;
            address actor = actors[who];
            uint256 amount = 0.01 ether + (seed >> 8) % 12 ether;
            uint256 op = (seed >> 128) % 8;

            if (op < 3) {
                vm.prank(actor);
                vault.deposit{value: amount}();
                credit[who] += amount;
            } else if (op < 7) {
                bytes memory data = _withdrawData(amount);
                (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), actor, data, 0);
                vm.prank(actor);
                (bool ok,) = address(vault).call(abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, data)));
                if (ok) {
                    uint256 spent = credit[who] < amount ? credit[who] : amount;
                    credit[who] -= spent;
                    counted += amount - spent;
                }
            } else {
                vm.prank(actor);
                try vault.requestWithdraw(amount) {
                    credit[who] -= credit[who] < amount ? credit[who] : amount;
                } catch {}
            }
            if ((seed >> 200) % 3 == 0) _nextBlock(); // at most 24 blocks: one window

            assertEq(_windowUsed(vault), counted, "counted");
            assertLe(counted, 100 ether, "the window cap of the 200 ETH base");
            assertGe(address(vault).balance + counted, balanceAtOpen, "N4");
        }
    }
}
