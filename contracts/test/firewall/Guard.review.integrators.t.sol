// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {DemoRouter} from "../../src/firewall/demo/DemoRouter.sol";
import {DemoToken} from "../../src/firewall/demo/DemoToken.sol";
import {GuardedLender} from "../../src/firewall/demo/GuardedLender.sol";
import {IDemoVault} from "../../src/firewall/demo/IDemoVault.sol";
import {IPriceFeed} from "../../src/firewall/demo/IPriceFeed.sol";
import {LenderCore} from "../../src/firewall/demo/LenderCore.sol";
import {MockPriceFeed} from "../../src/firewall/demo/MockPriceFeed.sol";
import {SpotPool} from "../../src/firewall/demo/SpotPool.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {CallbackAccount, Multicaller} from "./utils/Multicaller.sol";

/// @notice The review findings that show on the demo lender and the demo router: M3 on the
///         lender (washing locked borrowers out), M4 (a shared sender: the router), L1 (a shared
///         transaction), L3 on the lender (a hold that is not reserved) and I4 (collateral
///         without debt behind an oracle check).
/// @dev The market of the review: 100 ETH against 100,000 tokens in the pool, a feed that says the
///      same, a guarded lender with 100 ETH of supply and the demo configuration, and a router in
///      front of the demo vault.
contract GuardReviewIntegratorsTest is FirewallFixture {
    uint256 internal constant FAIR_PRICE = 0.001 ether;
    bytes4 internal constant WITHDRAW = VaultCore.withdraw.selector;

    DemoToken internal token;
    SpotPool internal pool;
    MockPriceFeed internal feed;
    GuardedLender internal lender;
    DemoRouter internal router;

    function setUp() public override {
        super.setUp();
        token = new DemoToken();
        pool = new SpotPool(token);
        feed = new MockPriceFeed(18, int256(FAIR_PRICE));
        token.mint(whale, 1_000_000 ether);
        vm.startPrank(whale);
        token.approve(address(pool), type(uint256).max);
        pool.addLiquidity{value: 100 ether}(100_000 ether);
        vm.stopPrank();
        vm.prank(governance);
        lender = new GuardedLender(token, pool, IPriceFeed(address(feed)), 3_600, 500, _roles(), _config(), CONFIG_DELAY);
        vm.prank(whale);
        lender.supply{value: 100 ether}();

        router = new DemoRouter(IDemoVault(address(vault)));
        // Into the window after the one the whale's supply opened on an empty lender.
        _nextWindow();
        feed.setAnswer(int256(FAIR_PRICE));
    }

    function _window(IBreachZeroGuard guard) private view returns (uint256 used, uint256 cap, uint64 resetsAt) {
        (,, IBreachZeroGuard.CapUsage memory perWindow) = guard.capUsage();
        return (perWindow.used, perWindow.cap, perWindow.resetsAt);
    }

    function _post(address borrower, uint256 collateral) private {
        token.mint(borrower, collateral);
        vm.startPrank(borrower);
        token.approve(address(lender), type(uint256).max);
        lender.postCollateral(collateral);
        vm.stopPrank();
    }

    // ------------------------------------------------------------------ M3 on the lender

    /// @notice The reviewer's attack: 4.99 ETH washed through supply and withdraw, block after
    ///         block. Every wash counted against the shared hourly window; after 11 blocks nobody
    ///         could borrow (borrowing has no hold path) and no supplier could withdraw directly.
    ///         The attacker now only ever takes back what it supplied in this window: thirty
    ///         blocks of it count for nothing, and the borrower and the supplier are served.
    function test_M3_WashingTheLender_NoLongerLocksOutBorrowersAndSuppliers() public {
        _post(alice, 20_000 ether); // worth 20 ETH, limit 10 ETH

        uint256 attackerBefore = attacker.balance;
        vm.prank(attacker);
        lender.supply{value: 4.99 ether}();
        for (uint256 blocks = 0; blocks < 30; ++blocks) {
            _nextBlock();
            vm.prank(attacker);
            lender.withdraw(4.99 ether);
            vm.prank(attacker);
            lender.supply{value: 4.99 ether}();
        }
        (uint256 used, uint256 cap,) = _window(lender);
        assertEq(used, 0, "thirty washes, nothing counted");
        assertEq(cap, 50 ether, "and the 4.99 ETH that sit there have not raised the cap");
        assertEq(attackerBefore - attacker.balance, 4.99 ether);

        // The borrower was locked out at this point, and so was the supplier's direct withdrawal.
        _nextBlock();
        vm.prank(alice);
        lender.borrow(3 ether);
        vm.prank(whale);
        lender.withdraw(3 ether);
        (used,,) = _window(lender);
        assertEq(used, 6 ether);
    }

    /// @notice DOCUMENTED, the part that is not fixed and cannot be: an account that REALLY takes
    ///         cap-sized liquidity out keeps the direct path at its cap for everyone until the
    ///         window ends. The supplier still has the hold path. A borrower has none: `borrow`
    ///         is unavailable for the rest of the window. Any circuit breaker has this trade-off.
    function test_M3_Documented_RealOutflowAtTheCap_ClosesTheDirectPathUntilTheWindowEnds() public {
        _post(alice, 20_000 ether);
        // The whale takes 49.9 of the 50 ETH the window allows, in two blocks.
        for (uint256 i = 0; i < 10; ++i) {
            if (i == 5) _nextBlock();
            vm.prank(whale);
            lender.withdraw(4.99 ether);
        }
        (uint256 used, uint256 cap, uint64 resetsAt) = _window(lender);
        assertEq(used, 49.9 ether);
        assertEq(cap, 50 ether);

        _nextBlock();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.WindowOutflowCapExceeded.selector, 52.9 ether, 50 ether));
        vm.prank(alice);
        lender.borrow(3 ether);

        // Still so one second before the window ends (the feed is kept fresh).
        vm.warp(resetsAt - 1);
        vm.roll(vm.getBlockNumber() + 280);
        feed.setAnswer(int256(FAIR_PRICE));
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.WindowOutflowCapExceeded.selector, 52.9 ether, 50 ether));
        vm.prank(alice);
        lender.borrow(3 ether);
        // The supplier has the hold path.
        vm.prank(whale);
        lender.requestWithdraw(3 ether);

        // The next window: open again, on what is left.
        vm.warp(resetsAt);
        vm.roll(vm.getBlockNumber() + 1);
        feed.setAnswer(int256(FAIR_PRICE));
        vm.prank(alice);
        lender.borrow(3 ether);
    }

    // ------------------------------------------------------------------ L3 on the lender

    /// @notice The reviewer's supplier. It asks for its 100 ETH through the hold path and is
    ///         debited at once; one 4.99 ETH borrow later the hold cannot be paid, and after the
    ///         delay it could not be cancelled either: 95.01 ETH in the lender and no way to any
    ///         of it. The supplier now takes the hold back and asks for what is there.
    function test_L3_ASuppliersHoldThatCannotBePaid_IsTakenBack_AndAskedAgainForLess() public {
        vm.prank(whale);
        lender.requestWithdraw(100 ether);
        assertEq(lender.suppliedOf(whale), 0);

        _post(bob, 20_000 ether);
        vm.prank(bob);
        lender.borrow(4.99 ether);

        vm.warp(vm.getBlockTimestamp() + HOLD_DELAY);
        vm.roll(vm.getBlockNumber() + 1);
        assertEq(address(lender).balance, 95.01 ether);
        vm.expectRevert(LenderCore.TransferFailed.selector);
        lender.finalizeHold(1);
        bytes32 digest = lender.holdDigest(1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotCancellable.selector, 1));
        vm.prank(verdictSigner);
        lender.cancelHold(1, "give it back", digest);
        vm.expectRevert(LenderCore.InsufficientSupply.selector);
        vm.prank(whale);
        lender.withdraw(1 ether);

        // The way out.
        vm.expectEmit(true, true, true, true, address(lender));
        emit IBreachZeroGuard.HoldCancelled(1, "account");
        vm.expectEmit(true, true, true, true, address(lender));
        emit GuardedLender.WithdrawalReturned(whale, 100 ether);
        vm.prank(whale);
        lender.cancelOwnHold(1);
        assertEq(lender.suppliedOf(whale), 100 ether);
        assertEq(lender.pendingHoldTotal(), 0);

        vm.prank(whale);
        uint256 id = lender.requestWithdraw(95.01 ether);
        assertFalse(lender.getHold(id).forced, "its own cancellation was no verdict");
        vm.warp(lender.getHold(id).releaseAt);
        vm.roll(vm.getBlockNumber() + 1);
        uint256 before = whale.balance;
        lender.finalizeHold(id);
        assertEq(whale.balance, before + 95.01 ether);
        assertEq(lender.suppliedOf(whale), 4.99 ether, "the rest waits for the borrower");
    }

    // ------------------------------------------------------------------ I4: collateral without debt

    /// @notice The reviewer's borrower with NO debt. Its own collateral was locked while the feed
    ///         was stale, and while anybody held the pool 5% away from the feed (a 3 ETH swap).
    ///         Nothing is priced when nothing is owed: it comes back in both cases.
    function test_I4_CollateralWithoutDebt_ComesBackWhateverTheOracleSays() public {
        _post(alice, 10_000 ether);
        assertEq(lender.debtOf(alice), 0);

        // 1. the pool is pushed 6% away from the feed
        uint256 snap = vm.snapshotState();
        vm.prank(attacker);
        pool.swapEthForToken{value: 3 ether}(0);
        vm.prank(alice);
        lender.withdrawCollateral(10_000 ether);
        assertEq(token.balanceOf(alice), 10_000 ether);
        vm.revertToState(snap);

        // 2. the feed stops updating
        vm.warp(vm.getBlockTimestamp() + 3_601);
        vm.roll(vm.getBlockNumber() + 1);
        vm.expectRevert(); // the feed IS stale
        lender.feedPrice();
        vm.prank(alice);
        lender.withdrawCollateral(10_000 ether);
        assertEq(lender.collateralOf(alice), 0);
        assertEq(token.balanceOf(alice), 10_000 ether);
    }

    /// @notice With debt the checks are what they were: the collateral is what covers it.
    function test_I4_CollateralThatSecuresDebt_IsStillBehindTheOracleChecks() public {
        _post(bob, 20_000 ether);
        vm.prank(bob);
        lender.borrow(1 ether);
        _nextBlock();

        uint256 snap = vm.snapshotState();
        vm.prank(attacker);
        pool.swapEthForToken{value: 3 ether}(0);
        uint256 spot = pool.spotPrice();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleDeviation.selector, spot, FAIR_PRICE, 500));
        vm.prank(bob);
        lender.withdrawCollateral(1_000 ether);
        vm.revertToState(snap);

        vm.warp(vm.getBlockTimestamp() + 3_601);
        vm.roll(vm.getBlockNumber() + 1);
        vm.expectRevert();
        vm.prank(bob);
        lender.withdrawCollateral(1_000 ether);

        // Once the debt is repaid the collateral is free again, stale feed or not.
        vm.prank(bob);
        lender.repay{value: 1 ether}();
        vm.prank(bob);
        lender.withdrawCollateral(20_000 ether);
        assertEq(lender.collateralOf(bob), 0);
    }

    // ------------------------------------------------------------------ M4 A: a shared sender and the round trip ban

    /// @notice The reviewer's dust grief. The round trip ban is keyed on the vault's caller, and
    ///         for every user of the router that is the router: one wei deposited through it per
    ///         block kept everybody else's withdrawal out, for as long as the attacker liked. The
    ///         ban now arms at T1 put in during the block. Dust does not arm it.
    function test_M4A_OneWeiThroughTheRouterPerBlock_NoLongerBlocksItsUsers() public {
        vm.prank(alice);
        router.deposit{value: 10 ether}();
        _nextBlock();

        for (uint256 i = 0; i < 25; ++i) {
            vm.prank(attacker);
            router.deposit{value: 1}();
            vm.prank(alice);
            router.withdraw(0.4 ether);
            _nextBlock();
        }
        assertEq(router.depositOf(alice), 0, "five minutes on, Alice has all of it out");
    }

    /// @notice DOCUMENTED, what is left of it: to keep the router's users out of a block an
    ///         attacker has to put T1 of real capital through the router in that block, every
    ///         block. (With the attestation threshold "off" at type(uint128).max the ban can
    ///         never arm at all.)
    function test_M4A_Documented_BlockingARouterTakesT1OfCapitalInThatBlock() public {
        vm.prank(alice);
        router.deposit{value: 10 ether}();
        _nextBlock();

        vm.prank(attacker);
        router.deposit{value: T1 - 1}();
        vm.prank(alice);
        router.withdraw(0.4 ether); // one wei short: not armed
        vm.prank(attacker);
        router.deposit{value: 1}(); // T1 in this block now
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, address(router)));
        vm.prank(alice);
        router.withdraw(0.4 ether);

        // A block the attacker skips.
        _nextBlock();
        vm.prank(alice);
        router.withdraw(0.4 ether);
    }

    // ------------------------------------------------------------------ M4 B: a shared sender and attestations

    /// @notice The reviewer's stolen attestation. An attestation for a router call named the
    ///         router and the amount, nothing of the user: whoever read it from the mempool spent
    ///         it on a withdrawal of their own, and the user it was issued for was left with a
    ///         burned nonce. The router now appends the user's address to the call data of its
    ///         vault call, so what the screener signs is one user's call.
    function test_M4B_AnAttestationForOneRouterUser_IsNotSpentByAnother() public {
        vm.prank(alice);
        router.deposit{value: 10 ether}();
        vm.prank(attacker);
        router.deposit{value: 10 ether}();
        // The attacker's own contract is a user of the router as well.
        Multicaller batch = new Multicaller();
        vm.deal(address(batch), 10 ether);
        Multicaller.Call[] memory calls = new Multicaller.Call[](1);
        calls[0] = Multicaller.Call(address(router), 10 ether, abi.encodeCall(DemoRouter.deposit, ()));
        batch.run(calls);
        _nextBlock();

        // The screener checked ALICE and signed the router's call for her.
        bytes memory data = router.withdrawCallData(alice, 10 ether);
        assertEq(data, bytes.concat(_withdrawData(10 ether), abi.encode(alice)));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), address(router), data, 0);

        // The attacker was never screened and has no attestation of its own.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, address(router), WITHDRAW));
        vm.prank(attacker);
        router.withdraw(10 ether);

        // It copies Alice's from her pending transaction. The router builds the vault call from
        // the attacker's own address, and that is not the call the attestation covers.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, address(router), WITHDRAW));
        vm.prank(attacker);
        router.withdrawAttested(10 ether, att, signature);
        // Staging it by hand and then calling the router's plain `withdraw` in the same
        // transaction does not help either.
        calls = new Multicaller.Call[](2);
        calls[0] = Multicaller.Call(address(vault), 0, abi.encodeCall(IBreachZeroGuard.stageAttestation, (att, signature)));
        calls[1] = Multicaller.Call(address(router), 0, abi.encodeCall(DemoRouter.withdraw, (10 ether)));
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, address(router), WITHDRAW));
        batch.run(calls);
        assertFalse(vault.nonceUsed(att.nonce), "nothing was burned");
        assertEq(router.depositOf(attacker), 10 ether);
        assertEq(router.depositOf(address(batch)), 10 ether);

        // Alice's own transaction goes through.
        uint256 before = alice.balance;
        vm.prank(alice);
        router.withdrawAttested(10 ether, att, signature);
        assertEq(alice.balance - before, 10 ether - _fee(10 ether));
        assertTrue(vault.nonceUsed(att.nonce));
        assertEq(router.depositOf(alice), 0);
    }

    /// @notice The vault itself runs the same `withdraw` whatever follows the argument: the
    ///         appended address only changes what an attestation has to cover.
    function test_M4B_TheAppendedUser_ChangesTheHashAndNothingElse() public {
        vm.prank(alice);
        router.deposit{value: 10 ether}();
        _nextBlock();
        uint256 before = alice.balance;
        vm.prank(alice);
        router.withdraw(2 ether); // below T1: no attestation, and the vault ignores the extra word
        assertEq(alice.balance - before, 2 ether - _fee(2 ether));
        assertEq(vault.balanceOf(address(router)), 8 ether);

        // An attestation for the bare call, as it was issued before, covers no router call now.
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), address(router), _withdrawData(6 ether), 0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, address(router), WITHDRAW));
        vm.prank(alice);
        router.withdrawAttested(6 ether, att, signature);
    }

    // ------------------------------------------------------------------ L1: a shared transaction

    function _account(uint256 deposit) private returns (CallbackAccount account) {
        account = new CallbackAccount();
        vm.deal(address(account), deposit);
        account.call(address(vault), deposit, abi.encodeCall(VaultCore.deposit, ()));
    }

    function _op(CallbackAccount account, bytes memory vaultCall) private view returns (Multicaller.Call memory) {
        return Multicaller.Call(address(account), 0, abi.encodeCall(CallbackAccount.call, (address(vault), 0, vaultCall)));
    }

    /// @notice DOCUMENTED BEHAVIOUR, unchanged. The outflow accumulator belongs to the
    ///         transaction, not to a sender. In a bundle (ERC-4337, a relayer, a batching keeper)
    ///         unrelated accounts push each other over the thresholds: two 4 ETH withdrawals by
    ///         two strangers need an attestation, and one 4.99 ETH withdrawal placed in front of
    ///         a properly attested 20.5 ETH one turns it into `HoldRequired`. That is the price
    ///         of counting an exit that was split over several senders as one, and the guard's
    ///         notes say so.
    function test_L1_Documented_UnrelatedAccountsInOneTransaction_ShareTheThresholds() public {
        CallbackAccount first = _account(10 ether);
        CallbackAccount second = _account(30 ether);
        Multicaller bundler = new Multicaller();
        _nextBlock();

        // Two users, 4 ETH each, in one bundle: the second is refused.
        Multicaller.Call[] memory ops = new Multicaller.Call[](2);
        ops[0] = _op(first, _withdrawData(4 ether));
        ops[1] = _op(second, _withdrawData(4 ether));
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, address(second), WITHDRAW));
        bundler.run(ops);

        // Either of them alone is fine.
        uint256 snap = vm.snapshotState();
        second.call(address(vault), 0, _withdrawData(4 ether));
        vm.revertToState(snap);

        // The second user holds a valid attestation for 20.5 ETH (between T1 = 5 and T2 = 25).
        bytes memory data = _withdrawData(20.5 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), address(second), data, 0);
        Multicaller.Call[] memory bundle = new Multicaller.Call[](3);
        bundle[0] = _op(first, _withdrawData(4.99 ether)); // the griefer's own op, under T1
        bundle[1] = Multicaller.Call(address(vault), 0, abi.encodeCall(IBreachZeroGuard.stageAttestation, (att, signature)));
        bundle[2] = _op(second, data);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldRequired.selector, 25.49 ether, uint256(T2)));
        bundler.run(bundle);

        // Alone, the attested withdrawal passes.
        Multicaller.Call[] memory alone = new Multicaller.Call[](2);
        alone[0] = bundle[1];
        alone[1] = bundle[2];
        bundler.run(alone);
        assertEq(vault.balanceOf(address(second)), 9.5 ether);
    }
}
