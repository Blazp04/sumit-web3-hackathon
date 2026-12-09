// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {DemoToken} from "../../src/firewall/demo/DemoToken.sol";
import {FlashLender} from "../../src/firewall/demo/FlashLender.sol";
import {GuardedLender} from "../../src/firewall/demo/GuardedLender.sol";
import {IDemoLender} from "../../src/firewall/demo/IDemoLender.sol";
import {IFlashBorrower} from "../../src/firewall/demo/IFlashBorrower.sol";
import {IPriceFeed} from "../../src/firewall/demo/IPriceFeed.sol";
import {LenderCore} from "../../src/firewall/demo/LenderCore.sol";
import {MockPriceFeed} from "../../src/firewall/demo/MockPriceFeed.sol";
import {OpenLender} from "../../src/firewall/demo/OpenLender.sol";
import {PriceManipulationAttacker} from "../../src/firewall/demo/PriceManipulationAttacker.sol";
import {SpotPool} from "../../src/firewall/demo/SpotPool.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {GuardHarness} from "./utils/GuardHarness.sol";

/// @notice The lender twins: a flash-loan price manipulation that profits on `OpenLender` and is
///         refused on `GuardedLender`, and the oracle checks behind that.
/// @dev Market: 100 ETH against 100,000 demo tokens in the pool, so one token is 0.001 ETH; the
///      mock feed says the same. Each lender holds 100 ETH of supply. Half of the collateral
///      value can be borrowed.
contract LenderScenariosTest is FirewallFixture {
    uint256 internal constant POOL_ETH = 100 ether;
    uint256 internal constant POOL_TOKENS = 100_000 ether;
    uint256 internal constant FAIR_PRICE = 0.001 ether;
    uint256 internal constant SUPPLY = 100 ether;
    uint256 internal constant FLASH_LIQUIDITY = 1_000 ether;
    uint256 internal constant FLASH_AMOUNT = 900 ether;
    uint256 internal constant ATTACKER_TOKENS = 1_000 ether; // worth 1 ETH at the fair price
    uint256 internal constant MAX_FEED_AGE = 3_600;
    uint256 internal constant MAX_DEVIATION_BPS = 500;

    bytes32 internal constant SCOPE_BORROW = "borrowing";
    bytes32 internal constant SCOPE_SUPPLY = "supply";

    DemoToken internal token;
    SpotPool internal pool;
    MockPriceFeed internal feed;
    FlashLender internal flash;
    OpenLender internal openLender;
    GuardedLender internal lender;

    function setUp() public override {
        super.setUp();
        token = new DemoToken();
        pool = new SpotPool(token);
        feed = new MockPriceFeed(18, int256(FAIR_PRICE));
        flash = new FlashLender();

        token.mint(whale, 1_000_000 ether);
        vm.startPrank(whale);
        token.approve(address(pool), type(uint256).max);
        pool.addLiquidity{value: POOL_ETH}(POOL_TOKENS);
        (bool ok,) = address(flash).call{value: FLASH_LIQUIDITY}("");
        assertTrue(ok);
        vm.stopPrank();

        vm.startPrank(governance);
        openLender = new OpenLender(token, pool);
        lender = _guardedLender(MAX_DEVIATION_BPS);
        vm.stopPrank();

        vm.startPrank(whale);
        openLender.supply{value: SUPPLY}();
        lender.supply{value: SUPPLY}();
        vm.stopPrank();
        // The supply opened the guarded lender's first window on an empty contract; the tests
        // run in the next one, which opens on the 100 ETH. The mock feed is stamped again so
        // that it is fresh there.
        _nextWindow();
        feed.setAnswer(int256(FAIR_PRICE));
    }

    function _guardedLender(uint256 maxDeviationBps) private returns (GuardedLender) {
        return new GuardedLender(
            token, pool, IPriceFeed(address(feed)), MAX_FEED_AGE, maxDeviationBps, _roles(), _config(), CONFIG_DELAY
        );
    }

    function _attackerFor(address target) private returns (PriceManipulationAttacker thief) {
        vm.prank(attacker);
        thief = new PriceManipulationAttacker(IDemoLender(target), pool, flash);
        token.mint(address(thief), ATTACKER_TOKENS);
    }

    /// @dev `borrower` posts `collateral` tokens on `target`.
    function _post(LenderCore target, address borrower, uint256 collateral) private {
        token.mint(borrower, collateral);
        vm.startPrank(borrower);
        token.approve(address(target), collateral);
        target.postCollateral(collateral);
        vm.stopPrank();
    }

    /// @dev The pool's spot price after somebody swapped `ethIn` for tokens.
    function _spotAfterBuying(uint256 ethIn) private view returns (uint256) {
        uint256 out = pool.quote(ethIn, pool.reserveEth(), pool.reserveToken());
        return ((pool.reserveEth() + ethIn) * 1 ether) / (pool.reserveToken() - out);
    }

    // ------------------------------------------------------------------ the market itself

    function test_Setup_PricesAgree() public view {
        assertEq(pool.spotPrice(), FAIR_PRICE);
        assertEq(lender.feedPrice(), FAIR_PRICE);
        assertEq(openLender.collateralPrice(), FAIR_PRICE);
        assertEq(lender.collateralPrice(), FAIR_PRICE, "the guarded twin still prices at spot");
        bytes32[] memory scopes = lender.guardScopes();
        assertEq(scopes.length, 2);
        assertEq(scopes[0], SCOPE_BORROW);
        assertEq(scopes[1], SCOPE_SUPPLY);
        assertEq(lender.INV_LIQUIDITY(), bytes32("liquidity"));
        assertEq(lender.INV_SOLVENCY(), bytes32("solvency"));
    }

    function test_Pool_ALargeSwapMovesTheSpotPrice() public {
        uint256 expected = _spotAfterBuying(FLASH_AMOUNT);
        vm.prank(whale);
        pool.swapEthForToken{value: FLASH_AMOUNT}(0);
        assertEq(pool.spotPrice(), expected);
        assertGt(pool.spotPrice(), 99 * FAIR_PRICE, "about a hundred times the fair price");
    }

    function test_FlashLender_HasToBeRepaidWithTheFee() public {
        vm.expectRevert(
            abi.encodeWithSelector(FlashLender.InsufficientLiquidity.selector, FLASH_LIQUIDITY + 1, FLASH_LIQUIDITY)
        );
        flash.flashLoan(FLASH_LIQUIDITY + 1, "");

        NonRepayingBorrower deadbeat = new NonRepayingBorrower();
        vm.expectRevert(
            abi.encodeWithSelector(
                FlashLender.NotRepaid.selector, FLASH_LIQUIDITY - 100 ether, FLASH_LIQUIDITY + flash.flashFee(100 ether)
            )
        );
        deadbeat.borrow(flash, 100 ether);
    }

    // ------------------------------------------------------------------ the exploit pair

    function test_PriceManipulation_ProfitsOnTheOpenLender() public {
        PriceManipulationAttacker thief = _attackerFor(address(openLender));
        uint256 pumped = _spotAfterBuying(FLASH_AMOUNT);
        uint256 expectedLoan = (((ATTACKER_TOKENS * pumped) / 1 ether) * 5_000) / 10_000;
        uint256 flashFee = flash.flashFee(FLASH_AMOUNT);

        // The event the BreachZero monitor recognises a flash loan by.
        vm.expectEmit(true, true, true, true, address(flash));
        emit FlashLender.FlashLoan(address(thief), address(0), FLASH_AMOUNT, flashFee);
        vm.prank(attacker);
        thief.attack(FLASH_AMOUNT);

        uint256 borrowed = thief.lastBorrowed();
        assertEq(borrowed, expectedLoan);
        assertGt(borrowed, 49 ether, "about half the lender's ETH, against 1 ETH of collateral");
        assertEq(address(openLender).balance, SUPPLY - borrowed);
        assertEq(openLender.debtOf(address(thief)), borrowed);
        assertEq(address(flash).balance, FLASH_LIQUIDITY + flashFee, "the flash loan was repaid");

        // What the attacker keeps: the loan minus what the round trip through the pool and the
        // flash fee cost. It started with no ETH at all.
        uint256 profit = address(thief).balance;
        assertGt(profit, 48 ether);
        assertLt(profit, borrowed);

        // The price is back, and the position is hopeless: the collateral left behind covers
        // 0.5 ETH of a debt of about 50.
        assertApproxEqRel(pool.spotPrice(), FAIR_PRICE, 0.02e18);
        assertLt(openLender.borrowLimit(address(thief)), 0.6 ether);

        vm.prank(attacker);
        thief.sweep();
        assertEq(address(thief).balance, 0);
    }

    function test_PriceManipulation_OnTheGuardedLender_RevertsWithOracleDeviation() public {
        PriceManipulationAttacker thief = _attackerFor(address(lender));
        uint256 pumped = _spotAfterBuying(FLASH_AMOUNT);

        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.OracleDeviation.selector, pumped, FAIR_PRICE, MAX_DEVIATION_BPS)
        );
        vm.prank(attacker);
        thief.attack(FLASH_AMOUNT);

        assertEq(address(lender).balance, SUPPLY);
        assertEq(lender.debtOf(address(thief)), 0);
        assertEq(address(thief).balance, 0);
        assertEq(address(flash).balance, FLASH_LIQUIDITY);
        assertEq(pool.spotPrice(), FAIR_PRICE, "the whole transaction was undone");
    }

    /// @dev A manipulation kept just inside the deviation bound gets through the price check and
    ///      gains almost nothing for it: the loan is bounded by the bound.
    function test_PriceManipulation_InsideTheDeviationBound_GainsAtMostTheBound() public {
        _post(lender, attacker, ATTACKER_TOKENS);
        vm.prank(whale);
        pool.swapEthForToken{value: 2 ether}(0); // about +4%
        assertLt(pool.spotPrice(), (FAIR_PRICE * 105) / 100);
        _nextBlock();

        uint256 limit = lender.borrowLimit(attacker);
        // Borrowing to the spot limit leaves a position that is not covered at the feed price.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.InvariantViolated.selector, bytes32("solvency")));
        vm.prank(attacker);
        lender.borrow(limit);

        vm.prank(attacker);
        lender.borrow(0.5 ether); // exactly what the feed price covers
        assertEq(lender.debtOf(attacker), 0.5 ether);
    }

    /// @dev With the price check out of the way (a lender configured to tolerate any deviation),
    ///      the invariant valued at the feed price is what refuses the loan.
    function test_PriceManipulation_PastThePriceCheck_ViolatesFeedSolvency() public {
        vm.prank(governance);
        GuardedLender loose = _guardedLender(type(uint256).max);
        vm.prank(whale);
        loose.supply{value: SUPPLY}();
        _post(loose, attacker, ATTACKER_TOKENS);
        vm.prank(whale);
        pool.swapEthForToken{value: FLASH_AMOUNT}(0);
        _nextBlock();

        assertGt(loose.borrowLimit(attacker), 49 ether);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.InvariantViolated.selector, bytes32("solvency")));
        vm.prank(attacker);
        loose.borrow(4 ether);
    }

    // ------------------------------------------------------------------ oracle checks

    /// @dev A stale feed stops the calls that price a debt: a borrow, and a collateral withdrawal
    ///      by an account that owes something.
    function test_StaleFeed_BlocksBorrowing() public {
        _post(lender, bob, 10_000 ether);
        vm.prank(bob);
        lender.borrow(1 ether);
        _nextBlock();
        uint256 updatedAt = vm.getBlockTimestamp() - MAX_FEED_AGE - 1;
        feed.setUpdatedAt(updatedAt);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleStale.selector, updatedAt, MAX_FEED_AGE));
        vm.prank(bob);
        lender.borrow(1 ether);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleStale.selector, updatedAt, MAX_FEED_AGE));
        vm.prank(bob);
        lender.withdrawCollateral(1 ether);

        // A first borrow is checked too: the debt it creates is priced in the same call.
        _post(lender, alice, 10_000 ether);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleStale.selector, updatedAt, MAX_FEED_AGE));
        vm.prank(alice);
        lender.borrow(1 ether);

        // Exactly at the age limit the feed still counts.
        feed.setUpdatedAt(updatedAt + 1);
        vm.prank(bob);
        lender.borrow(1 ether);
    }

    /// @dev Collateral that secures no debt is not priced by anything: its owner takes it back
    ///      whatever the feed says and wherever the pool stands.
    function test_StaleFeed_DoesNotBlockDebtFreeCollateral() public {
        _post(lender, alice, 10_000 ether);
        feed.setUpdatedAt(1);
        vm.prank(whale);
        pool.swapEthForToken{value: FLASH_AMOUNT}(0);

        vm.prank(alice);
        lender.withdrawCollateral(10_000 ether);
        assertEq(lender.collateralOf(alice), 0);
        assertEq(token.balanceOf(alice), 10_000 ether);
    }

    /// @dev A stale or wrong price only stops the calls that take on risk. Repaying, adding
    ///      collateral and the suppliers' side do not read the price and are never blocked by it.
    function test_StaleFeed_DoesNotBlockRepayingOrSupplying() public {
        _post(lender, bob, 10_000 ether);
        vm.prank(bob);
        lender.borrow(2 ether);
        _nextBlock();

        feed.setUpdatedAt(1);
        vm.prank(whale);
        pool.swapEthForToken{value: FLASH_AMOUNT}(0);

        _post(lender, bob, 1 ether);
        vm.prank(bob);
        lender.repay{value: 2 ether}();
        vm.prank(alice);
        lender.supply{value: 1 ether}();
        vm.prank(whale);
        lender.withdraw(1 ether);
        assertEq(lender.debtOf(bob), 0);
    }

    function test_FeedReportingZeroOrNegative_BlocksBorrowing() public {
        _post(lender, bob, 10_000 ether);
        feed.setAnswer(0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleDeviation.selector, FAIR_PRICE, 0, MAX_DEVIATION_BPS));
        vm.prank(bob);
        lender.borrow(1 ether);

        feed.setAnswer(-5);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleDeviation.selector, FAIR_PRICE, 0, MAX_DEVIATION_BPS));
        vm.prank(bob);
        lender.borrow(1 ether);
    }

    function test_Helper_RequireFreshFeed() public {
        GuardHarness harness = new GuardHarness();
        uint256 nowTs = vm.getBlockTimestamp();
        harness.requireFreshFeed(nowTs, 0);
        harness.requireFreshFeed(nowTs - 60, 60);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleStale.selector, nowTs - 61, 60));
        harness.requireFreshFeed(nowTs - 61, 60);
        // never updated
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleStale.selector, 0, type(uint256).max));
        harness.requireFreshFeed(0, type(uint256).max);
        // from the future
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleStale.selector, nowTs + 1, 60));
        harness.requireFreshFeed(nowTs + 1, 60);
    }

    function test_Helper_RequireWithinDeviation() public {
        GuardHarness harness = new GuardHarness();
        harness.requireWithinDeviation(1_000, 1_000, 0);
        harness.requireWithinDeviation(1_050, 1_000, 500);
        harness.requireWithinDeviation(950, 1_000, 500);
        harness.requireWithinDeviation(3_000, 1_000, 20_000); // +200%
        // An "unlimited" bound and a huge distance do not overflow anything.
        harness.requireWithinDeviation(type(uint128).max, 1, type(uint256).max);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleDeviation.selector, 1_051, 1_000, 500));
        harness.requireWithinDeviation(1_051, 1_000, 500);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleDeviation.selector, 949, 1_000, 500));
        harness.requireWithinDeviation(949, 1_000, 500);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleDeviation.selector, 1_001, 1_000, 0));
        harness.requireWithinDeviation(1_001, 1_000, 0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleDeviation.selector, 3_001, 1_000, 20_000));
        harness.requireWithinDeviation(3_001, 1_000, 20_000);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleDeviation.selector, 5, 0, 10_000));
        harness.requireWithinDeviation(5, 0, 10_000);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleDeviation.selector, type(uint256).max, 1, 500));
        harness.requireWithinDeviation(type(uint256).max, 1, 500);
    }

    function testFuzz_Helper_RequireWithinDeviation_MatchesTheDefinition(uint128 spot, uint128 feedPrice, uint32 bps)
        public
    {
        GuardHarness harness = new GuardHarness();
        vm.assume(feedPrice != 0);
        uint256 diff = spot > feedPrice ? uint256(spot) - feedPrice : uint256(feedPrice) - spot;
        bool within = diff * 10_000 <= uint256(feedPrice) * bps;
        if (!within) {
            vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.OracleDeviation.selector, spot, feedPrice, bps));
        }
        harness.requireWithinDeviation(spot, feedPrice, bps);
    }

    // ------------------------------------------------------------------ legitimate traffic and invariants

    function test_Legit_SameSequenceOnBothTwins() public {
        LenderCore[2] memory twins = [LenderCore(address(openLender)), LenderCore(address(lender))];
        for (uint256 i = 0; i < 2; ++i) {
            LenderCore target = twins[i];
            uint256 ethBefore = bob.balance;
            _post(target, bob, 10_000 ether); // worth 10 ETH, so up to 5 ETH of debt
            assertEq(target.borrowLimit(bob), 5 ether);

            vm.expectEmit(true, true, true, true, address(target));
            emit LenderCore.Borrowed(bob, 3 ether, FAIR_PRICE);
            vm.prank(bob);
            target.borrow(3 ether);
            assertEq(bob.balance, ethBefore + 3 ether);

            vm.expectRevert(abi.encodeWithSelector(LenderCore.BorrowLimitExceeded.selector, 5 ether + 1, 5 ether));
            vm.prank(bob);
            target.borrow(2 ether + 1);

            _nextBlock();
            vm.prank(bob);
            target.repay{value: 3 ether}();
            vm.prank(bob);
            target.withdrawCollateral(10_000 ether);
            assertEq(token.balanceOf(bob), (i + 1) * 10_000 ether);
            assertEq(target.totalDebt(), 0);
            assertEq(address(target).balance, SUPPLY);

            _nextBlock();
            vm.prank(whale);
            target.withdraw(4 ether);
            assertEq(target.suppliedOf(whale), SUPPLY - 4 ether);
        }
    }

    function test_Guard_AttestationThresholdAppliesToBorrowing() public {
        _post(lender, bob, 100_000 ether); // worth 100 ETH
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, bob, LenderCore.borrow.selector)
        );
        vm.prank(bob);
        lender.borrow(6 ether);

        _attestedCall(address(lender), bob, abi.encodeCall(LenderCore.borrow, (6 ether)), 0);
        assertEq(lender.debtOf(bob), 6 ether);
    }

    /// @dev The ban arms at T1: who supplied that much in a block takes nothing out in that block.
    function test_Guard_RoundTripBanAppliesToSupply() public {
        vm.prank(alice);
        lender.supply{value: T1}();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, alice));
        vm.prank(alice);
        lender.withdraw(1 ether);
        _nextBlock();
        vm.prank(alice);
        lender.withdraw(1 ether);

        // A supply below T1 does not arm it.
        vm.prank(bob);
        lender.supply{value: 2 ether}();
        vm.prank(bob);
        lender.withdraw(1 ether);
    }

    /// @dev The accounting invariant: ETH here plus ETH lent out covers what suppliers are owed.
    ///      No function of the lender can break it, so the test takes ETH away behind its back.
    function test_Guard_LiquidityInvariant() public {
        vm.deal(address(lender), SUPPLY - 1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.InvariantViolated.selector, bytes32("liquidity")));
        vm.prank(alice);
        lender.supply{value: 1 ether}();
    }

    function test_Guard_SupplierHoldPath() public {
        vm.prank(whale);
        uint256 id = lender.requestWithdraw(60 ether);
        assertEq(lender.suppliedOf(whale), SUPPLY - 60 ether);
        assertEq(lender.pendingHoldTotal(), 60 ether);

        // The 60 ETH on their way out no longer count towards the caps: these are now measured on
        // the 40 ETH that stay (8 per transaction and 10 per block, both lifted to the 10 ETH
        // floor, and 20 per window). A borrow of 20 ETH in one go is over that.
        (IBreachZeroGuard.CapUsage memory perTx, IBreachZeroGuard.CapUsage memory perBlock, IBreachZeroGuard.CapUsage memory perWindow)
        = lender.capUsage();
        assertEq(perTx.cap, CAP_FLOOR);
        assertEq(perBlock.cap, CAP_FLOOR);
        assertEq(perWindow.cap, 20 ether);
        _post(lender, bob, 100_000 ether);
        bytes memory borrow20 = abi.encodeCall(LenderCore.borrow, (20 ether));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(lender), bob, borrow20, 0);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, 20 ether, CAP_FLOOR)
        );
        vm.prank(bob);
        lender.attestedCall(att, signature, borrow20);

        // Lending out of what is not promised to the hold works: 10 ETH now, 10 in the next block.
        _attestedCall(address(lender), bob, abi.encodeCall(LenderCore.borrow, (10 ether)), 0);
        _nextBlock();
        feed.setAnswer(int256(FAIR_PRICE));
        _attestedCall(address(lender), bob, abi.encodeCall(LenderCore.borrow, (10 ether)), 0);

        vm.warp(lender.getHold(id).releaseAt);
        vm.roll(vm.getBlockNumber() + 300);
        uint256 before = whale.balance;
        lender.finalizeHold(id);
        assertEq(whale.balance, before + 60 ether);
        assertEq(address(lender).balance, 20 ether);

        // A cancelled hold goes back to the supplier's balance.
        vm.prank(whale);
        id = lender.requestWithdraw(5 ether);
        bytes32 holdDigest = lender.holdDigest(id);
        vm.expectEmit(true, true, true, true, address(lender));
        emit GuardedLender.WithdrawalReturned(whale, 5 ether);
        vm.prank(verdictSigner);
        lender.cancelHold(id, "x", holdDigest);
        assertEq(lender.suppliedOf(whale), SUPPLY - 60 ether);
    }
}

/// @notice Test helper: takes a flash loan and keeps it.
contract NonRepayingBorrower is IFlashBorrower {
    function borrow(FlashLender lender, uint256 amount) external {
        lender.flashLoan(amount, "");
    }

    function onFlashLoan(address, uint256, uint256, bytes calldata) external payable {}
}
