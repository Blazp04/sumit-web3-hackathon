// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BreachZeroGuard} from "../BreachZeroGuard.sol";
import {DemoToken} from "./DemoToken.sol";
import {IPriceFeed} from "./IPriceFeed.sol";
import {LenderCore} from "./LenderCore.sol";
import {SpotPool} from "./SpotPool.sol";

/// @title GuardedLender
/// @notice CONTROLLED TEST FIXTURE. Do not deploy outside a local development chain.
/// @dev `LenderCore` behind `BreachZeroGuard`: the guarded twin of `OpenLender`. The spot-price
///      defect is still in the code; the lender still borrows at `POOL.spotPrice()`. What is
///      checked around it:
///
///      before a call that prices a debt (`borrow`, and `withdrawCollateral` by an account that
///      owes something)
///      - the price feed was updated at most `MAX_FEED_AGE` seconds ago (`OracleStale`);
///      - the pool's spot price is within `MAX_DEVIATION_BPS` of the feed (`OracleDeviation`).
///      Both run before the body, so a manipulated price is refused before it is used.
///
///      after every guarded call
///      - `liquidity`   the ETH here plus the ETH lent out covers what suppliers are owed,
///                      pending holds included;
///      - `solvency`    after a call that prices a debt, the caller's debt is covered by its
///                      collateral valued at the FEED price.
///
///      The oracle is only consulted where a price decides something. A stale feed or a pool
///      that somebody holds away from the feed must never stop anyone from repaying, from taking
///      their supply back, or from taking back collateral that secures no debt.
///
///      The guard adds `requestWithdraw` to the surface: the hold path for a supplier's exit. A
///      hold does not reserve liquidity here: if the ETH is lent out when the hold comes due it
///      cannot be paid until a borrower repays, and the supplier can take it back
///      (`cancelOwnHold`) and ask for what is there.
contract GuardedLender is LenderCore, BreachZeroGuard {
    bytes32 public constant INV_LIQUIDITY = "liquidity";
    bytes32 public constant INV_SOLVENCY = "solvency";

    IPriceFeed public immutable FEED;
    /// @notice Oldest feed update the lender accepts, in seconds.
    uint256 public immutable MAX_FEED_AGE;
    /// @notice Largest accepted distance between the spot price and the feed, in basis points.
    uint256 public immutable MAX_DEVIATION_BPS;
    uint256 private immutable _FEED_UNIT;

    /// @notice A cancelled hold was credited back to the supplier.
    event WithdrawalReturned(address indexed supplier, uint256 amount);

    constructor(
        DemoToken collateral,
        SpotPool pool,
        IPriceFeed feed,
        uint256 maxFeedAge,
        uint256 maxDeviationBps,
        GuardRoles memory roles,
        GuardConfig memory config,
        uint32 configDelay_
    ) LenderCore(collateral, pool) {
        FEED = feed;
        MAX_FEED_AGE = maxFeedAge;
        MAX_DEVIATION_BPS = maxDeviationBps;
        _FEED_UNIT = 10 ** feed.decimals();
        _guardInit(roles, config, configDelay_);
    }

    modifier protect(bytes32 scope) override {
        (bool active, uint256 assetsBefore, bytes memory pre) = _guardBefore(scope);
        _;
        if (active) _guardAfter(false, assetsBefore, pre);
    }

    /// @notice Debits `amount` from the caller's supply and opens a hold for it. Nothing leaves
    ///         the lender here; `finalizeHold` pays it once the delay has passed.
    function requestWithdraw(uint256 amount) external guarded(SCOPE_SUPPLY) returns (uint256 id) {
        if (suppliedOf[msg.sender] < amount) revert InsufficientSupply();
        suppliedOf[msg.sender] -= amount;
        totalSupplied -= amount;
        id = _openHold(SCOPE_SUPPLY, msg.sender, amount);
    }

    /// @notice The feed price in wei of ETH per whole collateral token. Reverts when stale.
    function feedPrice() public view returns (uint256) {
        (, int256 answer,, uint256 updatedAt,) = FEED.latestRoundData();
        _requireFreshFeed(updatedAt, MAX_FEED_AGE);
        return answer > 0 ? (uint256(answer) * WAD) / _FEED_UNIT : 0;
    }

    /// @inheritdoc BreachZeroGuard
    function guardScopes() public pure override returns (bytes32[] memory scopes) {
        scopes = new bytes32[](2);
        scopes[0] = SCOPE_BORROW;
        scopes[1] = SCOPE_SUPPLY;
    }

    function _onHoldReleased(address account, uint256 amount) internal override {
        emit SupplyWithdrawn(account, amount);
        _send(account, amount);
    }

    function _onHoldCancelled(address account, uint256 amount) internal override {
        suppliedOf[account] += amount;
        totalSupplied += amount;
        emit WithdrawalReturned(account, amount);
    }

    /// @dev Nothing to carry over to the invariants; the hook is used for the checks that have to
    ///      pass BEFORE the body prices anything.
    function _guardSnapshot() internal view override returns (bytes memory) {
        // `borrow` creates the debt in its body, so it is checked whatever the caller owes now.
        if (msg.sig == this.borrow.selector || _pricesDebt()) {
            _requireWithinDeviation(POOL.spotPrice(), feedPrice(), MAX_DEVIATION_BPS);
        }
        return "";
    }

    function _guardInvariants(bytes memory) internal view override {
        if (address(this).balance + totalDebt < totalSupplied + pendingHoldTotal()) {
            revert InvariantViolated(INV_LIQUIDITY);
        }
        if (_pricesDebt() && debtOf[msg.sender] > _limitAt(msg.sender, feedPrice())) {
            revert InvariantViolated(INV_SOLVENCY);
        }
    }

    /// @dev Whether this call depends on the price of the caller's collateral: a borrow or a
    ///      collateral withdrawal by an account that has debt. Without debt there is nothing the
    ///      price could decide, and the feed is not read.
    function _pricesDebt() private view returns (bool) {
        return (msg.sig == this.borrow.selector || msg.sig == this.withdrawCollateral.selector)
            && debtOf[msg.sender] != 0;
    }
}
