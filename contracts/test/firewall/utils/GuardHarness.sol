// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BreachZeroGuard} from "../../../src/firewall/BreachZeroGuard.sol";
import {DemoToken} from "../../../src/firewall/demo/DemoToken.sol";

/// @notice Test helper: the smallest contract that inherits the guard, with the internal API
///         exposed and switches for the misbehaviour the guard has to catch.
/// @dev It is initialized by a separate call, so the uninitialized state and a second
///      initialization can be tested.
contract GuardHarness is BreachZeroGuard {
    bytes32 public constant SCOPE = "harness";
    bytes32 public constant OTHER_SCOPE = "other";
    bytes32 public constant INV_SWITCH = "switch";

    /// @dev Extra wei the release hook pays on top of the hold, to trip the payout bound.
    uint256 public overpay;
    bool public brokenInvariant;
    /// @dev When set, the guarded asset is this contract's balance of the token, not its ETH.
    DemoToken public assetToken;
    mapping(address => uint256) public credited;

    constructor() payable {}

    function init(GuardRoles memory roles, GuardConfig memory config, uint32 configDelay_) external {
        _guardInit(roles, config, configDelay_);
    }

    function setAssetToken(DemoToken token) external {
        assetToken = token;
    }

    function setOverpay(uint256 amount) external {
        overpay = amount;
    }

    function setBrokenInvariant(bool broken) external {
        brokenInvariant = broken;
    }

    // ------------------------------------------------------------------ guarded entry points

    function pay(address to, uint256 amount) external guarded(SCOPE) {
        _send(to, amount);
    }

    function take() external payable guarded(SCOPE) {}

    /// @dev Sends `amount` of the asset token. Payable on purpose: the test sends ETH along to
    ///      show that it does not change what the guard measures.
    function payToken(address to, uint256 amount) external payable guarded(SCOPE) {
        assetToken.transfer(to, amount);
    }

    function takeToken(uint256 amount) external guarded(SCOPE) {
        assetToken.transferFrom(msg.sender, address(this), amount);
    }

    /// @dev Takes `msg.value` and sends `refund` of it back in the same call.
    function takeAndRefund(uint256 refund) external payable guarded(SCOPE) {
        _send(msg.sender, refund);
    }

    function touchOther() external guarded(OTHER_SCOPE) {}

    function admin() external payable guardedPrivileged(SCOPE) {}

    function adminPay(address to, uint256 amount) external guardedPrivileged(SCOPE) {
        _send(to, amount);
    }

    /// @dev A guarded function that calls another guarded function of the same contract.
    function nested() external guarded(SCOPE) {
        this.touchOther();
    }

    function hold(uint256 amount) external guarded(SCOPE) returns (uint256) {
        return _openHold(SCOPE, msg.sender, amount);
    }

    function holdFor(bytes32 scope, address account, uint256 amount) external returns (uint256) {
        return _openHold(scope, account, amount);
    }

    // ------------------------------------------------------------------ helpers under test

    function requireFreshFeed(uint256 updatedAt, uint256 maxAge) external view {
        _requireFreshFeed(updatedAt, maxAge);
    }

    function requireWithinDeviation(uint256 spot, uint256 feed, uint256 maxDeviationBps) external pure {
        _requireWithinDeviation(spot, feed, maxDeviationBps);
    }

    // ------------------------------------------------------------------ hooks

    function guardScopes() public pure override returns (bytes32[] memory scopes) {
        scopes = new bytes32[](2);
        scopes[0] = SCOPE;
        scopes[1] = OTHER_SCOPE;
    }

    function _onHoldReleased(address account, uint256 amount) internal override {
        _send(account, amount + overpay);
    }

    function _onHoldCancelled(address account, uint256 amount) internal override {
        credited[account] += amount;
    }

    function _guardAssets() internal view override returns (uint256) {
        return address(assetToken) == address(0) ? address(this).balance : assetToken.balanceOf(address(this));
    }

    function _guardAssetIsNative() internal view override returns (bool) {
        return address(assetToken) == address(0);
    }

    function _guardInvariants(bytes memory) internal view override {
        if (brokenInvariant) revert InvariantViolated(INV_SWITCH);
    }

    function _send(address to, uint256 amount) private {
        (bool ok, bytes memory reason) = to.call{value: amount}("");
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(reason, 0x20), mload(reason))
            }
        }
    }
}
