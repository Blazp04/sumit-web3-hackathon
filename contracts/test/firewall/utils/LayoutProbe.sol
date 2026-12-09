// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BreachZeroGuard} from "../../../src/firewall/BreachZeroGuard.sol";

/// @notice Test helper: state the host contract declares BEFORE it inherits the guard.
abstract contract LayoutBefore {
    uint256 public slot0 = 0xA11CE;
    address public slot1 = address(0xB0B);
    mapping(address => uint256) public slot2;
    uint256 transient transientBefore;
}

/// @notice Test helper: a host with ordinary and transient state on both sides of the guard in
///         its inheritance list, to show that the guard's storage does not touch either.
contract LayoutProbe is LayoutBefore, BreachZeroGuard {
    bytes32 public constant SCOPE = "probe";

    bytes32 public slot3 = keccak256("after the guard");
    uint128 public slot4a = 4;
    uint128 public slot4b = 5;
    uint256 transient transientAfter;

    constructor(GuardRoles memory roles, GuardConfig memory config, uint32 configDelay_) payable {
        _guardInit(roles, config, configDelay_);
    }

    function pay(address to, uint256 amount) external guarded(SCOPE) {
        (bool ok,) = to.call{value: amount}("");
        require(ok);
    }

    function take() external payable guarded(SCOPE) {
        slot2[msg.sender] += msg.value;
    }

    function hold(uint256 amount) external guarded(SCOPE) returns (uint256) {
        return _openHold(SCOPE, msg.sender, amount);
    }

    /// @dev Sets the host's transient variables, runs guarded calls (which take the lock, record
    ///      the last seen balance and accumulate outflow in the guard's transient slots) and
    ///      returns what the host's transient variables hold afterwards.
    function transientRoundTrip(address to, uint256 amount) external returns (uint256 before_, uint256 after_) {
        transientBefore = 0x1111;
        transientAfter = 0x2222;
        this.pay(to, amount);
        this.pay(to, amount);
        return (transientBefore, transientAfter);
    }

    function guardScopes() public pure override returns (bytes32[] memory scopes) {
        scopes = new bytes32[](1);
        scopes[0] = SCOPE;
    }

    function _onHoldReleased(address account, uint256 amount) internal override {
        (bool ok,) = account.call{value: amount}("");
        require(ok);
    }

    function _onHoldCancelled(address account, uint256 amount) internal override {
        slot2[account] += amount;
    }
}
