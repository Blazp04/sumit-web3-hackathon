// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BreachZeroGuard} from "../BreachZeroGuard.sol";
import {VaultCore} from "./VaultCore.sol";

/// @title GuardedVault
/// @notice CONTROLLED TEST FIXTURE. Do not deploy outside a local development chain.
/// @dev `VaultCore` behind `BreachZeroGuard`: the guarded twin of `OpenVault`. The three defects
///      of `VaultCore` are all still in the code. The demo shows which exploit attempts the guard
///      turns into a named revert while the vulnerable business logic stays byte for byte the
///      same. That is a statement about those attempts, not about the contract as a whole.
///
///      What is checked here, on top of the guard's own limits:
///
///      - `solvency`    the ETH balance covers `totalDeposits` plus every pending hold;
///      - `admin-auth`  `owner` and `feeRecipient` only change in a call made by the address that
///                      was the owner before the call.
///
///      The guard adds one thing to the vault's surface: `requestWithdraw`, the hold path for an
///      exit that is too large to go out directly or that has no attestation.
contract GuardedVault is VaultCore, BreachZeroGuard {
    bytes32 public constant INV_SOLVENCY = "solvency";
    bytes32 public constant INV_ADMIN_AUTH = "admin-auth";

    /// @notice A cancelled hold was credited back to the member's deposit.
    event WithdrawalReturned(address indexed member, uint256 amount);

    constructor(address feeRecipient_, GuardRoles memory roles, GuardConfig memory config, uint32 configDelay_)
        VaultCore(feeRecipient_)
    {
        _guardInit(roles, config, configDelay_);
    }

    // A modifier cannot apply another modifier, so the two overrides repeat the three lines of
    // `guarded` and `guardedPrivileged`.

    modifier protect(bytes32 scope) override {
        (bool active, uint256 assetsBefore, bytes memory pre) = _guardBefore(scope);
        _;
        if (active) _guardAfter(false, assetsBefore, pre);
    }

    modifier protectPrivileged(bytes32 scope) override {
        (bool active, uint256 assetsBefore, bytes memory pre) = _guardBefore(scope);
        _;
        if (active) _guardAfter(true, assetsBefore, pre);
    }

    /// @notice Debits `amount` from the caller's deposit and opens a hold for it. Nothing leaves
    ///         the vault here. The hold is paid by `finalizeHold` once its delay has passed, or
    ///         earlier if a verdict approves it; a cancelled hold is credited back.
    function requestWithdraw(uint256 amount) external guarded(SCOPE_WITHDRAW) returns (uint256 id) {
        if (balanceOf[msg.sender] < amount) revert InsufficientBalance();
        balanceOf[msg.sender] -= amount;
        totalDeposits -= amount;
        id = _openHold(SCOPE_WITHDRAW, msg.sender, amount);
    }

    /// @inheritdoc BreachZeroGuard
    function guardScopes() public pure override returns (bytes32[] memory scopes) {
        scopes = new bytes32[](3);
        scopes[0] = SCOPE_WITHDRAW;
        scopes[1] = SCOPE_DEPOSIT;
        scopes[2] = SCOPE_ADMIN;
    }

    /// @dev A released hold is an ordinary withdrawal that waited: same fee, at the rate in force
    ///      when it is paid.
    function _onHoldReleased(address account, uint256 amount) internal override {
        uint256 fee = (amount * feeBps) / BPS;
        emit Withdrawn(account, amount, fee);
        _send(feeRecipient, fee);
        _send(account, amount - fee);
    }

    function _onHoldCancelled(address account, uint256 amount) internal override {
        balanceOf[account] += amount;
        totalDeposits += amount;
        emit WithdrawalReturned(account, amount);
    }

    function _guardSnapshot() internal view override returns (bytes memory) {
        return abi.encode(owner, feeRecipient);
    }

    function _guardInvariants(bytes memory pre) internal view override {
        (address ownerBefore, address feeRecipientBefore) = abi.decode(pre, (address, address));
        if ((owner != ownerBefore || feeRecipient != feeRecipientBefore) && msg.sender != ownerBefore) {
            revert InvariantViolated(INV_ADMIN_AUTH);
        }
        uint256 liabilities = totalDeposits;
        uint256 owed;
        unchecked {
            owed = liabilities + pendingHoldTotal();
        }
        // `owed < liabilities` is a wrapped sum: liabilities no balance could cover.
        if (owed < liabilities || address(this).balance < owed) revert InvariantViolated(INV_SOLVENCY);
    }
}
