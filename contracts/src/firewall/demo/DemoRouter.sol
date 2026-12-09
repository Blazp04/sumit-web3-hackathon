// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../IBreachZeroGuard.sol";
import {IDemoVault} from "./IDemoVault.sol";

/// @title DemoRouter
/// @notice DEMO CONTRACT. A small integrator that deposits into and withdraws from a demo vault
///         on behalf of its users. It is the vault's `msg.sender`, the way an aggregator, a smart
///         account or a zap contract would be.
/// @dev It shows two things about a guarded vault: a call routed through another contract still
///      passes below the attestation threshold, and at or above it a contract can stage an
///      attestation issued for ITSELF (`account` is the router, not the user) and then call.
///
///      The pattern for a contract that calls for many users. To the vault every user of this
///      router is the same account, so an attestation for "the router withdraws 10 ETH" would
///      serve whichever user gets it into a transaction first. The router therefore makes the
///      call data of its vault call specific to the user: it appends the user's address,
///
///          abi.encodeCall(IDemoVault.withdraw, (amount)) followed by abi.encode(user)
///
///      (Solidity ignores call data beyond the declared arguments, so the vault runs the same
///      `withdraw`). An attestation covers the hash of the whole call data, so one that was
///      issued for Alice's withdrawal does not match the call the router makes for anyone else.
///      `withdrawCallData` returns the exact bytes; the screener signs their hash.
///
///      What stays shared. The vault's round trip ban and inflow credit are the router's, not
///      the user's: a user who puts the attestation threshold or more through the router in a
///      block keeps every other user's withdrawal out of that block, and one user's deposit of
///      this window can cover another user's withdrawal against the vault's caps.
contract DemoRouter {
    IDemoVault public immutable VAULT;

    /// @notice What each user has in the vault through this router.
    mapping(address => uint256) public depositOf;

    event RoutedDeposit(address indexed user, uint256 amount);
    event RoutedWithdrawal(address indexed user, uint256 amount, uint256 paidOut);

    error ZeroAmount();
    error InsufficientDeposit();
    error OnlyVault();
    error TransferFailed();

    constructor(IDemoVault vault) {
        VAULT = vault;
    }

    function deposit() external payable {
        if (msg.value == 0) revert ZeroAmount();
        depositOf[msg.sender] += msg.value;
        emit RoutedDeposit(msg.sender, msg.value);
        VAULT.deposit{value: msg.value}();
    }

    /// @notice Withdraws `amount` of the caller's routed deposit and passes on what the vault paid.
    function withdraw(uint256 amount) external {
        _withdraw(amount);
    }

    /// @notice As `withdraw`, after staging an attestation on a guarded vault. The attestation
    ///         has to be issued for this router as `account`, with no value, and for the call
    ///         data `withdrawCallData(msg.sender, amount)`: the router builds that call from the
    ///         caller's own address, so an attestation issued for another user does not apply.
    function withdrawAttested(uint256 amount, IBreachZeroGuard.Attestation calldata att, bytes calldata signatures)
        external
    {
        IBreachZeroGuard(address(VAULT)).stageAttestation(att, signatures);
        _withdraw(amount);
    }

    /// @notice The call data of the vault call this router makes when `user` withdraws `amount`:
    ///         what an attestation for that withdrawal has to cover.
    function withdrawCallData(address user, uint256 amount) public pure returns (bytes memory) {
        return bytes.concat(abi.encodeCall(IDemoVault.withdraw, (amount)), abi.encode(user));
    }

    receive() external payable {
        if (msg.sender != address(VAULT)) revert OnlyVault();
    }

    function _withdraw(uint256 amount) private {
        if (amount == 0) revert ZeroAmount();
        if (depositOf[msg.sender] < amount) revert InsufficientDeposit();
        depositOf[msg.sender] -= amount;
        uint256 balanceBefore = address(this).balance;
        (bool ok, bytes memory reason) = address(VAULT).call(withdrawCallData(msg.sender, amount));
        if (!ok) {
            // The vault's own error (a guard revert, for instance) reaches the user unchanged.
            assembly ("memory-safe") {
                revert(add(reason, 0x20), mload(reason))
            }
        }
        uint256 paidOut = address(this).balance - balanceBefore;
        emit RoutedWithdrawal(msg.sender, amount, paidOut);
        (ok,) = msg.sender.call{value: paidOut}("");
        if (!ok) revert TransferFailed();
    }
}
