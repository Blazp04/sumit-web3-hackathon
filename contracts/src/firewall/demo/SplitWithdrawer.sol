// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IDemoVault} from "./IDemoVault.sol";

/// @title SplitWithdrawer
/// @notice ATTACK CONTRACT FOR THE DEMO. Splits one large withdrawal into many small calls inside
///         a single transaction, the obvious way around a per-call value threshold.
/// @dev Works against either twin through `IDemoVault`. On the open twin it is merely a slow way
///      to withdraw. On the guarded twin the calls add up in the guard's per-transaction
///      accumulator, so the call that crosses the threshold needs an attestation like one large
///      withdrawal would.
contract SplitWithdrawer {
    IDemoVault public immutable VAULT;
    address public immutable OWNER;

    error NotOwner();
    error TransferFailed();

    constructor(IDemoVault vault) {
        VAULT = vault;
        OWNER = msg.sender;
    }

    /// @notice Step 1: become a member with `msg.value`.
    function prime() external payable {
        VAULT.deposit{value: msg.value}();
    }

    /// @notice Step 2: withdraw `chunk`, `count` times, in one transaction.
    function run(uint256 chunk, uint256 count) external {
        if (msg.sender != OWNER) revert NotOwner();
        for (uint256 i = 0; i < count; ++i) {
            VAULT.withdraw(chunk);
        }
    }

    receive() external payable {}

    function sweep() external {
        if (msg.sender != OWNER) revert NotOwner();
        (bool ok,) = OWNER.call{value: address(this).balance}("");
        if (!ok) revert TransferFailed();
    }
}
