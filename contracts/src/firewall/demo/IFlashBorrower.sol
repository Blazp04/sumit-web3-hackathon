// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IFlashBorrower
/// @notice Callback of `FlashLender`. The loan arrives as the call's value; `amount + fee` has to
///         be back in the lender when the callback returns.
interface IFlashBorrower {
    function onFlashLoan(address initiator, uint256 amount, uint256 fee, bytes calldata data) external payable;
}
