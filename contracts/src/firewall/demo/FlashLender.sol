// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IFlashBorrower} from "./IFlashBorrower.sol";

/// @title FlashLender
/// @notice DEMO CONTRACT. Lends ETH for the length of one call, for a 0.05% fee.
/// @dev Whatever ETH is sent to it is lendable; nothing can be taken out except by a loan that is
///      repaid in the same call. The `FlashLoan` event has the shape of Balancer's, which is the
///      one the BreachZero monitor recognises; `token` is the zero address for ETH.
contract FlashLender {
    uint256 public constant FLASH_FEE_BPS = 5;
    uint256 internal constant BPS = 10_000;
    /// @notice The `token` reported for a loan of ETH.
    address public constant NATIVE_TOKEN = address(0);

    event FlashLoan(address indexed recipient, address indexed token, uint256 amount, uint256 feeAmount);

    error InsufficientLiquidity(uint256 requested, uint256 available);
    error NotRepaid(uint256 balance, uint256 required);

    receive() external payable {}

    function flashFee(uint256 amount) public pure returns (uint256) {
        return (amount * FLASH_FEE_BPS) / BPS;
    }

    /// @notice Sends `amount` ETH to the caller's `onFlashLoan` and expects it back with the fee.
    function flashLoan(uint256 amount, bytes calldata data) external {
        uint256 balanceBefore = address(this).balance;
        if (amount > balanceBefore) revert InsufficientLiquidity(amount, balanceBefore);
        uint256 fee = flashFee(amount);
        emit FlashLoan(msg.sender, NATIVE_TOKEN, amount, fee);
        IFlashBorrower(msg.sender).onFlashLoan{value: amount}(msg.sender, amount, fee, data);
        if (address(this).balance < balanceBefore + fee) revert NotRepaid(address(this).balance, balanceBefore + fee);
    }
}
