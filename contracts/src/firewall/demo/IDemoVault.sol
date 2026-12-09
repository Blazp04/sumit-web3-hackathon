// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IDemoVault
/// @notice The part of the demo vault that both twins (`OpenVault`, `GuardedVault`) share and that
///         the demo router and the attack contracts are written against.
interface IDemoVault {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
    function claimLoyaltyRebate() external returns (uint256 rebate);
    function setFeeRecipient(address next) external;
    function balanceOf(address member) external view returns (uint256);
    function totalDeposits() external view returns (uint256);
    function feeRecipient() external view returns (address);
}
