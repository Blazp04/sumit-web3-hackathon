// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IDemoLender
/// @notice The part of the demo lender that both twins (`OpenLender`, `GuardedLender`) share and
///         that the attack contract is written against.
interface IDemoLender {
    function supply() external payable;
    function withdraw(uint256 amount) external;
    function postCollateral(uint256 amount) external;
    function withdrawCollateral(uint256 amount) external;
    function borrow(uint256 amount) external;
    function repay() external payable;
    function borrowLimit(address account) external view returns (uint256);
    function collateralPrice() external view returns (uint256);
    function debtOf(address account) external view returns (uint256);
    function collateralOf(address account) external view returns (uint256);
}
