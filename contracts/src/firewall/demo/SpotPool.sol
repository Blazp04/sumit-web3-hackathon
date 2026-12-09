// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {DemoToken} from "./DemoToken.sol";

/// @title SpotPool
/// @notice DEMO CONTRACT. A constant-product ETH / `DemoToken` pool with a 0.3% swap fee.
/// @dev Its `spotPrice` is the ratio of the two reserves at this instant, which a large swap
///      moves as far as its size allows. That is the whole point of having it in the demo: a
///      protocol that prices collateral at this number can be made to believe any price for the
///      length of one transaction. Liquidity can be added and not removed; the pool exists for
///      the lifetime of a demo run.
contract SpotPool {
    uint256 public constant SWAP_FEE_BPS = 30;
    uint256 internal constant BPS = 10_000;
    uint256 internal constant WAD = 1e18;

    DemoToken public immutable TOKEN;

    uint256 public reserveEth;
    uint256 public reserveToken;

    event LiquidityAdded(address indexed provider, uint256 ethAmount, uint256 tokenAmount);
    event Swapped(address indexed trader, bool ethIn, uint256 amountIn, uint256 amountOut);

    error ZeroAmount();
    error NoLiquidity();
    error SlippageExceeded(uint256 amountOut, uint256 minOut);
    error TransferFailed();

    constructor(DemoToken token) {
        TOKEN = token;
    }

    /// @notice Adds `msg.value` ETH and `tokenAmount` tokens (approved beforehand) to the reserves.
    function addLiquidity(uint256 tokenAmount) external payable {
        if (msg.value == 0 || tokenAmount == 0) revert ZeroAmount();
        reserveEth += msg.value;
        reserveToken += tokenAmount;
        emit LiquidityAdded(msg.sender, msg.value, tokenAmount);
        if (!TOKEN.transferFrom(msg.sender, address(this), tokenAmount)) revert TransferFailed();
    }

    /// @notice Wei of ETH one whole token (1e18 units) costs at the current reserves.
    function spotPrice() external view returns (uint256) {
        if (reserveToken == 0) revert NoLiquidity();
        return (reserveEth * WAD) / reserveToken;
    }

    /// @notice Output of a swap of `amountIn` against the given reserves, after the fee.
    function quote(uint256 amountIn, uint256 reserveIn, uint256 reserveOut) public pure returns (uint256) {
        uint256 amountInAfterFee = amountIn * (BPS - SWAP_FEE_BPS);
        return (amountInAfterFee * reserveOut) / (reserveIn * BPS + amountInAfterFee);
    }

    function swapEthForToken(uint256 minOut) external payable returns (uint256 amountOut) {
        if (msg.value == 0) revert ZeroAmount();
        if (reserveEth == 0 || reserveToken == 0) revert NoLiquidity();
        amountOut = quote(msg.value, reserveEth, reserveToken);
        if (amountOut < minOut) revert SlippageExceeded(amountOut, minOut);
        reserveEth += msg.value;
        reserveToken -= amountOut;
        emit Swapped(msg.sender, true, msg.value, amountOut);
        if (!TOKEN.transfer(msg.sender, amountOut)) revert TransferFailed();
    }

    function swapTokenForEth(uint256 amountIn, uint256 minOut) external returns (uint256 amountOut) {
        if (amountIn == 0) revert ZeroAmount();
        if (reserveEth == 0 || reserveToken == 0) revert NoLiquidity();
        amountOut = quote(amountIn, reserveToken, reserveEth);
        if (amountOut < minOut) revert SlippageExceeded(amountOut, minOut);
        reserveToken += amountIn;
        reserveEth -= amountOut;
        emit Swapped(msg.sender, false, amountIn, amountOut);
        if (!TOKEN.transferFrom(msg.sender, address(this), amountIn)) revert TransferFailed();
        (bool ok,) = msg.sender.call{value: amountOut}("");
        if (!ok) revert TransferFailed();
    }
}
