// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @title MockUSDC
/// @notice Six-decimal test stablecoin for the local demo. Anyone can mint; it has no value.
/// @dev Deployable only on the local development chain (31337).
contract MockUSDC is ERC20 {
    error OnlyLocalChain(uint256 chainId);

    constructor() ERC20("Mock USD Coin", "mUSDC") {
        if (block.chainid != 31337) revert OnlyLocalChain(block.chainid);
    }

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    /// @notice Faucet: mints `amount` (6 decimals) to `to`.
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
