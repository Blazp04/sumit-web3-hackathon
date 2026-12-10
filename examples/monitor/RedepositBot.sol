// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IVault {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
}

/// Demo actor for the monitoring walkthrough. It withdraws from the vault and immediately
/// re-deposits from receive(), which produces a nested (re-entrant) call into the vault
/// without taking any extra funds. The monitor should flag the call pattern.
contract RedepositBot {
    IVault public immutable vault;

    constructor(IVault v) payable {
        vault = v;
    }

    function cycle(uint256 amount) external {
        vault.deposit{value: amount}();
        vault.withdraw(amount);
    }

    receive() external payable {
        if (msg.sender == address(vault)) {
            vault.deposit{value: msg.value}();
        }
    }
}
