// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../../src/CommunityVault.sol";

/// An account with no privileges on the vault.
contract Outsider {
    function setRecipient(CommunityVault v, address a) external {
        v.setFeeRecipient(a);
    }

    function takeOwnership(CommunityVault v) external {
        v.transferOwnership(address(this));
    }
}

/// Property harness (Echidna / Medusa). This harness deploys the vault, so it is the owner.
contract VaultProps {
    CommunityVault vault;
    Outsider outsider;

    constructor() payable {
        vault = new CommunityVault();
        outsider = new Outsider();
    }

    function deposit() external payable {
        if (msg.value > 0) {
            try vault.deposit{value: msg.value}() {} catch {}
        }
    }

    function withdraw(uint256 amount) external {
        try vault.withdraw(amount) {} catch {}
    }

    function outsiderSetsRecipient(address a) external {
        try outsider.setRecipient(vault, a) {} catch {}
    }

    function outsiderTakesOwnership() external {
        try outsider.takeOwnership(vault) {} catch {}
    }

    receive() external payable {}

    function echidna_fee_recipient_is_owner_controlled() external view returns (bool) {
        return vault.feeRecipient() == address(this);
    }

    function echidna_owner_unchanged() external view returns (bool) {
        return vault.owner() == address(this);
    }

    function echidna_vault_is_solvent() external view returns (bool) {
        return address(vault).balance >= vault.totalDeposits();
    }
}
