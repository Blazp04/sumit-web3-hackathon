// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DemoCommunityVault} from "./DemoCommunityVault.sol";

/// @title DemoVaultSetup
/// @notice Public setup of the demo pact: deploys the target, seeds it, and defines the invariants.
/// @dev This is the contract the SP1 guest deploys first, inside its isolated EVM, with an
///      ordinary create transaction and no cheatcodes. Its creation code (hashed into
///      `setupHash`) fixes the whole starting state, and its `inv_*` view functions are the
///      registered invariants. It deliberately has no state-changing functions after
///      construction, so it cannot be used to alter the target.
contract DemoVaultSetup {
    /// @notice Fee recipient configured at launch. No transaction should be able to change it.
    address public constant TREASURY = address(uint160(uint256(keccak256("breachzero.demo.treasury"))));

    DemoCommunityVault public immutable vault;

    error NoSeedDeposit();

    /// @dev `msg.value` is the founding deposit; the setup contract is the vault's first member.
    constructor() payable {
        if (msg.value == 0) revert NoSeedDeposit();
        vault = new DemoCommunityVault(TREASURY);
        vault.deposit{value: msg.value}();
    }

    /// @notice The contract under audit. Required by the guest.
    function target() external view returns (address) {
        return address(vault);
    }

    /// @notice Invariant 0 (accounting): the vault always holds at least what it owes members.
    function inv_solvent() external view returns (bool) {
        return address(vault).balance >= vault.totalDeposits();
    }

    /// @notice Invariant 1 (configuration): the fee recipient is still the launch treasury.
    function inv_feeRecipientUnchanged() external view returns (bool) {
        return vault.feeRecipient() == TREASURY;
    }

    /// @notice Invariant 2 (access control / bounds): the fee never exceeds the hard cap.
    function inv_feeWithinBounds() external view returns (bool) {
        return vault.feeBps() <= vault.MAX_FEE_BPS();
    }
}
