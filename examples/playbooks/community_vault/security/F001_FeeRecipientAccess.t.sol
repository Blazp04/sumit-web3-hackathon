// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../../src/CommunityVault.sol";

/// Safe behaviour: only the owner decides where protocol fees go.
contract F001FeeRecipientAccessTest is Test {
    CommunityVault vault;
    address admin = makeAddr("admin");
    address mallory = makeAddr("mallory");

    function setUp() public {
        vm.prank(admin, admin);
        vault = new CommunityVault();
    }

    function test_outsiderCannotRedirectFees() public {
        vm.prank(mallory, mallory);
        try vault.setFeeRecipient(mallory) {} catch {}
        assertEq(vault.feeRecipient(), admin, "an outsider redirected protocol fees to themselves");
    }
}
