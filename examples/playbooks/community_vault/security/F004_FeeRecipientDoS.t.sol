// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../../src/CommunityVault.sol";

contract RejectingRecipient {
    receive() external payable {
        revert("no thanks");
    }
}

/// Safe behaviour: a fee recipient that rejects ETH cannot lock members' deposits.
contract F004FeeRecipientDoSTest is Test {
    CommunityVault vault;
    address admin = makeAddr("admin");
    address alice = makeAddr("alice");

    function setUp() public {
        vm.prank(admin, admin);
        vault = new CommunityVault();
        vm.deal(alice, 5 ether);
    }

    function test_rejectingFeeRecipientCannotBlockWithdrawals() public {
        RejectingRecipient bad = new RejectingRecipient();
        vm.prank(admin, admin);
        vault.setFeeRecipient(address(bad));

        vm.prank(alice);
        vault.deposit{value: 5 ether}();
        vm.prank(alice);
        try vault.withdraw(5 ether) {} catch {}
        assertEq(vault.balances(alice), 0, "a fee recipient that rejects ETH blocked a member's withdrawal");
    }
}
