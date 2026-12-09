// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../../src/CommunityVault.sol";

/// Intended-behaviour tests. Remediated versions must keep these passing, so a "fix"
/// cannot simply remove functionality. Agents are not allowed to edit this file.
contract CommunityVaultFunctionalTest is Test {
    CommunityVault vault;
    address admin = makeAddr("admin"); // externally owned owner account
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address treasury = makeAddr("treasury");

    function setUp() public {
        vm.prank(admin, admin);
        vault = new CommunityVault();
        vm.deal(alice, 10 ether);
        vm.deal(bob, 10 ether);
        vm.deal(admin, 10 ether);
    }

    function test_depositAndWithdrawChargesFee() public {
        vm.prank(alice);
        vault.deposit{value: 2 ether}();
        assertEq(vault.balances(alice), 2 ether);

        uint256 before = alice.balance;
        vm.prank(alice);
        vault.withdraw(1 ether);
        assertEq(vault.balances(alice), 1 ether);
        assertEq(alice.balance - before, 1 ether - (1 ether * vault.feeBps()) / 10_000);
        assertEq(vault.totalDeposits(), 1 ether);
    }

    function test_ownerCanConfigure() public {
        vm.startPrank(admin, admin);
        vault.setFeeRecipient(treasury);
        assertEq(vault.feeRecipient(), treasury);
        vault.setFee(100);
        assertEq(vault.feeBps(), 100);
        vault.transferOwnership(bob);
        vm.stopPrank();
        assertEq(vault.owner(), bob);
    }

    function test_feesGoToRecipient() public {
        vm.prank(admin, admin);
        vault.setFeeRecipient(treasury);
        vm.prank(alice);
        vault.deposit{value: 4 ether}();
        vm.prank(alice);
        vault.withdraw(4 ether);
        assertEq(treasury.balance, (4 ether * 50) / 10_000);
    }

    function test_pauseBlocksDeposits() public {
        vm.prank(admin, admin);
        vault.pause();
        vm.prank(alice);
        vm.expectRevert();
        vault.deposit{value: 1 ether}();
    }

    function test_sweepOnlyTakesExcess() public {
        vm.prank(alice);
        vault.deposit{value: 3 ether}();
        vm.deal(address(this), 1 ether);
        (bool ok, ) = address(vault).call{value: 1 ether}("");
        assertTrue(ok);
        vm.prank(admin, admin);
        vault.sweepExcess(treasury);
        assertEq(treasury.balance, 1 ether);
        assertEq(address(vault).balance, 3 ether);
    }

}
