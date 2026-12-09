// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../../src/YieldPool.sol";

/// Intended behaviour of YieldPool. Remediated versions must keep these passing.
contract YieldPoolFunctionalTest is Test {
    YieldPool pool;
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");

    function setUp() public {
        pool = new YieldPool();
        pool.fundRewards{value: 10 ether}();
        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
    }

    function test_rewardIsOnePercentPerDay() public {
        vm.prank(alice);
        pool.stake{value: 10 ether}();
        vm.warp(block.timestamp + 1 days);
        assertEq(pool.pendingReward(alice), 0.1 ether);
        uint256 before = alice.balance;
        vm.prank(alice);
        pool.claim();
        assertEq(alice.balance - before, 0.1 ether);
    }

    function test_unstakeReturnsPrincipalAndReward() public {
        vm.prank(bob);
        pool.stake{value: 20 ether}();
        vm.warp(block.timestamp + 2 days);
        uint256 before = bob.balance;
        vm.prank(bob);
        pool.unstake(20 ether);
        assertEq(bob.balance - before, 20 ether + 0.4 ether);
        assertEq(pool.stakeOf(bob), 0);
        assertEq(pool.totalStaked(), 0);
    }

    function test_partialUnstake() public {
        vm.prank(alice);
        pool.stake{value: 4 ether}();
        vm.prank(alice);
        pool.unstake(1 ether);
        assertEq(pool.stakeOf(alice), 3 ether);
    }
}
