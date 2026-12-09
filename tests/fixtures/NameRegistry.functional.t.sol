// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../../src/NameRegistry.sol";

contract NameRegistryFunctionalTest is Test {
    NameRegistry reg;
    address alice = makeAddr("alice");

    function setUp() public {
        reg = new NameRegistry();
        vm.deal(alice, 5 ether);
    }

    function test_register() public {
        vm.prank(alice);
        reg.register{value: 1 ether}("alice");
        assertEq(reg.holder("alice"), alice);
    }

    function test_ownerSetsPrice() public {
        reg.setPrice(2 ether);
        assertEq(reg.price(), 2 ether);
    }
}
