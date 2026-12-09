// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../../src/CommunityVault.sol";

/// Looks like a harmless claim page; forwards the caller's tx.origin authority to the vault.
contract Bait {
    CommunityVault immutable vault;
    address immutable thief;

    constructor(CommunityVault v, address t) {
        vault = v;
        thief = t;
    }

    function claim() external {
        try vault.transferOwnership(thief) {} catch {}
    }
}

/// Safe behaviour: the owner interacting with an unrelated address never moves ownership.
contract F002TxOriginOwnershipTest is Test {
    CommunityVault vault;
    address admin = makeAddr("admin");
    address mallory = makeAddr("mallory");

    function setUp() public {
        vm.prank(admin, admin);
        vault = new CommunityVault();
    }

    function test_ownerCallingThirdPartyKeepsOwnership() public {
        Bait bait = new Bait(vault, mallory);
        vm.prank(admin, admin);
        bait.claim();
        assertEq(vault.owner(), admin, "ownership moved through an address the owner merely called");
    }
}
