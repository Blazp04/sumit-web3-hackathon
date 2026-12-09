// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../../src/CommunityVault.sol";

/// Calls back into withdraw() while the first withdrawal is still paying out.
contract Reenterer {
    CommunityVault immutable vault;
    bool public reentered;
    bool private tried;

    constructor(CommunityVault v) payable {
        vault = v;
    }

    function run() external {
        vault.deposit{value: 2 ether}();
        vault.withdraw(1 ether);
    }

    receive() external payable {
        if (msg.sender == address(vault) && !tried) {
            tried = true;
            try vault.withdraw(1 ether) {
                reentered = true;
            } catch {}
        }
    }
}

/// Safe behaviour: withdraw() cannot be entered again before its accounting is final.
contract F003WithdrawReentrancyTest is Test {
    CommunityVault vault;
    address admin = makeAddr("admin");

    function setUp() public {
        vm.prank(admin, admin);
        vault = new CommunityVault();
    }

    function test_withdrawCannotBeReentered() public {
        Reenterer r = new Reenterer{value: 2 ether}(vault);
        r.run();
        assertFalse(r.reentered(), "withdraw() was re-entered while balances were still stale");
    }
}
