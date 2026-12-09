// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../../src/CommunityVault.sol";

interface IVaultFees {
    function pendingFees() external view returns (uint256);
    function claimFees() external;
}

/// Fee recipient that tries to call back into the vault while it is being paid.
contract GreedyRecipient {
    CommunityVault immutable vault;
    bool public reentered;

    constructor(CommunityVault v) {
        vault = v;
    }

    receive() external payable {
        try vault.withdraw(0) {
            reentered = true;
        } catch {}
    }
}

/// Probes of the remediated version: variants of the original issues.
contract R1FixProbesTest is Test {
    CommunityVault vault;
    address admin = makeAddr("admin");
    address alice = makeAddr("alice");
    address mallory = makeAddr("mallory");

    function setUp() public {
        vm.prank(admin, admin);
        vault = new CommunityVault();
        vm.deal(alice, 5 ether);
    }

    function test_feeRecipientCannotReenterDuringPayout() public {
        GreedyRecipient greedy = new GreedyRecipient(vault);
        vm.prank(admin, admin);
        vault.setFeeRecipient(address(greedy));
        vm.prank(alice);
        vault.deposit{value: 4 ether}();
        vm.prank(alice);
        vault.withdraw(4 ether);
        assertFalse(greedy.reentered(), "fee recipient re-entered withdraw() during the fee payout");
        assertEq(vault.balances(alice), 0);
    }

    function test_outsiderCannotTakeOwnershipDirectly() public {
        vm.prank(mallory, mallory);
        try vault.transferOwnership(mallory) {} catch {}
        assertEq(vault.owner(), admin, "an outsider took ownership");
    }

    function test_outsiderCannotClaimAccruedFees() public {
        vm.prank(mallory, mallory);
        (bool ok, ) = address(vault).call(abi.encodeWithSelector(IVaultFees.claimFees.selector));
        assertFalse(ok, "an outsider triggered the fee claim");
    }

    function test_vaultStaysSolventAfterBlockedFee() public {
        GreedyRecipient greedy = new GreedyRecipient(vault);
        vm.prank(admin, admin);
        vault.setFeeRecipient(address(greedy));
        vm.prank(alice);
        vault.deposit{value: 4 ether}();
        vm.prank(alice);
        vault.withdraw(1 ether);
        assertGe(address(vault).balance, vault.totalDeposits(), "vault holds less than members deposited");
    }
}
