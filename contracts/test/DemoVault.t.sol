// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DemoCommunityVault} from "../src/demo/DemoCommunityVault.sol";
import {DemoVaultSetup} from "../src/demo/DemoVaultSetup.sol";
import {RustFixtures} from "./utils/RustFixtures.sol";

/// @notice The demo fixture, and a differential replay of the proven scenarios.
/// @dev The replay tests rebuild the guest's environment in Foundry's EVM (same deployer, same
///      scenario account, same budget) and run the exact transactions from the request files.
///      Cheatcodes are used only here, by the test harness; the guest executes none.
contract DemoVaultTest is RustFixtures {
    DemoVaultSetup internal setup;
    DemoCommunityVault internal vault;

    function setUp() public {
        string memory request = _request("demo-solvency");
        vm.deal(ZK_DEPLOYER, vm.parseJsonUint(request, ".setup.value"));
        vm.deal(ZK_ACTOR, vm.parseJsonUint(request, ".attackerBudget"));
        vm.prank(ZK_DEPLOYER);
        setup = new DemoVaultSetup{value: 10 ether}();
        vault = setup.vault();
    }

    function _replay(string memory name, uint256 count) private {
        string memory request = _request(name);
        for (uint256 i = 0; i < count; ++i) {
            string memory base = string.concat(".scenario.transactions[", vm.toString(i), "]");
            vm.prank(ZK_ACTOR);
            (bool ok,) = vm.parseJsonAddress(request, string.concat(base, ".to")).call{
                value: vm.parseJsonUint(request, string.concat(base, ".value"))
            }(vm.parseJsonBytes(request, string.concat(base, ".data")));
            assertTrue(ok, "scenario transaction reverted");
        }
    }

    // ------------------------------------------------------------------ agreement with the guest

    function test_Replay_AddressesAndCodeHashMatchTheGuest() public view {
        string memory v = _vectors();
        assertEq(address(setup), vm.parseJsonAddress(v, ".setupAddress"));
        assertEq(address(vault), vm.parseJsonAddress(v, ".targetAddress"));
        assertEq(setup.target(), address(vault));
        // revm inside the guest and Foundry's EVM deployed byte-identical runtime code.
        assertEq(address(vault).codehash, vm.parseJsonBytes32(v, ".targetCodeHash"));
    }

    function test_Replay_RequestCarriesTheCurrentSetupBytecode() public view {
        // If this fails the fixtures are stale: run scripts/local/fixtures.sh.
        assertEq(
            keccak256(vm.parseJsonBytes(_request("demo-solvency"), ".setup.initcode")),
            keccak256(type(DemoVaultSetup).creationCode)
        );
    }

    function test_Replay_AllInvariantsHoldAfterSetup() public view {
        assertTrue(setup.inv_solvent());
        assertTrue(setup.inv_feeRecipientUnchanged());
        assertTrue(setup.inv_feeWithinBounds());
        assertEq(address(vault).balance, 10 ether);
        assertEq(vault.totalDeposits(), 10 ether);
        assertEq(vault.owner(), address(setup));
    }

    function test_Replay_SolvencyScenarioBreaksInvariant0() public {
        assertTrue(setup.inv_solvent());
        _replay("demo-solvency", 2);
        assertFalse(setup.inv_solvent());
        // The other invariants are untouched.
        assertTrue(setup.inv_feeRecipientUnchanged());
        assertTrue(setup.inv_feeWithinBounds());
        // 10 + 1 deposited, 0.01 paid out without being booked.
        assertEq(vault.totalDeposits(), 11 ether);
        assertEq(address(vault).balance, 10.99 ether);
    }

    function test_Replay_FeeRecipientScenarioBreaksInvariant1() public {
        assertTrue(setup.inv_feeRecipientUnchanged());
        _replay("demo-fee-recipient", 1);
        assertFalse(setup.inv_feeRecipientUnchanged());
        assertTrue(setup.inv_solvent());
        assertEq(vault.feeRecipient(), ZK_ACTOR);
    }

    // ------------------------------------------------------------------ the fixture's sound parts

    function test_DepositAndWithdraw_KeepTheVaultSolvent() public {
        address member = makeAddr("member");
        vm.deal(member, 5 ether);
        vm.startPrank(member);
        vault.deposit{value: 5 ether}();
        vault.withdraw(2 ether);
        vm.stopPrank();
        assertEq(vault.balanceOf(member), 3 ether);
        assertEq(vault.totalDeposits(), 13 ether);
        assertEq(address(vault).balance, 13 ether);
        assertEq(member.balance, 2 ether - 0.01 ether); // 0.5% fee
        assertEq(setup.TREASURY().balance, 0.01 ether);
        assertTrue(setup.inv_solvent());
    }

    function test_SetFee_IsOwnerOnlyAndBounded() public {
        vm.expectRevert(DemoCommunityVault.NotOwner.selector);
        vault.setFee(100);
        vm.startPrank(address(setup));
        vm.expectRevert(DemoCommunityVault.FeeTooHigh.selector);
        vault.setFee(1_001);
        vault.setFee(1_000);
        vm.stopPrank();
        assertTrue(setup.inv_feeWithinBounds());
    }

    function test_Withdraw_CannotExceedOwnBalance() public {
        vm.expectRevert();
        vm.prank(ZK_ACTOR);
        vault.withdraw(1);
    }

    function test_Setup_RequiresASeedDeposit() public {
        vm.expectRevert(DemoVaultSetup.NoSeedDeposit.selector);
        new DemoVaultSetup();
    }

    function testFuzz_DepositsAndWithdrawalsAloneNeverBreakSolvency(uint96 deposit, uint96 withdraw) public {
        deposit = uint96(bound(deposit, 1, 1_000 ether));
        withdraw = uint96(bound(withdraw, 1, deposit));
        address member = makeAddr("member");
        vm.deal(member, deposit);
        vm.startPrank(member);
        vault.deposit{value: deposit}();
        vault.withdraw(withdraw);
        vm.stopPrank();
        assertTrue(setup.inv_solvent());
    }
}
