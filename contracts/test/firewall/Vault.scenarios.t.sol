// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {DemoRouter} from "../../src/firewall/demo/DemoRouter.sol";
import {IDemoVault} from "../../src/firewall/demo/IDemoVault.sol";
import {RebateDrainer} from "../../src/firewall/demo/RebateDrainer.sol";
import {ReentrancyAttacker} from "../../src/firewall/demo/ReentrancyAttacker.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";

/// @notice The vault twins side by side: every exploit of `VaultCore` works on `OpenVault` and is
///         turned into a named revert on `GuardedVault`, and ordinary traffic behaves the same on
///         both.
/// @dev The guarded twin runs the same vulnerable code. These tests show which attempts were
///      blocked and by which check; they say nothing about attempts that are not in here.
contract VaultScenariosTest is FirewallFixture {
    uint256 internal constant STAKE = 10 ether;

    // ------------------------------------------------------------------ defect 1: reentrancy

    function test_Reentrancy_DrainsTheOpenVault() public {
        vm.startPrank(attacker);
        ReentrancyAttacker thief = new ReentrancyAttacker(IDemoVault(address(open)));
        thief.prime{value: STAKE}();
        vm.stopPrank();
        _nextBlock();
        uint256 feesBefore = feeRecipient.balance;

        vm.prank(attacker);
        thief.attack();

        // 21 payouts of the 10 ETH stake: its own, and 200 ETH of other members' deposits.
        assertEq(thief.reentries(), 20);
        assertEq(address(open).balance, 0, "the vault is empty");
        assertEq(address(thief).balance, 210 ether - _fee(210 ether));
        assertEq(feeRecipient.balance - feesBefore, _fee(210 ether));
        uint256 stolen = address(thief).balance - STAKE;
        assertEq(stolen, 198.95 ether);
        // The members' balances still say they own the 200 ETH that is gone.
        assertEq(open.balanceOf(whale) + open.balanceOf(alice) + open.balanceOf(bob), TVL);

        vm.prank(attacker);
        thief.sweep();
        assertEq(address(thief).balance, 0);
    }

    function test_Reentrancy_OnTheGuardedVault_RevertsWithGuardReentrancy() public {
        vm.startPrank(attacker);
        ReentrancyAttacker thief = new ReentrancyAttacker(IDemoVault(address(vault)));
        thief.prime{value: STAKE}();
        vm.stopPrank();
        _nextBlock();

        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vm.prank(attacker);
        thief.attack();

        assertEq(address(vault).balance, TVL + STAKE);
        assertEq(address(thief).balance, 0);
        assertEq(vault.balanceOf(address(thief)), STAKE);
    }

    // ------------------------------------------------------------------ defect 2: rebate drain

    function test_RebateDrain_TakesFromTheOpenVault() public {
        vm.startPrank(attacker);
        RebateDrainer drainer = new RebateDrainer(IDemoVault(address(open)));
        drainer.prime{value: STAKE}();
        vm.stopPrank();
        _nextBlock();

        vm.prank(attacker);
        uint256 taken = drainer.drain(100);

        // 100 claims of 1% of a 10 ETH deposit, none of them booked anywhere.
        assertEq(taken, 10 ether);
        assertEq(address(drainer).balance, 10 ether);
        assertEq(open.balanceOf(address(drainer)), STAKE, "the deposit is untouched");
        assertEq(open.totalDeposits(), TVL + STAKE);
        assertEq(address(open).balance, TVL + STAKE - 10 ether, "the vault owes 10 ETH more than it holds");
    }

    function test_RebateDrain_OnTheGuardedVault_RevertsWithTheSolvencyInvariant() public {
        vm.startPrank(attacker);
        RebateDrainer drainer = new RebateDrainer(IDemoVault(address(vault)));
        drainer.prime{value: STAKE}();
        vm.stopPrank();
        _nextBlock();

        bytes memory violated = abi.encodeWithSelector(IBreachZeroGuard.InvariantViolated.selector, bytes32("solvency"));
        vm.expectRevert(violated);
        vm.prank(attacker);
        drainer.drain(100);

        // A single claim of 0.1 ETH is far below every cap and threshold; the invariant catches it.
        vm.expectRevert(violated);
        vm.prank(attacker);
        drainer.drain(1);

        // So does a claim by an ordinary member.
        vm.expectRevert(violated);
        vm.prank(alice);
        vault.claimLoyaltyRebate();

        assertEq(address(vault).balance, TVL + STAKE);
    }

    // ------------------------------------------------------------------ defect 3: missing access control

    function test_FeeRecipientTakeover_OnTheOpenVault() public {
        vm.prank(attacker);
        open.setFeeRecipient(attacker);
        assertEq(open.feeRecipient(), attacker);

        uint256 before = attacker.balance;
        vm.prank(whale);
        open.withdraw(100 ether);
        assertEq(attacker.balance - before, _fee(100 ether), "every fee now goes to the attacker");
        assertEq(feeRecipient.balance, 0);
    }

    function test_FeeRecipientTakeover_OnTheGuardedVault_NeedsAnAttestation() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                IBreachZeroGuard.AttestationRequired.selector, attacker, VaultCore.setFeeRecipient.selector
            )
        );
        vm.prank(attacker);
        vault.setFeeRecipient(attacker);
        assertEq(vault.feeRecipient(), feeRecipient);
    }

    /// @dev Second line: should an attestation ever be issued for this call, the `admin-auth`
    ///      invariant still refuses a change of the fee recipient by anyone but the owner.
    function test_FeeRecipientTakeover_OnTheGuardedVault_EvenAttested_ViolatesAdminAuth() public {
        bytes memory data = abi.encodeCall(VaultCore.setFeeRecipient, (attacker));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), attacker, data, 0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.InvariantViolated.selector, bytes32("admin-auth")));
        vm.prank(attacker);
        vault.attestedCall(att, signature, data);
        assertEq(vault.feeRecipient(), feeRecipient);
    }

    function test_FeeRecipientChange_ByTheOwner_WithAnAttestation_Passes() public {
        address next = makeAddr("treasury2");
        vm.expectEmit(true, true, true, true, address(vault));
        emit VaultCore.FeeRecipientChanged(feeRecipient, next);
        _attestedCall(address(vault), governance, abi.encodeCall(VaultCore.setFeeRecipient, (next)), 0);
        assertEq(vault.feeRecipient(), next);
        assertEq(vault.owner(), governance);
    }

    // ------------------------------------------------------------------ legitimate traffic

    function test_Legit_SmallDepositAndWithdrawal_NoSignature() public {
        address carol = makeAddr("carol");
        vm.deal(carol, 10 ether);

        vm.expectEmit(true, true, true, true, address(vault));
        emit VaultCore.Deposited(carol, 3 ether);
        vm.prank(carol);
        vault.deposit{value: 3 ether}();
        assertEq(vault.balanceOf(carol), 3 ether);

        _nextBlock();
        vm.expectEmit(true, true, true, true, address(vault));
        emit VaultCore.Withdrawn(carol, 2 ether, _fee(2 ether));
        vm.prank(carol);
        vault.withdraw(2 ether);
        assertEq(carol.balance, 10 ether - 3 ether + 2 ether - _fee(2 ether));
        assertEq(vault.balanceOf(carol), 1 ether);
        assertEq(address(vault).balance, vault.totalDeposits());
    }

    function test_Legit_ThroughTheRouter_OnBothTwins() public {
        VaultCore[2] memory twins = [VaultCore(address(open)), VaultCore(address(vault))];
        for (uint256 i = 0; i < 2; ++i) {
            vm.prank(routerOperator);
            DemoRouter router = new DemoRouter(IDemoVault(address(twins[i])));
            uint256 before = alice.balance;

            vm.prank(alice);
            router.deposit{value: 8 ether}();
            assertEq(twins[i].balanceOf(address(router)), 8 ether);
            _nextBlock();

            vm.expectEmit(true, true, true, true, address(router));
            emit DemoRouter.RoutedWithdrawal(alice, 3 ether, 3 ether - _fee(3 ether));
            vm.prank(alice);
            router.withdraw(3 ether);

            assertEq(alice.balance, before - 8 ether + 3 ether - _fee(3 ether));
            assertEq(router.depositOf(alice), 5 ether);
            assertEq(address(router).balance, 0);

            vm.expectRevert(DemoRouter.InsufficientDeposit.selector);
            vm.prank(bob);
            router.withdraw(1 ether);
        }
    }

    /// @dev The same ordinary sequence on both twins leaves the same balances everywhere: the
    ///      guard changes nothing about what a permitted call does.
    function test_Legit_FeeAccountingIsIdenticalOnBothTwins() public {
        VaultCore[2] memory twins = [VaultCore(address(open)), VaultCore(address(vault))];
        address[2] memory treasuries = [makeAddr("treasuryOpen"), makeAddr("treasuryGuarded")];
        uint256[4][2] memory seen;

        vm.prank(governance);
        open.setFeeRecipient(treasuries[0]);
        _attestedCall(address(vault), governance, abi.encodeCall(VaultCore.setFeeRecipient, (treasuries[1])), 0);

        for (uint256 i = 0; i < 2; ++i) {
            address carol = makeAddr(i == 0 ? "carolOpen" : "carolGuarded");
            vm.deal(carol, 100 ether);
            vm.prank(carol);
            twins[i].deposit{value: 7.777 ether}();
            _nextBlock();
            vm.prank(carol);
            twins[i].withdraw(1.234 ether);
            _nextBlock();
            vm.prank(carol);
            twins[i].withdraw(4.999 ether);
            vm.prank(bob);
            twins[i].withdraw(0.000_000_000_000_000_199 ether); // fee rounds down to zero

            seen[i] = [carol.balance, treasuries[i].balance, address(twins[i]).balance, twins[i].totalDeposits()];
            assertEq(twins[i].balanceOf(carol), 7.777 ether - 1.234 ether - 4.999 ether);
        }
        for (uint256 k = 0; k < 4; ++k) {
            assertEq(seen[0][k], seen[1][k]);
        }
        assertEq(seen[0][1], _fee(1.234 ether) + _fee(4.999 ether));
        assertEq(seen[0][2], seen[0][3], "balance equals liabilities on both");
    }

    /// @dev Ordinary reverts of the vault are unchanged by the guard.
    function test_Legit_BusinessErrorsAreTheVaultsOwn() public {
        vm.expectRevert(VaultCore.ZeroAmount.selector);
        vm.prank(alice);
        vault.deposit();
        vm.expectRevert(VaultCore.ZeroAmount.selector);
        vm.prank(alice);
        vault.withdraw(0);
        vm.expectRevert(VaultCore.InsufficientBalance.selector);
        vm.prank(alice);
        vault.withdraw(ALICE_DEPOSIT + 1);
        vm.expectRevert(VaultCore.ZeroAmount.selector);
        vm.prank(stranger);
        vault.claimLoyaltyRebate();
    }
}
