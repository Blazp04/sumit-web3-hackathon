// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";

/// @notice Layer 5: the guardian's scoped, bounded, rate-limited pause.
contract GuardPauseTest is FirewallFixture {
    function _paused(bytes32 scope, uint64 until) private pure returns (bytes memory) {
        return abi.encodeWithSelector(IBreachZeroGuard.ScopeIsPaused.selector, scope, until);
    }

    function _pause(bytes32 scope, uint32 duration) private returns (uint64 until) {
        vm.prank(guardian);
        vault.guardianPause(scope, duration);
        return vault.pausedUntil(scope);
    }

    function test_Pause_OnlyTheGuardian() public {
        // Not even governance: pausing is the guardian's job, unpausing is shared.
        address[5] memory others = [governance, attester, verdictSigner, whale, stranger];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(IBreachZeroGuard.NotGuardian.selector);
            vm.prank(others[i]);
            vault.guardianPause(SCOPE_WITHDRAW, 60);
        }
    }

    function test_Pause_BoundedDuration() public {
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.PauseTooLong.selector, MAX_PAUSE + 1, MAX_PAUSE));
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE + 1);

        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.PauseTooLong.selector, type(uint32).max, MAX_PAUSE)
        );
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, type(uint32).max);
    }

    function test_Pause_BlocksItsScopeAndOnlyItsScope() public {
        uint64 until = uint64(vm.getBlockTimestamp()) + MAX_PAUSE;
        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.ScopePaused(SCOPE_WITHDRAW, until, guardian);
        assertEq(_pause(SCOPE_WITHDRAW, MAX_PAUSE), until);
        assertEq(vault.pauseAvailableAt(SCOPE_WITHDRAW), until + PAUSE_COOLDOWN);

        // Everything in the paused scope.
        vm.expectRevert(_paused(SCOPE_WITHDRAW, until));
        vm.prank(alice);
        vault.withdraw(1 ether);
        vm.expectRevert(_paused(SCOPE_WITHDRAW, until));
        vm.prank(alice);
        vault.claimLoyaltyRebate();
        vm.expectRevert(_paused(SCOPE_WITHDRAW, until));
        vm.prank(alice);
        vault.requestWithdraw(1 ether);
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, data, 0);
        vm.expectRevert(_paused(SCOPE_WITHDRAW, until));
        vm.prank(alice);
        vault.attestedCall(att, signature, data);

        // The other scopes carry on.
        assertEq(vault.pausedUntil(SCOPE_DEPOSIT), 0);
        vm.prank(alice);
        vault.deposit{value: 1 ether}();
        _attestedCall(address(vault), governance, abi.encodeCall(VaultCore.setFee, (10)), 0);
        assertEq(vault.feeBps(), 10);
    }

    function test_Pause_ExpiresByItself() public {
        uint64 until = _pause(SCOPE_WITHDRAW, 600);

        vm.warp(until - 1);
        vm.expectRevert(_paused(SCOPE_WITHDRAW, until));
        vm.prank(alice);
        vault.withdraw(1 ether);

        vm.warp(until);
        vm.prank(alice);
        vault.withdraw(1 ether);
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT - 1 ether);
    }

    /// @dev The cooldown starts when the pause ends and is at least as long as the longest pause,
    ///      so a scope is open for at least half of any stretch of time.
    function test_Pause_CooldownIsEnforced() public {
        uint64 until = _pause(SCOPE_WITHDRAW, MAX_PAUSE);
        uint64 availableAt = until + PAUSE_COOLDOWN;
        bytes memory cooling =
            abi.encodeWithSelector(IBreachZeroGuard.PauseCoolingDown.selector, SCOPE_WITHDRAW, availableAt);

        // while it is paused
        vm.expectRevert(cooling);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, 1);

        // after it ended
        vm.warp(until);
        vm.expectRevert(cooling);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, 1);

        vm.warp(availableAt - 1);
        vm.expectRevert(cooling);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, 1);

        // Another scope has its own clock.
        _pause(SCOPE_DEPOSIT, 1);

        vm.warp(availableAt);
        uint64 next = _pause(SCOPE_WITHDRAW, MAX_PAUSE);
        assertEq(next, availableAt + MAX_PAUSE);
        // Two full cycles: paused for 2 * MAX_PAUSE out of 2 * (MAX_PAUSE + PAUSE_COOLDOWN).
        assertEq(vault.pauseAvailableAt(SCOPE_WITHDRAW) - (until - MAX_PAUSE), 2 * uint256(MAX_PAUSE + PAUSE_COOLDOWN));
        assertGe(PAUSE_COOLDOWN, MAX_PAUSE);
    }

    function test_Pause_AShortPauseStillCostsTheWholeCooldown() public {
        uint64 until = _pause(SCOPE_WITHDRAW, 60);
        assertEq(until, vm.getBlockTimestamp() + 60);
        assertEq(vault.pauseAvailableAt(SCOPE_WITHDRAW), until + PAUSE_COOLDOWN);
    }

    function test_Pause_OfZeroSeconds_PausesNothing() public {
        _pause(SCOPE_WITHDRAW, 0);
        vm.prank(alice);
        vault.withdraw(1 ether);
        assertEq(vault.pauseAvailableAt(SCOPE_WITHDRAW), vm.getBlockTimestamp() + PAUSE_COOLDOWN);
    }

    /// @dev The guard skips the per-scope storage read once the latest pause anywhere is over.
    ///      That shortcut must not open a paused scope: a second scope paused for longer, and a
    ///      clock beyond the 32 bits the shortcut is stored in.
    function test_Pause_HorizonShortcutNeverOpensAPausedScope() public {
        uint64 shortUntil = _pause(SCOPE_DEPOSIT, 60);
        uint64 longUntil = _pause(SCOPE_WITHDRAW, MAX_PAUSE);
        uint64 adminUntil = _pause(SCOPE_ADMIN, 600);

        // An early unpause of the longest pause leaves the others in force.
        vm.warp(vm.getBlockTimestamp() + 5);
        vm.prank(governance);
        vault.unpause(SCOPE_WITHDRAW);
        assertLt(vault.pausedUntil(SCOPE_WITHDRAW), longUntil);
        vm.prank(bob);
        vault.withdraw(1 ether);
        vm.expectRevert(_paused(SCOPE_DEPOSIT, shortUntil));
        vm.prank(alice);
        vault.deposit{value: 1 ether}();

        // When the shortest pause is over, a longer one on another scope still holds.
        vm.warp(shortUntil);
        vm.prank(alice);
        vault.deposit{value: 1 ether}();
        bytes memory data = abi.encodeCall(VaultCore.setFee, (10));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), governance, data, 0);
        vm.expectRevert(_paused(SCOPE_ADMIN, adminUntil));
        vm.prank(governance);
        vault.attestedCall(att, signature, data);

        vm.warp(adminUntil);
        _attestedCall(address(vault), governance, data, 0);
        assertEq(vault.feeBps(), 10);
    }

    function test_Pause_StillEnforcedWhenTheClockPasses32Bits() public {
        vm.warp(uint256(type(uint32).max) - 100);
        vm.roll(vm.getBlockNumber() + 1);
        uint64 until = _pause(SCOPE_WITHDRAW, MAX_PAUSE);
        assertGt(until, type(uint32).max);

        uint256[4] memory moments =
            [uint256(type(uint32).max) - 1, type(uint32).max, uint256(type(uint32).max) + 1, uint256(until) - 1];
        for (uint256 i = 0; i < moments.length; ++i) {
            vm.warp(moments[i]);
            vm.expectRevert(_paused(SCOPE_WITHDRAW, until));
            vm.prank(alice);
            vault.withdraw(1 ether);
        }
        vm.warp(until);
        vm.prank(alice);
        vault.withdraw(1 ether);

        // Past 32 bits a new pause still works.
        vm.warp(uint256(until) + PAUSE_COOLDOWN);
        until = _pause(SCOPE_WITHDRAW, 60);
        vm.expectRevert(_paused(SCOPE_WITHDRAW, until));
        vm.prank(alice);
        vault.withdraw(1 ether);
    }

    function test_Unpause_ByGovernance() public {
        _pause(SCOPE_WITHDRAW, MAX_PAUSE);
        vm.warp(vm.getBlockTimestamp() + 100);

        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.ScopeUnpaused(SCOPE_WITHDRAW, governance);
        vm.prank(governance);
        vault.unpause(SCOPE_WITHDRAW);

        assertEq(vault.pausedUntil(SCOPE_WITHDRAW), vm.getBlockTimestamp());
        vm.prank(alice);
        vault.withdraw(1 ether);
    }

    /// @dev Lifting a pause early does not shorten the cooldown.
    function test_Unpause_ByTheGuardian_KeepsTheCooldown() public {
        uint64 until = _pause(SCOPE_WITHDRAW, MAX_PAUSE);
        uint64 availableAt = vault.pauseAvailableAt(SCOPE_WITHDRAW);

        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.ScopeUnpaused(SCOPE_WITHDRAW, guardian);
        vm.prank(guardian);
        vault.unpause(SCOPE_WITHDRAW);
        vm.prank(alice);
        vault.withdraw(1 ether);

        assertEq(vault.pauseAvailableAt(SCOPE_WITHDRAW), availableAt);
        assertEq(availableAt, until + PAUSE_COOLDOWN);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.PauseCoolingDown.selector, SCOPE_WITHDRAW, availableAt)
        );
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, 1);
    }

    function test_Unpause_OnlyGovernanceOrTheGuardian() public {
        _pause(SCOPE_WITHDRAW, MAX_PAUSE);
        address[4] memory others = [attester, verdictSigner, whale, stranger];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(IBreachZeroGuard.NotGuardian.selector);
            vm.prank(others[i]);
            vault.unpause(SCOPE_WITHDRAW);
        }
    }

    function test_Unpause_WhenNotPaused_DoesNothing() public {
        vm.recordLogs();
        vm.prank(governance);
        vault.unpause(SCOPE_WITHDRAW);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 0);
        assertEq(vault.pausedUntil(SCOPE_WITHDRAW), 0);
    }
}
