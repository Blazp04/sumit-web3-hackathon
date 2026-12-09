// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {DemoToken} from "../../src/firewall/demo/DemoToken.sol";
import {GuardedVault} from "../../src/firewall/demo/GuardedVault.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {GuardHarness} from "./utils/GuardHarness.sol";
import {Multicaller} from "./utils/Multicaller.sol";

/// @notice Review finding L4 (gaps in validation and in the timelock), I1 (`msg.value` on a host
///         whose guarded asset is a token) and I2 (`capUsage` hid the transaction's outflow), on
///         the reviewer's scenarios.
contract GuardReviewConfigTest is FirewallFixture {
    function _invalid(bytes32 reason) private pure returns (bytes memory) {
        return abi.encodeWithSelector(IBreachZeroGuard.ConfigInvalid.selector, reason);
    }

    // ------------------------------------------------------------------ L4.1: a minimum timelock

    /// @notice `_guardInit` bounded `configDelay` from above only. With zero, governance scheduled
    ///         and applied the kill switch inside one transaction. The delay is now at least an
    ///         hour, and within the hour the change cannot be applied.
    function test_L4_ConfigDelayBelowOneHour_IsRefused_NoKillSwitchInOneTransaction() public {
        Multicaller gov = new Multicaller(); // governance is a contract so that both calls are one tx
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        roles.governance = address(gov);
        vm.expectRevert(_invalid("configDelay"));
        new GuardedVault(feeRecipient, roles, _config(), 0);
        vm.expectRevert(_invalid("configDelay"));
        new GuardedVault(feeRecipient, roles, _config(), 1 hours - 1);

        GuardedVault quick = new GuardedVault(feeRecipient, roles, _config(), 1 hours);
        assertEq(quick.configDelay(), 1 hours);
        IBreachZeroGuard.GuardConfig memory off = _config();
        off.enabled = false;
        Multicaller.Call[] memory calls = new Multicaller.Call[](2);
        calls[0] = Multicaller.Call(address(quick), 0, abi.encodeCall(IBreachZeroGuard.scheduleConfig, (off, roles)));
        calls[1] = Multicaller.Call(address(quick), 0, abi.encodeCall(IBreachZeroGuard.applyConfig, (off, roles)));
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.ConfigNotReady.selector, uint64(vm.getBlockTimestamp() + 1 hours))
        );
        gov.run(calls);
        assertTrue(quick.guardConfig().enabled);
    }

    // ------------------------------------------------------------------ L4.2: thresholds of zero

    /// @notice holdThreshold = attestThreshold = 0 passed validation, and every direct outflow of
    ///         any size was then `HoldRequired`: a function with no hold path was frozen outright.
    ///         Zero is refused; "off" is type(uint128).max.
    function test_L4_ZeroThresholds_AreRefused() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.attestThreshold = 0;
        config.holdThreshold = 0;
        vm.expectRevert(_invalid("attestThreshold"));
        vm.prank(governance);
        vault.scheduleConfig(config, _roles());
        // At deployment as well.
        vm.expectRevert(_invalid("attestThreshold"));
        new GuardedVault(feeRecipient, _roles(), config, CONFIG_DELAY);

        // The smallest thresholds there are: one wei needs an attestation, not a hold.
        (config.attestThreshold, config.holdThreshold) = (1, 2);
        _reconfigure(vault, config, _roles());
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, alice, VaultCore.withdraw.selector)
        );
        vm.prank(alice);
        vault.withdraw(1);
        _attestedCall(address(vault), alice, _withdrawData(1), 0);
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT - 1);
    }

    // ------------------------------------------------------------------ L4.3: a cap of next to nothing

    /// @notice windowCapBps = 1 with no floor and a 30 day window passed validation: 0.02 ETH of
    ///         direct outflow a month on the 200 ETH vault. A cap now needs a floor. How large
    ///         the floor is stays governance's decision, behind the timelock.
    function test_L4_ACapWithoutAFloor_IsRefused() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.windowCapBps = 1;
        config.windowSeconds = 30 days;
        config.capFloor = 0;
        vm.expectRevert(_invalid("capFloor"));
        vm.prank(governance);
        vault.scheduleConfig(config, _roles());

        // With the demo floor the same configuration leaves 10 ETH a window, not 0.02.
        config.capFloor = CAP_FLOOR;
        _reconfigure(vault, config, _roles());
        (,, IBreachZeroGuard.CapUsage memory perWindow) = vault.capUsage();
        assertEq(perWindow.cap, CAP_FLOOR);
        vm.prank(alice);
        vault.withdraw(0.03 ether); // refused before: over 0.02 ETH
    }

    /// @notice A ceiling below the floor would be a cap below the floor.
    function test_L4_ACeilingBelowTheFloor_IsRefused() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.capCeiling = CAP_FLOOR - 1;
        vm.expectRevert(_invalid("capCeiling"));
        vm.prank(governance);
        vault.scheduleConfig(config, _roles());
    }

    // ------------------------------------------------------------------ L4.4: a scheduled change that never expired

    /// @notice Governance schedules the kill switch, changes its mind and forgets to cancel. A
    ///         year later a stranger applied it. A scheduled change now has 14 days from its eta.
    function test_L4_AScheduledChange_ExpiresFourteenDaysAfterItsEta() public {
        IBreachZeroGuard.GuardConfig memory off = _config();
        off.enabled = false;
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        vm.prank(governance);
        vault.scheduleConfig(off, roles);
        uint64 eta = uint64(vm.getBlockTimestamp()) + CONFIG_DELAY;
        uint64 expiredAt = eta + 14 days;

        vm.warp(vm.getBlockTimestamp() + 365 days);
        vm.roll(vm.getBlockNumber() + 1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigExpired.selector, expiredAt));
        vm.prank(stranger);
        vault.applyConfig(off, roles);
        // Governance itself cannot apply it late either.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigExpired.selector, expiredAt));
        vm.prank(governance);
        vault.applyConfig(off, roles);
        assertTrue(vault.guardConfig().enabled);

        // It is still listed as pending, and useless, until it is cancelled or replaced.
        (bytes32 pendingHash, uint64 pendingEta) = vault.pendingConfig();
        assertEq(pendingHash, keccak256(abi.encode(off, roles)));
        assertEq(pendingEta, eta);

        // Scheduling again replaces it and starts a new delay.
        vm.prank(governance);
        vault.scheduleConfig(off, roles);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.ConfigNotReady.selector, uint64(vm.getBlockTimestamp()) + CONFIG_DELAY)
        );
        vault.applyConfig(off, roles);
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vault.applyConfig(off, roles);
        assertFalse(vault.guardConfig().enabled);
    }

    function test_L4_AScheduledChange_TheLastSecondAndTheFirstTooLate() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.attestThreshold = 1 ether;
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        vm.prank(governance);
        vault.scheduleConfig(config, roles);
        uint64 eta = uint64(vm.getBlockTimestamp()) + CONFIG_DELAY;

        vm.warp(eta + 14 days + 1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigExpired.selector, eta + 14 days));
        vault.applyConfig(config, roles);

        // An expired change can still be cancelled.
        uint256 snap = vm.snapshotState();
        vm.prank(governance);
        vault.cancelConfig();
        vm.expectRevert(IBreachZeroGuard.ConfigNotScheduled.selector);
        vault.applyConfig(config, roles);
        vm.revertToState(snap);

        vm.warp(eta + 14 days);
        vault.applyConfig(config, roles);
        assertEq(vault.guardConfig().attestThreshold, 1 ether);
    }

    // ------------------------------------------------------------------ I1: msg.value on a token host

    /// @notice On a host whose guarded asset is a token, ETH sent along with a call (a relayer or
    ///         bridge fee) is not an inflow of the guarded asset, yet it marked the sender for the
    ///         round trip ban: its next token outflow in the block was refused. The host now says
    ///         whether its asset is ETH (`_guardAssetIsNative`); here it is not, and the ETH
    ///         counts for nothing: no ban, and no inflow credit either.
    function test_I1_TokenHost_EthSentAlong_IsNotAnInflowOfTheGuardedAsset() public {
        GuardHarness harness = new GuardHarness();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        DemoToken token = new DemoToken();
        harness.setAssetToken(token);
        token.mint(address(harness), 100 ether);
        _nextBlock();

        vm.startPrank(alice);
        harness.payToken{value: 1}(alice, 1 ether); // an outflow that carried 1 wei of ETH
        harness.payToken(alice, 1 ether); // refused before
        // T1 wei of ETH, which as token units would arm the ban and be T1 of credit.
        harness.payToken{value: T1}(alice, 1 ether);
        harness.payToken(alice, 1 ether);
        vm.stopPrank();

        (, IBreachZeroGuard.CapUsage memory perBlock, IBreachZeroGuard.CapUsage memory perWindow) = harness.capUsage();
        assertEq(perBlock.used, 4 ether, "every token that left is counted");
        assertEq(perWindow.used, 4 ether);
        assertEq(perWindow.cap, 50 ether, "and the ETH did not enter the base");
    }

    /// @notice The other half of the same hook: on a host whose asset IS ETH, the value of the
    ///         call that opens a window is kept out of that window's base.
    function test_I1_EthHost_TheValueOfTheOpeningCall_IsNotInTheBase() public {
        GuardHarness harness = new GuardHarness{value: 100 ether}();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        vm.prank(alice);
        harness.take{value: 900 ether}();
        (,, IBreachZeroGuard.CapUsage memory perWindow) = harness.capUsage();
        assertEq(perWindow.cap, 50 ether);
    }

    // ------------------------------------------------------------------ I2: capUsage and the accumulator

    /// @notice With `txCapBps = 0` the per-transaction accumulator still drives T1 and T2, but
    ///         `capUsage().perTx.used` reported zero in the middle of a transaction that had
    ///         already moved 4 ETH. It now reports the transaction's gross outflow whether or not
    ///         the transaction cap is on.
    function test_I2_CapUsage_ReportsTheTransactionsOutflow_AlsoWithTheTxCapOff() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.txCapBps = 0;
        _reconfigure(vault, config, _roles());

        Multicaller account = new Multicaller();
        vm.deal(address(account), 20 ether);
        Multicaller.Call[] memory calls = new Multicaller.Call[](1);
        calls[0] = Multicaller.Call(address(vault), 20 ether, abi.encodeCall(VaultCore.deposit, ()));
        account.run(calls);
        _nextBlock();

        calls = new Multicaller.Call[](3);
        calls[0] = Multicaller.Call(address(vault), 0, _withdrawData(4 ether));
        calls[1] = Multicaller.Call(address(vault), 0, abi.encodeCall(IBreachZeroGuard.capUsage, ()));
        calls[2] = Multicaller.Call(address(vault), 0, _withdrawData(1 ether));
        // The third call fails: 4 + 1 reaches T1.
        vm.expectRevert(
            abi.encodeWithSelector(
                IBreachZeroGuard.AttestationRequired.selector, address(account), VaultCore.withdraw.selector
            )
        );
        account.run(calls);

        // What capUsage said between the two withdrawals.
        Multicaller.Call[] memory two = new Multicaller.Call[](2);
        two[0] = calls[0];
        two[1] = calls[1];
        bytes[] memory results = account.run(two);
        (IBreachZeroGuard.CapUsage memory perTx, IBreachZeroGuard.CapUsage memory perBlock,) =
            abi.decode(results[1], (IBreachZeroGuard.CapUsage, IBreachZeroGuard.CapUsage, IBreachZeroGuard.CapUsage));
        assertEq(perTx.used, 4 ether, "4 ETH already moved in this transaction");
        assertEq(perTx.cap, 0, "the transaction cap is off");
        // It is the GROSS outflow: these 4 ETH were the account's own deposit of this window, so
        // none of them was counted against the block cap, and they still count towards T1.
        assertEq(perBlock.used, 0);

        // Outside a transaction there is nothing to report.
        (perTx,,) = vault.capUsage();
        assertEq(perTx.used, 0);
    }

    /// @notice All three caps are quoted against the one base, and the end of the window is
    ///         reported whenever any cap is on: that is when the base of all of them is measured
    ///         again. With every cap off there is no window.
    function test_I2_CapUsage_OneBase_AndTheWindowEndForEveryCap() public {
        uint256 opened = vm.getBlockTimestamp();
        vm.prank(bob);
        vault.withdraw(1 ether);
        (IBreachZeroGuard.CapUsage memory perTx, IBreachZeroGuard.CapUsage memory perBlock, IBreachZeroGuard.CapUsage memory perWindow)
        = vault.capUsage();
        assertEq(perTx.cap, 40 ether);
        assertEq(perTx.resetsAt, 0);
        assertEq(perBlock.cap, 50 ether);
        assertEq(perBlock.used, 1 ether);
        assertEq(perBlock.resetsAt, vm.getBlockNumber() + 1);
        assertEq(perWindow.cap, 100 ether);
        assertEq(perWindow.used, 1 ether);
        assertEq(perWindow.resetsAt, opened + WINDOW);

        // Only the block cap on: the window cap reads as off, its end is still there.
        IBreachZeroGuard.GuardConfig memory config = _config();
        (config.txCapBps, config.windowCapBps) = (0, 0);
        _reconfigure(vault, config, _roles());
        uint256 reopened = vm.getBlockTimestamp();
        vm.prank(bob);
        vault.withdraw(1 ether);
        (perTx, perBlock, perWindow) = vault.capUsage();
        assertEq(perTx.cap, 0);
        assertEq(perBlock.cap, 49.75 ether, "a quarter of the 199 ETH this window opened on");
        assertEq(perWindow.cap, 0);
        assertEq(perWindow.used, 0);
        assertEq(perWindow.resetsAt, reopened + WINDOW);

        // Every cap off: no window, nothing to report.
        (config.blockCapBps, config.windowSeconds) = (0, 0);
        _reconfigure(vault, config, _roles());
        (perTx, perBlock, perWindow) = vault.capUsage();
        assertEq(perBlock.cap, 0);
        assertEq(perBlock.resetsAt, 0);
        assertEq(perWindow.cap, 0);
        assertEq(perWindow.resetsAt, 0);
    }
}
