// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {GuardedVault} from "../../src/firewall/demo/GuardedVault.sol";
import {ReentrancyAttacker} from "../../src/firewall/demo/ReentrancyAttacker.sol";
import {IDemoVault} from "../../src/firewall/demo/IDemoVault.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {GuardHarness} from "./utils/GuardHarness.sol";
import {CallbackAccount} from "./utils/Multicaller.sol";

/// @notice Initialization, validation, the configuration timelock, role changes and the kill switch.
contract GuardConfigTest is FirewallFixture {
    // ------------------------------------------------------------------ initialization

    function test_Init_EmitsAndStoresEverything() public {
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        IBreachZeroGuard.GuardConfig memory config = _config();
        address expected = vm.computeCreateAddress(governance, vm.getNonce(governance));

        vm.expectEmit(true, true, true, true, expected);
        emit IBreachZeroGuard.GuardInitialized(roles, config, CONFIG_DELAY);
        vm.prank(governance);
        GuardedVault fresh = new GuardedVault(feeRecipient, roles, config, CONFIG_DELAY);

        assertEq(address(fresh), expected);
        assertEq(keccak256(abi.encode(fresh.guardConfig())), keccak256(abi.encode(config)));
        assertEq(keccak256(abi.encode(fresh.guardRoles())), keccak256(abi.encode(roles)));
        assertEq(fresh.configDelay(), CONFIG_DELAY);
        assertEq(fresh.guardVersion(), "2");
        assertEq(fresh.guardedAssets(), 0);
        (bytes32 pendingHash, uint64 eta) = fresh.pendingConfig();
        assertEq(pendingHash, bytes32(0));
        assertEq(eta, 0);
    }

    function test_Init_ScopesOfTheDemoVault() public view {
        bytes32[] memory scopes = vault.guardScopes();
        assertEq(scopes.length, 3);
        assertEq(scopes[0], SCOPE_WITHDRAW);
        assertEq(scopes[1], SCOPE_DEPOSIT);
        assertEq(scopes[2], SCOPE_ADMIN);
        assertEq(vault.SCOPE_WITHDRAW(), bytes32("withdrawals"));
        assertEq(vault.SCOPE_DEPOSIT(), bytes32("deposits"));
        assertEq(vault.SCOPE_ADMIN(), bytes32("admin"));
        assertEq(vault.INV_SOLVENCY(), bytes32("solvency"));
        assertEq(vault.INV_ADMIN_AUTH(), bytes32("admin-auth"));
    }

    function test_Init_Twice_Reverts() public {
        GuardHarness harness = new GuardHarness();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        vm.expectRevert(IBreachZeroGuard.GuardAlreadyInitialized.selector);
        harness.init(_roles(), _config(), CONFIG_DELAY);
    }

    function test_Init_RejectsAnInvalidConfig() public {
        GuardHarness harness = new GuardHarness();
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.pauseCooldown = MAX_PAUSE - 1;
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigInvalid.selector, bytes32("pauseCooldown")));
        harness.init(_roles(), config, CONFIG_DELAY);
    }

    /// @dev The timelock is what the kill switch waits for. If an invariant is ever broken for
    ///      good, a timelock without an upper bound would leave the contract halted for as long.
    ///      And a timelock of nothing is no timelock: governance could switch the guard off in
    ///      the transaction that needs it off.
    function test_Init_BoundsTheConfigDelay() public {
        GuardHarness harness = new GuardHarness();
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigInvalid.selector, bytes32("configDelay")));
        harness.init(roles, _config(), 30 days + 1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigInvalid.selector, bytes32("configDelay")));
        harness.init(roles, _config(), 0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigInvalid.selector, bytes32("configDelay")));
        harness.init(roles, _config(), 1 hours - 1);
        harness.init(roles, _config(), 30 days);
        assertEq(harness.configDelay(), 30 days);

        harness = new GuardHarness();
        harness.init(roles, _config(), 1 hours);
        assertEq(harness.configDelay(), 1 hours);
    }

    /// @dev Before initialization the guard is off: the modifiers pass everything through and no
    ///      role exists, so nobody can pause, cancel or schedule anything.
    function test_Uninitialized_IsAPassThroughWithNoRoles() public {
        GuardHarness harness = new GuardHarness{value: 100 ether}();
        harness.pay(stranger, 90 ether);
        assertEq(stranger.balance, 90 ether);

        vm.expectRevert(IBreachZeroGuard.NotGuardian.selector);
        harness.guardianPause("harness", 1);
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
        harness.scheduleConfig(_config(), roles);
        vm.expectRevert(IBreachZeroGuard.NotVerdictSigner.selector);
        harness.approveHold(1, bytes32(0));
    }

    // ------------------------------------------------------------------ validation

    function _expectInvalid(
        IBreachZeroGuard.GuardConfig memory config,
        IBreachZeroGuard.GuardRoles memory roles,
        bytes32 reason
    ) private {
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigInvalid.selector, reason));
        vm.prank(governance);
        vault.scheduleConfig(config, roles);
    }

    function _expectValid(IBreachZeroGuard.GuardConfig memory config, IBreachZeroGuard.GuardRoles memory roles)
        private
    {
        vm.prank(governance);
        vault.scheduleConfig(config, roles);
    }

    function test_Validation_CapPercentages() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.txCapBps = 10_001;
        _expectInvalid(config, _roles(), "txCapBps");
        config = _config();
        config.blockCapBps = 10_001;
        _expectInvalid(config, _roles(), "blockCapBps");
        config = _config();
        config.windowCapBps = 10_001;
        _expectInvalid(config, _roles(), "windowCapBps");

        config = _config();
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (10_000, 10_000, 10_000);
        _expectValid(config, _roles());
        (config.txCapBps, config.blockCapBps, config.windowCapBps, config.windowSeconds) = (0, 0, 0, 0);
        _expectValid(config, _roles());
    }

    /// @dev All three caps are measured against the base of the window, so the window clock is
    ///      needed as soon as ANY of them is on, not only the window cap.
    function test_Validation_Window() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.windowSeconds = 0;
        _expectInvalid(config, _roles(), "windowSeconds");
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (1, 0, 0);
        _expectInvalid(config, _roles(), "windowSeconds");
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (0, 1, 0);
        _expectInvalid(config, _roles(), "windowSeconds");
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (0, 0, 1);
        _expectInvalid(config, _roles(), "windowSeconds");
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (0, 0, 0);
        _expectValid(config, _roles());

        config = _config();
        // A window that never ends would turn a used-up cap into a freeze.
        config.windowSeconds = 30 days + 1;
        _expectInvalid(config, _roles(), "windowSeconds");
        config.windowSeconds = 30 days;
        _expectValid(config, _roles());
    }

    /// @dev A threshold of zero is not "off", it is "everything": every outflow would need a hold.
    ///      Off is type(uint128).max.
    function test_Validation_Thresholds() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.holdThreshold = config.attestThreshold - 1;
        _expectInvalid(config, _roles(), "holdThreshold");
        config.holdThreshold = config.attestThreshold;
        _expectValid(config, _roles());

        config.attestThreshold = 0;
        _expectInvalid(config, _roles(), "attestThreshold");
        config.holdThreshold = 0;
        _expectInvalid(config, _roles(), "attestThreshold");
        config.attestThreshold = 1;
        _expectInvalid(config, _roles(), "holdThreshold");
        config.holdThreshold = 1;
        _expectValid(config, _roles());
        (config.attestThreshold, config.holdThreshold) = (type(uint128).max, type(uint128).max);
        _expectValid(config, _roles());
    }

    /// @dev A window can open on dust (at launch, or after everything left), and its base stays
    ///      for the whole window. Without a floor the caps of that window would be near zero.
    function test_Validation_CapFloor() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.capFloor = 0;
        _expectInvalid(config, _roles(), "capFloor");
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (1, 0, 0);
        _expectInvalid(config, _roles(), "capFloor");
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (0, 1, 0);
        _expectInvalid(config, _roles(), "capFloor");
        (config.txCapBps, config.blockCapBps, config.windowCapBps) = (0, 0, 1);
        _expectInvalid(config, _roles(), "capFloor");
        config.capFloor = 1;
        _expectValid(config, _roles());
        // With every cap off there is nothing for a floor to hold up.
        (config.windowCapBps, config.capFloor) = (0, 0);
        _expectValid(config, _roles());
    }

    function test_Validation_CapCeiling() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.capCeiling = config.capFloor - 1;
        _expectInvalid(config, _roles(), "capCeiling");
        config.capCeiling = 1;
        _expectInvalid(config, _roles(), "capCeiling");
        config.capCeiling = config.capFloor;
        _expectValid(config, _roles());
        config.capCeiling = type(uint128).max;
        _expectValid(config, _roles());
        config.capCeiling = 0; // none
        _expectValid(config, _roles());
    }

    function test_Validation_HoldDelays() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.holdDelay = 7 days + 1;
        config.forcedHoldDelay = 8 days;
        _expectInvalid(config, _roles(), "holdDelay");
        // A hold that could be finalized in the transaction that opened it would bypass every
        // cap and threshold, flash-loan round trips included.
        config.holdDelay = 0;
        _expectInvalid(config, _roles(), "holdDelay");
        config.holdDelay = 1;
        _expectValid(config, _roles());

        config = _config();
        config.forcedHoldDelay = 30 days + 1;
        _expectInvalid(config, _roles(), "forcedHoldDelay");
        // A forced hold may not be the faster way out.
        config.forcedHoldDelay = config.holdDelay - 1;
        _expectInvalid(config, _roles(), "forcedHoldDelay");

        config.holdDelay = 7 days;
        config.forcedHoldDelay = 30 days;
        _expectValid(config, _roles());
    }

    /// @dev The configuration no longer has a cancellation memory to get wrong: the forced hold
    ///      that follows a cancelled one is owed until it is taken, whatever the delays are. Here
    ///      with the longest ordinary delay validation accepts and an account that comes back
    ///      after a month.
    function test_Validation_NoCancelMemory_TheForcedHoldIsOwedUnderAnyConfiguration() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.holdDelay = 7 days;
        config.forcedHoldDelay = 7 days;
        _reconfigure(vault, config, _roles());

        vm.prank(alice);
        uint256 id = vault.requestWithdraw(1 ether);
        vm.warp(vault.getHold(id).releaseAt - 1);
        _cancelHold(vault, id, "x");

        vm.warp(vm.getBlockTimestamp() + 30 days);
        vm.roll(vm.getBlockNumber() + 1);
        (bool forced, uint32 delay) = vault.nextHoldTerms(alice);
        assertTrue(forced);
        assertEq(delay, 7 days);
        vm.prank(alice);
        assertTrue(vault.getHold(vault.requestWithdraw(1 ether)).forced);
    }

    /// @dev pauseCooldown >= maxPauseDuration is what keeps a scope open at least half the time.
    function test_Validation_Pause() public {
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.maxPauseDuration = 7 days + 1;
        config.pauseCooldown = 7 days + 1;
        _expectInvalid(config, _roles(), "maxPauseDuration");

        config = _config();
        config.pauseCooldown = config.maxPauseDuration - 1;
        _expectInvalid(config, _roles(), "pauseCooldown");

        config.maxPauseDuration = 7 days;
        config.pauseCooldown = 7 days;
        _expectValid(config, _roles());
    }

    function test_Validation_RolesMayNotBeEmpty() public {
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        roles.governance = address(0);
        _expectInvalid(_config(), roles, "governance");
        roles = _roles();
        roles.verdictSigner = address(0);
        _expectInvalid(_config(), roles, "verdictSigner");
        roles = _roles();
        roles.guardian = address(0);
        _expectInvalid(_config(), roles, "guardian");
    }

    function test_Validation_AttesterSet() public {
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        roles.attesters = new address[](0);
        _expectInvalid(_config(), roles, "attesters");

        roles.attesters = new address[](17);
        for (uint160 i = 0; i < 17; ++i) {
            roles.attesters[i] = address(i + 1);
        }
        _expectInvalid(_config(), roles, "attesters");

        // zero address
        roles.attesters = new address[](2);
        (roles.attesters[0], roles.attesters[1]) = (address(0), address(5));
        _expectInvalid(_config(), roles, "attesters");
        // not ascending
        (roles.attesters[0], roles.attesters[1]) = (address(6), address(5));
        _expectInvalid(_config(), roles, "attesters");
        // duplicate
        (roles.attesters[0], roles.attesters[1]) = (address(5), address(5));
        _expectInvalid(_config(), roles, "attesters");

        (roles.attesters[0], roles.attesters[1]) = (address(5), address(6));
        roles.attesterQuorum = 0;
        _expectInvalid(_config(), roles, "attesterQuorum");
        roles.attesterQuorum = 3;
        _expectInvalid(_config(), roles, "attesterQuorum");
        roles.attesterQuorum = 2;
        _expectValid(_config(), roles);

        roles.attesters = new address[](16);
        for (uint160 i = 0; i < 16; ++i) {
            roles.attesters[i] = address(i + 1);
        }
        roles.attesterQuorum = 16;
        _expectValid(_config(), roles);
    }

    // ------------------------------------------------------------------ schedule, apply, cancel

    function _changed() private pure returns (IBreachZeroGuard.GuardConfig memory config) {
        config = _config();
        config.attestThreshold = 1 ether;
        config.holdThreshold = 2 ether;
        config.holdDelay = 600;
        config.capFloor = 3 ether;
    }

    function test_Schedule_OnlyGovernance() public {
        address[4] memory others = [attester, verdictSigner, guardian, stranger];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
            vm.prank(others[i]);
            vault.scheduleConfig(_changed(), _roles());
        }
    }

    function test_Schedule_StoresTheHashAndTheEta() public {
        IBreachZeroGuard.GuardConfig memory config = _changed();
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        bytes32 configHash = keccak256(abi.encode(config, roles));
        uint64 eta = uint64(vm.getBlockTimestamp()) + CONFIG_DELAY;

        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.ConfigScheduled(configHash, eta, config, roles);
        vm.prank(governance);
        vault.scheduleConfig(config, roles);

        (bytes32 pendingHash, uint64 pendingEta) = vault.pendingConfig();
        assertEq(pendingHash, configHash);
        assertEq(pendingEta, eta);
        // Nothing changed yet.
        assertEq(vault.guardConfig().attestThreshold, T1);
    }

    function test_Apply_WaitsOutTheDelay_ThenAnyoneMayApply() public {
        IBreachZeroGuard.GuardConfig memory config = _changed();
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        vm.prank(governance);
        vault.scheduleConfig(config, roles);
        uint64 eta = uint64(vm.getBlockTimestamp()) + CONFIG_DELAY;

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigNotReady.selector, eta));
        vm.prank(governance);
        vault.applyConfig(config, roles);

        vm.warp(eta - 1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigNotReady.selector, eta));
        vault.applyConfig(config, roles);

        vm.warp(eta);
        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.ConfigApplied(keccak256(abi.encode(config, roles)));
        vm.prank(stranger);
        vault.applyConfig(config, roles);

        assertEq(keccak256(abi.encode(vault.guardConfig())), keccak256(abi.encode(config)));
        (bytes32 pendingHash, uint64 pendingEta) = vault.pendingConfig();
        assertEq(pendingHash, bytes32(0));
        assertEq(pendingEta, 0);
        // The delay itself is not part of the configuration and stays.
        assertEq(vault.configDelay(), CONFIG_DELAY);

        // Applied once.
        vm.expectRevert(IBreachZeroGuard.ConfigNotScheduled.selector);
        vault.applyConfig(config, roles);
    }

    function test_Apply_NothingScheduled_Reverts() public {
        vm.expectRevert(IBreachZeroGuard.ConfigNotScheduled.selector);
        vault.applyConfig(_changed(), _roles());
    }

    function test_Apply_DifferentArguments_Revert() public {
        vm.prank(governance);
        vault.scheduleConfig(_changed(), _roles());
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);

        IBreachZeroGuard.GuardConfig memory other = _changed();
        other.attestThreshold = 0;
        vm.expectRevert(IBreachZeroGuard.ConfigMismatch.selector);
        vault.applyConfig(other, _roles());

        IBreachZeroGuard.GuardRoles memory otherRoles = _roles();
        otherRoles.guardian = stranger;
        vm.expectRevert(IBreachZeroGuard.ConfigMismatch.selector);
        vault.applyConfig(_changed(), otherRoles);

        // The attester array is part of the hash.
        otherRoles = _roles();
        otherRoles.attesters[0] = stranger;
        vm.expectRevert(IBreachZeroGuard.ConfigMismatch.selector);
        vault.applyConfig(_changed(), otherRoles);
    }

    function test_Schedule_Again_ReplacesThePendingChangeAndRestartsTheDelay() public {
        vm.prank(governance);
        vault.scheduleConfig(_changed(), _roles());
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY - 1);

        IBreachZeroGuard.GuardConfig memory second = _changed();
        second.attestThreshold = 2 ether;
        vm.prank(governance);
        vault.scheduleConfig(second, _roles());
        uint64 eta = uint64(vm.getBlockTimestamp()) + CONFIG_DELAY;

        vm.warp(vm.getBlockTimestamp() + 1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigNotReady.selector, eta));
        vault.applyConfig(second, _roles());

        vm.warp(eta);
        vm.expectRevert(IBreachZeroGuard.ConfigMismatch.selector);
        vault.applyConfig(_changed(), _roles());
        vault.applyConfig(second, _roles());
        assertEq(vault.guardConfig().attestThreshold, 2 ether);
    }

    function test_Cancel() public {
        vm.expectRevert(IBreachZeroGuard.ConfigNotScheduled.selector);
        vm.prank(governance);
        vault.cancelConfig();

        vm.prank(governance);
        vault.scheduleConfig(_changed(), _roles());

        vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
        vm.prank(stranger);
        vault.cancelConfig();

        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.ConfigCancelled(keccak256(abi.encode(_changed(), _roles())));
        vm.prank(governance);
        vault.cancelConfig();

        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.expectRevert(IBreachZeroGuard.ConfigNotScheduled.selector);
        vault.applyConfig(_changed(), _roles());
        assertEq(vault.guardConfig().attestThreshold, T1);
    }

    /// @dev A change that is due cannot be applied from inside a guarded call.
    function test_Apply_FromInsideAGuardedCall_Reverts() public {
        CallbackAccount account = new CallbackAccount();
        vm.deal(address(account), 10 ether);
        account.call(address(vault), 2 ether, abi.encodeCall(VaultCore.deposit, ()));
        vm.prank(governance);
        vault.scheduleConfig(_changed(), _roles());
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.roll(vm.getBlockNumber() + 1);

        account.arm(address(vault), abi.encodeCall(IBreachZeroGuard.applyConfig, (_changed(), _roles())));
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        account.call(address(vault), 0, _withdrawData(1 ether));
    }

    // ------------------------------------------------------------------ role changes

    function test_RoleChange_TakesEffectWhenApplied() public {
        IBreachZeroGuard.GuardRoles memory next;
        next.governance = makeAddr("governance2");
        next.verdictSigner = makeAddr("verdict2");
        next.guardian = makeAddr("guardian2");
        next.attesters = new address[](1);
        next.attesters[0] = spare;
        next.attesterQuorum = 1;

        vm.prank(governance);
        vault.scheduleConfig(_config(), next);

        // Until it is applied the old roles are in charge.
        vm.prank(guardian);
        vault.guardianPause(SCOPE_DEPOSIT, 60);

        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.roll(vm.getBlockNumber() + 1);
        vault.applyConfig(_config(), next);
        assertEq(keccak256(abi.encode(vault.guardRoles())), keccak256(abi.encode(next)));

        // guardian
        vm.expectRevert(IBreachZeroGuard.NotGuardian.selector);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, 60);
        vm.prank(next.guardian);
        vault.guardianPause(SCOPE_WITHDRAW, 60);
        vm.prank(next.governance);
        vault.unpause(SCOPE_WITHDRAW);

        // governance
        vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
        vm.prank(governance);
        vault.scheduleConfig(_config(), _roles());
        vm.prank(next.governance);
        vault.scheduleConfig(_config(), _roles());

        // verdict signer
        vm.prank(alice);
        uint256 id = vault.requestWithdraw(1 ether);
        bytes32 holdDigest = vault.holdDigest(id);
        vm.expectRevert(IBreachZeroGuard.NotVerdictSigner.selector);
        vm.prank(verdictSigner);
        vault.approveHold(id, holdDigest);
        vm.prank(next.verdictSigner);
        vault.approveHold(id, holdDigest);

        // attester: the old key no longer signs for this vault, the new one does
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory oldSignature) = _attest(address(vault), alice, data, 0);
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vm.prank(alice);
        vault.attestedCall(att, oldSignature, data);
        vm.prank(alice);
        vault.attestedCall(att, _sign(spareKey, _digest(att)), data);
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT - 1 ether - 6 ether);
    }

    // ------------------------------------------------------------------ kill switch

    /// @dev Disabling the guard is an ordinary, timelocked configuration change. "Off" means off:
    ///      the modifiers pass everything through, so the vulnerable code underneath is as
    ///      exploitable as on the open twin. The reentrancy drain below succeeds.
    function test_KillSwitch_MakesTheGuardAPassThrough_TheExploitsWorkAgain() public {
        vm.prank(attacker);
        ReentrancyAttacker thief = new ReentrancyAttacker(IDemoVault(address(vault)));
        vm.prank(attacker);
        thief.prime{value: 10 ether}();
        _nextBlock();

        // While the guard is on, the drain reverts.
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vm.prank(attacker);
        thief.attack();

        IBreachZeroGuard.GuardConfig memory off = _config();
        off.enabled = false;
        vm.prank(governance);
        vault.scheduleConfig(off, _roles());

        // Scheduled is not applied: the kill switch waits out the delay like everything else.
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vm.prank(attacker);
        thief.attack();

        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.roll(vm.getBlockNumber() + 1);
        vault.applyConfig(off, _roles());
        assertFalse(vault.guardConfig().enabled);

        uint256 before = address(vault).balance;
        vm.prank(attacker);
        thief.attack();
        assertEq(address(vault).balance, 0, "the whole vault is gone");
        assertEq(address(thief).balance, before - _fee(before));
        assertEq(thief.reentries(), 20);
    }

    function test_KillSwitch_NoThresholdsNoCapsNoPause() public {
        vm.prank(alice);
        uint256 id = vault.requestWithdraw(5 ether);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);

        IBreachZeroGuard.GuardConfig memory off = _config();
        off.enabled = false;
        _reconfigure(vault, off, _roles());
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);

        // 100 ETH in one call: far above both thresholds and every cap, and the scope is paused.
        uint256 balance = whale.balance;
        vm.prank(whale);
        vault.withdraw(100 ether);
        assertEq(whale.balance, balance + 100 ether - _fee(100 ether));

        // Holds opened before keep working, paused scope or not.
        balance = alice.balance;
        vault.finalizeHold(id);
        assertEq(alice.balance, balance + 5 ether - _fee(5 ether));

        // A privileged function no longer needs an attestation. Its own access control remains.
        vm.prank(governance);
        vault.setFee(100);
        assertEq(vault.feeBps(), 100);
        vm.expectRevert(VaultCore.NotOwner.selector);
        vm.prank(stranger);
        vault.setFee(0);
    }

    function test_KillSwitch_CanBeTurnedBackOn() public {
        IBreachZeroGuard.GuardConfig memory off = _config();
        off.enabled = false;
        _reconfigure(vault, off, _roles());
        _reconfigure(vault, _config(), _roles());

        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, whale, VaultCore.withdraw.selector)
        );
        vm.prank(whale);
        vault.withdraw(10 ether);
    }
}
