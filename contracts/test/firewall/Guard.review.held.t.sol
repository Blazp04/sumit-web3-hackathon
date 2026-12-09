// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {GuardedVault} from "../../src/firewall/demo/GuardedVault.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {GuardHarness} from "./utils/GuardHarness.sol";
import {Donor, Reenterer} from "./utils/ReviewHelpers.sol";

/// @notice The reviewer's list of things that were attacked and held, kept as tests so that they
///         go on holding: each one passes because the guard does what it says. (The 104-bit
///         counters from the same list are in `Guard.review.caps.t.sol`.)
contract GuardReviewHeldTest is FirewallFixture {
    // ------------------------------------------------------------------ attestedCall and value

    function test_Held_AttestedCall_ValueIsCreditedOnce_AlsoWhenNested() public {
        bytes memory dep = abi.encodeCall(VaultCore.deposit, ());
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, dep, 1 ether);

        uint256 balanceBefore = address(vault).balance;
        vm.prank(alice);
        vault.attestedCall{value: 1 ether}(att, signature, dep);
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT + 1 ether);
        assertEq(address(vault).balance, balanceBefore + 1 ether);

        // attestedCall(attestedCall(deposit)): still one credit for one payment.
        bytes memory nested = abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, dep));
        vm.prank(alice);
        vault.attestedCall{value: 1 ether}(att, signature, nested);
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT + 2 ether);
        assertEq(address(vault).balance, balanceBefore + 2 ether);
        assertEq(vault.totalDeposits(), TVL + 2 ether);

        // And the guard's own inflow credit is the 2 ETH that arrived: the third ETH out is counted.
        _nextBlock();
        vm.prank(alice);
        vault.withdraw(2 ether);
        (,, IBreachZeroGuard.CapUsage memory perWindow) = vault.capUsage();
        assertEq(perWindow.used, 0);
        vm.prank(alice);
        vault.withdraw(1 ether);
        (,, perWindow) = vault.capUsage();
        assertEq(perWindow.used, 1 ether);
    }

    function test_Held_AttestedCall_ValueIntoANonPayableFunction_Reverts() public {
        bytes memory data = _withdrawData(1 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, data, 1 ether);
        vm.expectRevert();
        vm.prank(alice);
        vault.attestedCall{value: 1 ether}(att, signature, data);
    }

    function test_Held_Attestation_BoundToExactCalldata_TrailingByteDoesNotMatch() public {
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, data, 0);
        bytes memory padded = abi.encodePacked(data, bytes1(0));
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, alice, VaultCore.withdraw.selector)
        );
        vm.prank(alice);
        vault.attestedCall(att, signature, padded);
    }

    // ------------------------------------------------------------------ reentrancy, every entry point

    uint256 internal constant PAYLOADS = 11;

    function _payloads(IBreachZeroGuard.GuardConfig memory config, IBreachZeroGuard.GuardRoles memory roles, address who)
        private
        returns (bytes[] memory payloads)
    {
        bytes memory w = _withdrawData(1 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), who, w, 0);
        payloads = new bytes[](PAYLOADS);
        payloads[0] = w;
        payloads[1] = abi.encodeCall(VaultCore.deposit, ());
        payloads[2] = abi.encodeCall(GuardedVault.requestWithdraw, (1 ether));
        payloads[3] = abi.encodeCall(VaultCore.claimLoyaltyRebate, ());
        payloads[4] = abi.encodeCall(VaultCore.setFeeRecipient, (who));
        payloads[5] = abi.encodeCall(IBreachZeroGuard.finalizeHold, (1));
        payloads[6] = abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, w));
        payloads[7] = abi.encodeCall(IBreachZeroGuard.applyConfig, (config, roles));
        payloads[8] = abi.encodeCall(IBreachZeroGuard.finalizeHold, (2));
        payloads[9] = abi.encodeCall(IBreachZeroGuard.cancelOwnHold, (3));
        payloads[10] = abi.encodeCall(IBreachZeroGuard.finalizeHold, (3));
    }

    /// @notice From inside the payout of a direct withdrawal AND from inside the payout of a
    ///         released hold, every state-changing entry point answers `GuardReentrancy`,
    ///         `applyConfig` of a change that is ready and the account's own `cancelOwnHold`
    ///         included.
    function test_Held_Reentrancy_FromBothPayoutPaths_IntoEveryEntryPoint() public {
        Reenterer thief = new Reenterer();
        vm.deal(address(thief), 20 ether);
        thief.run(address(vault), 20 ether, abi.encodeCall(VaultCore.deposit, ()));
        thief.run(address(vault), 0, abi.encodeCall(GuardedVault.requestWithdraw, (2 ether))); // hold 1
        thief.run(address(vault), 0, abi.encodeCall(GuardedVault.requestWithdraw, (2 ether))); // hold 2
        thief.run(address(vault), 0, abi.encodeCall(GuardedVault.requestWithdraw, (2 ether))); // hold 3

        // A configuration change (the kill switch) that is scheduled and ready.
        IBreachZeroGuard.GuardConfig memory off = _config();
        off.enabled = false;
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        vm.prank(governance);
        vault.scheduleConfig(off, roles);
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.roll(vm.getBlockNumber() + 1);

        // 1. from the payout of a direct withdrawal
        thief.arm(address(vault), _payloads(off, roles, address(thief)));
        thief.run(address(vault), 0, _withdrawData(1 ether));
        assertEq(thief.outcomeCount(), PAYLOADS);
        for (uint256 i = 0; i < PAYLOADS; ++i) {
            assertEq(thief.outcomes(i), IBreachZeroGuard.GuardReentrancy.selector, "direct payout");
        }

        // 2. from the payout of a released hold
        thief.arm(address(vault), _payloads(off, roles, address(thief)));
        vault.finalizeHold(1);
        assertEq(thief.outcomeCount(), PAYLOADS);
        for (uint256 i = 0; i < PAYLOADS; ++i) {
            assertEq(thief.outcomes(i), IBreachZeroGuard.GuardReentrancy.selector, "hold payout");
        }
        assertTrue(vault.guardConfig().enabled);
        assertEq(vault.balanceOf(address(thief)), 20 ether - 6 ether - 1 ether);
        assertEq(uint8(vault.getHold(3).status), uint8(IBreachZeroGuard.HoldStatus.Pending));
    }

    // ------------------------------------------------------------------ measured outflow

    /// @notice ETH forced back into the vault in the middle of a withdrawal lowers the measured
    ///         outflow by exactly what the sender gave away: the guard measures what the contract
    ///         lost. The donor's 30 ETH withdrawal (which would need a hold) passes as a 4 ETH
    ///         one, and the donor is 26 ETH poorer for it. Nothing to gain.
    function test_Held_MidCallDonation_OnlyHidesWhatTheAttackerGivesAway() public {
        Donor donor = new Donor();
        vm.deal(address(donor), 40 ether);
        donor.run(address(vault), 40 ether, abi.encodeCall(VaultCore.deposit, ()));
        _nextWindow(); // old money, so that what it takes out is counted

        donor.setGiveBack(26 ether);
        uint256 vaultBefore = address(vault).balance;
        donor.run(address(vault), 0, _withdrawData(30 ether));
        assertEq(vaultBefore - address(vault).balance, 4 ether, "the vault lost 4 ETH");
        assertEq(vault.balanceOf(address(donor)), 10 ether, "the donor's claim fell by 30 ETH");
        assertEq(address(donor).balance, 30 ether - _fee(30 ether) - 26 ether, "and it holds 3.85 ETH for it");
        (, IBreachZeroGuard.CapUsage memory perBlock,) = vault.capUsage();
        assertEq(perBlock.used, 4 ether);
    }

    // ------------------------------------------------------------------ signatures

    function test_Held_Signatures_MalleableTwinAndOddVAreRejected() public {
        bytes memory data = _withdrawData(6 ether);
        IBreachZeroGuard.Attestation memory att = _attestation(address(vault), alice, data, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(attesterKey, _digest(att));

        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes memory twin = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        assertEq(ecrecover(_digest(att), v == 27 ? 28 : 27, r, bytes32(n - uint256(s))), attester, "a valid twin");
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vault.stageAttestation(att, twin);

        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vault.stageAttestation(att, abi.encodePacked(r, s, v - 27));

        // EIP-2098 compact form (64 bytes) is not accepted either.
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vault.stageAttestation(att, abi.encodePacked(r, s));

        vault.stageAttestation(att, abi.encodePacked(r, s, v));
    }

    // ------------------------------------------------------------------ configuration hash

    uint256 internal constant FIELDS = 20;

    function _mutate(IBreachZeroGuard.GuardConfig memory c, IBreachZeroGuard.GuardRoles memory r, uint256 field)
        private
        pure
    {
        if (field == 0) c.enabled = !c.enabled;
        else if (field == 1) c.banSameBlockRoundTrip = !c.banSameBlockRoundTrip;
        else if (field == 2) c.txCapBps += 1;
        else if (field == 3) c.blockCapBps += 1;
        else if (field == 4) c.windowCapBps += 1;
        else if (field == 5) c.windowSeconds += 1;
        else if (field == 6) c.holdDelay += 1;
        else if (field == 7) c.forcedHoldDelay += 1;
        else if (field == 8) c.maxPauseDuration -= 1;
        else if (field == 9) c.pauseCooldown += 1;
        else if (field == 10) c.attestThreshold += 1;
        else if (field == 11) c.holdThreshold += 1;
        else if (field == 12) c.capFloor += 1;
        else if (field == 13) c.capCeiling += 1;
        else if (field == 14) r.governance = address(uint160(r.governance) + 1);
        else if (field == 15) r.verdictSigner = address(uint160(r.verdictSigner) + 1);
        else if (field == 16) r.guardian = address(uint160(r.guardian) + 1);
        else if (field == 17) r.attesters[0] = address(uint160(r.attesters[0]) + 1);
        else if (field == 18) r.attesterQuorum = 2;
        else {
            address[] memory more = new address[](2);
            more[0] = r.attesters[0];
            more[1] = address(type(uint160).max);
            r.attesters = more;
        }
    }

    /// @notice Every field of the configuration (all fourteen, the new ceiling included) and of
    ///         the roles is covered by the scheduled hash: changing any one of them between
    ///         schedule and apply is `ConfigMismatch`.
    function test_Held_ConfigHash_CoversEveryField() public {
        vm.prank(governance);
        vault.scheduleConfig(_config(), _roles());
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        for (uint256 field = 0; field < FIELDS; ++field) {
            IBreachZeroGuard.GuardConfig memory c = _config();
            IBreachZeroGuard.GuardRoles memory r = _roles();
            _mutate(c, r, field);
            assertTrue(keccak256(abi.encode(c, r)) != keccak256(abi.encode(_config(), _roles())), "not mutated");
            vm.expectRevert(IBreachZeroGuard.ConfigMismatch.selector);
            vault.applyConfig(c, r);
        }
        vault.applyConfig(_config(), _roles());
    }

    /// @notice And every field comes back out of `guardConfig()` as it went in.
    function test_Held_GuardConfig_RoundTripsEveryField() public {
        IBreachZeroGuard.GuardConfig memory c = IBreachZeroGuard.GuardConfig({
            enabled: true,
            banSameBlockRoundTrip: false,
            txCapBps: 11,
            blockCapBps: 12,
            windowCapBps: 13,
            windowSeconds: 14,
            holdDelay: 15,
            forcedHoldDelay: 16,
            maxPauseDuration: 17,
            pauseCooldown: 18,
            attestThreshold: 19,
            holdThreshold: 20,
            capFloor: 21,
            capCeiling: 22
        });
        _reconfigure(vault, c, _roles());
        assertEq(keccak256(abi.encode(vault.guardConfig())), keccak256(abi.encode(c)));
        IBreachZeroGuard.GuardConfig memory read = vault.guardConfig();
        assertEq(read.capFloor, 21);
        assertEq(read.capCeiling, 22);
        assertEq(read.holdThreshold, 20);
        assertEq(read.pauseCooldown, 18);
    }

    // ------------------------------------------------------------------ pause duty cycle

    /// @notice A guardian that pauses as often and as long as it is allowed to, with or without
    ///         lifting pauses early, never keeps the scope paused for more than half of the
    ///         elapsed time (plus one cooldown of slack for the cut-off at the end).
    function testFuzz_Held_PauseDutyCycle(uint256 seed) public {
        uint256 start = vm.getBlockTimestamp();
        uint256 pausedSeconds;
        for (uint256 i = 0; i < 80; ++i) {
            seed = uint256(keccak256(abi.encode(seed, i)));
            uint256 now_ = vm.getBlockTimestamp();
            uint32 duration = seed % 4 == 0 ? uint32(seed >> 8) % (MAX_PAUSE + 1) : MAX_PAUSE;
            vm.prank(guardian);
            try vault.guardianPause(SCOPE_WITHDRAW, duration) {} catch {}
            if (seed % 7 == 0) {
                vm.prank(guardian);
                vault.unpause(SCOPE_WITHDRAW);
            }
            uint256 step = 1 + (seed >> 40) % (2 * uint256(MAX_PAUSE));
            uint256 until = vault.pausedUntil(SCOPE_WITHDRAW);
            if (until > now_) pausedSeconds += (until < now_ + step ? until : now_ + step) - now_;
            vm.warp(now_ + step);
        }
        uint256 elapsed = vm.getBlockTimestamp() - start;
        assertLe(pausedSeconds * 2, elapsed + PAUSE_COOLDOWN);
    }

    // ------------------------------------------------------------------ pauses and holds across a change

    function test_Held_PausesAndHoldsSurviveAConfigurationAndRoleChange() public {
        vm.prank(alice);
        uint256 id = vault.requestWithdraw(10 ether);
        IBreachZeroGuard.Hold memory before = vault.getHold(id);
        bytes32 digest = vault.holdDigest(id);

        // New delays, new verdict signer, new guardian; applied while a pause is in force.
        IBreachZeroGuard.GuardConfig memory config = _config();
        config.holdDelay = 1;
        config.forcedHoldDelay = 1;
        config.maxPauseDuration = 10;
        config.pauseCooldown = 10;
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        roles.verdictSigner = spare;
        roles.guardian = spare;
        vm.prank(governance);
        vault.scheduleConfig(config, roles);
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY - 10);
        vm.prank(guardian);
        vault.guardianPause(SCOPE_WITHDRAW, MAX_PAUSE);
        vm.warp(vm.getBlockTimestamp() + 10);
        vault.applyConfig(config, roles);

        IBreachZeroGuard.Hold memory afterChange = vault.getHold(id);
        assertEq(afterChange.releaseAt, before.releaseAt, "the hold keeps the delay it was opened with");
        assertEq(vault.holdDigest(id), digest, "and it is still the same hold");
        uint64 until = vault.pausedUntil(SCOPE_WITHDRAW);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ScopeIsPaused.selector, SCOPE_WITHDRAW, until));
        vault.finalizeHold(id);
        // The new guardian inherits the cooldown of the old one.
        vm.expectRevert(
            abi.encodeWithSelector(
                IBreachZeroGuard.PauseCoolingDown.selector, SCOPE_WITHDRAW, vault.pauseAvailableAt(SCOPE_WITHDRAW)
            )
        );
        vm.prank(spare);
        vault.guardianPause(SCOPE_WITHDRAW, 10);

        vm.warp(until);
        vault.finalizeHold(id);
    }

    /// @notice A forced-hold entitlement survives a configuration and role change too: it is the
    ///         account's, not the verdict signer's.
    function test_Held_TheForcedEntitlementSurvivesAConfigurationAndRoleChange() public {
        vm.prank(alice);
        uint256 id = vault.requestWithdraw(10 ether);
        _cancelHold(vault, id, "risk");

        IBreachZeroGuard.GuardConfig memory config = _config();
        config.forcedHoldDelay = 2 * FORCED_HOLD_DELAY;
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        roles.verdictSigner = spare;
        _reconfigure(vault, config, roles);

        (bool forced, uint32 delay) = vault.nextHoldTerms(alice);
        assertTrue(forced);
        assertEq(delay, 2 * FORCED_HOLD_DELAY, "at the delay in force when the hold is opened");
        vm.prank(alice);
        id = vault.requestWithdraw(10 ether);
        bytes32 digest = vault.holdDigest(id);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotCancellable.selector, id));
        vm.prank(spare);
        vault.cancelHold(id, "again", digest);
    }

    // ------------------------------------------------------------------ attestedCall into a nested guarded call

    function test_Held_AttestedCall_IntoANestedGuardedCall_HitsTheLock() public {
        GuardHarness harness = new GuardHarness{value: 10 ether}();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        bytes memory data = abi.encodeCall(GuardHarness.nested, ());
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(harness), alice, data, 0);
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vm.prank(alice);
        harness.attestedCall(att, signature, data);
    }
}
