// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {LayoutProbe} from "./utils/LayoutProbe.sol";

/// @notice The guard keeps its state out of the way of the contract that inherits it.
/// @dev `LayoutProbe` declares ordinary state and a `transient` variable both before and after
///      the guard in its inheritance list. Its own variables must sit in slots 0 to 4 exactly as
///      if the guard were not there, keep their values across everything the guard writes, and
///      nothing of the guard may show up in the slots that follow.
contract GuardLayoutTest is FirewallFixture {
    uint256 internal constant HOST_SLOTS = 5;
    uint256 internal constant SCANNED_SLOTS = 64;

    LayoutProbe internal probe;

    function setUp() public override {
        super.setUp();
        probe = new LayoutProbe{value: 100 ether}(_roles(), _config(), CONFIG_DELAY);
        _nextBlock();
    }

    function _slot(uint256 index) private view returns (bytes32) {
        return vm.load(address(probe), bytes32(index));
    }

    function _assertHostLayout() private view {
        assertEq(_slot(0), bytes32(uint256(0xA11CE)), "slot0");
        assertEq(_slot(1), bytes32(uint256(0xB0B)), "slot1");
        assertEq(_slot(2), bytes32(0), "slot2 is the base of a mapping");
        assertEq(_slot(3), keccak256("after the guard"), "slot3");
        assertEq(_slot(4), bytes32((uint256(5) << 128) | 4), "slot4");
        for (uint256 i = HOST_SLOTS; i < SCANNED_SLOTS; ++i) {
            assertEq(_slot(i), bytes32(0), "a low slot the host does not own is not empty");
        }
        assertEq(probe.slot0(), 0xA11CE);
        assertEq(probe.slot1(), address(0xB0B));
        assertEq(probe.slot3(), keccak256("after the guard"));
        assertEq(probe.slot4a(), 4);
        assertEq(probe.slot4b(), 5);
    }

    function test_Layout_GuardStateLivesAtItsNamespacedSlot() public view {
        bytes32 expected = keccak256(abi.encode(uint256(keccak256("breachzero.guard.storage.v2")) - 1))
            & ~bytes32(uint256(0xff));
        assertEq(GUARD_STORAGE_SLOT, expected);

        // The first slot of the struct is the packed hot configuration: `enabled` is its lowest
        // byte, `banSameBlockRoundTrip` the next, then the three cap percentages.
        uint256 hot = uint256(vm.load(address(probe), GUARD_STORAGE_SLOT));
        assertEq(hot & 0xff, 1, "enabled");
        assertEq((hot >> 8) & 0xff, 1, "banSameBlockRoundTrip");
        assertEq((hot >> 16) & 0xffff, TX_CAP_BPS);
        assertEq((hot >> 32) & 0xffff, BLOCK_CAP_BPS);
        assertEq((hot >> 48) & 0xffff, WINDOW_CAP_BPS);
        assertEq((hot >> 64) & 0xffffffff, WINDOW);
        assertEq((hot >> 96) & 0xffffffff, 0, "pause horizon: nothing was ever paused");
        assertEq(hot >> 128, T1, "attestThreshold shares the slot");
        // Second slot: holdThreshold, alone. Third: capFloor and capCeiling.
        assertEq(uint256(vm.load(address(probe), bytes32(uint256(GUARD_STORAGE_SLOT) + 1))), T2);
        uint256 bounds = uint256(vm.load(address(probe), bytes32(uint256(GUARD_STORAGE_SLOT) + 2)));
        assertEq(bounds & type(uint128).max, CAP_FLOOR);
        assertEq(bounds >> 128, 0, "no ceiling in the demo configuration");
    }

    function test_Layout_HostStorageIsUntouchedByInitialization() public view {
        _assertHostLayout();
    }

    /// @dev Everything the guard writes to storage: an account's inflow record and credit, the
    ///      window, the usage counters, a nonce, holds with their totals, the forced-hold mark, a
    ///      pause, a scheduled and an applied configuration.
    function test_Layout_HostStorageIsUntouchedByGuardedCalls() public {
        vm.prank(alice);
        probe.take{value: 3 ether}();
        _nextBlock();
        vm.prank(alice);
        probe.pay(alice, 1 ether);
        _attestedCall(address(probe), alice, abi.encodeCall(LayoutProbe.pay, (alice, 6 ether)), 0);

        vm.prank(alice);
        uint256 id = probe.hold(2 ether);
        _cancelHold(probe, id, "x");
        vm.prank(alice);
        id = probe.hold(2 ether);
        _approveHold(probe, id);
        probe.finalizeHold(id);
        vm.prank(alice);
        id = probe.hold(1 ether);
        vm.prank(alice);
        probe.cancelOwnHold(id);

        vm.prank(guardian);
        probe.guardianPause("probe", 60);
        vm.prank(governance);
        probe.unpause("probe");

        IBreachZeroGuard.GuardConfig memory config = _config();
        config.capFloor = 1 ether;
        _reconfigure(probe, config, _roles());
        vm.prank(governance);
        probe.scheduleConfig(_config(), _roles());

        // The host's own mapping took alice's deposit and the two cancelled holds; nothing else
        // moved.
        assertEq(probe.slot2(alice), 3 ether + 2 ether + 1 ether);
        _assertHostLayout();
        (, IBreachZeroGuard.CapUsage memory perBlock,) = probe.capUsage();
        assertEq(perBlock.used, 0, "the guard's own state is elsewhere and intact");
        assertEq(probe.guardConfig().capFloor, 1 ether);
        assertTrue(probe.nonceUsed(1));
    }

    /// @dev The host's `transient` variables occupy transient slots 0 and 1. Two guarded calls
    ///      inside the same transaction (lock, outflow accumulators, last seen balance) leave them
    ///      as they were.
    function test_Layout_HostTransientStateIsUntouched() public {
        (uint256 before_, uint256 after_) = probe.transientRoundTrip(stranger, 1 ether);
        assertEq(before_, 0x1111);
        assertEq(after_, 0x2222);
        assertEq(stranger.balance, 2 ether);
        (, IBreachZeroGuard.CapUsage memory perBlock,) = probe.capUsage();
        assertEq(perBlock.used, 2 ether, "both calls went through the guard");
    }
}
