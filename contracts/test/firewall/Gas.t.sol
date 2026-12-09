// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";

import {GuardedVault} from "../../src/firewall/demo/GuardedVault.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";

/// @notice What the guard costs: gas of the same call on `OpenVault` and on `GuardedVault`.
/// @dev Numbers are whole-transaction gas as isolation mode reports it (intrinsic 21,000 and
///      calldata included, cold storage at the start of every call). Run with `-vv` to see the
///      table:  FOUNDRY_PROFILE=firewall forge test --match-contract GasComparisonTest -vv
///
///      "Steady state" means the guard's window, its usage counters and the member's account
///      record have been written before, which is the case for every call after the first few.
///      The first guarded call of each outflow window also opens that window (one more storage
///      write and two more reads, once per window); the "first outflow ever" row includes it.
contract GasComparisonTest is FirewallFixture {
    function _used() private view returns (uint256) {
        return vm.lastFrameGas().gasTotalUsed;
    }

    function _row(string memory label, uint256 openGas, uint256 guardedGas) private pure {
        if (openGas == 0) {
            console2.log(string.concat(label, " | open: n/a | guarded: %s"), guardedGas);
        } else {
            console2.log(
                string.concat(label, " | open: %s | guarded: %s | overhead: %s"), openGas, guardedGas, guardedGas - openGas
            );
        }
    }

    function test_Gas_OpenVersusGuarded() public {
        uint256 openGas;
        uint256 guardedGas;
        address carol = makeAddr("carol");
        vm.deal(carol, 100 ether);

        // Bring the guarded twin to steady state: one outflow has opened the window and written
        // the usage counters.
        vm.prank(bob);
        vault.withdraw(1 ether);
        guardedGas = _used();
        vm.prank(bob);
        open.withdraw(1 ether);
        openGas = _used();
        _row("small withdraw, 1 ETH (first outflow ever)", openGas, guardedGas);
        _nextBlock();

        // deposit by a new member
        vm.prank(carol);
        open.deposit{value: 1 ether}();
        openGas = _used();
        vm.prank(carol);
        vault.deposit{value: 1 ether}();
        guardedGas = _used();
        _row("deposit, new member", openGas, guardedGas);
        _nextBlock();

        // deposit by a returning member
        vm.prank(alice);
        open.deposit{value: 1 ether}();
        openGas = _used();
        vm.prank(alice);
        vault.deposit{value: 1 ether}();
        guardedGas = _used();
        _row("deposit, returning member", openGas, guardedGas);
        assertLt(guardedGas - openGas, 25_000, "deposit overhead regressed");
        _nextBlock();

        // small withdraw, no signature, counted against the caps (bob put nothing in this window)
        vm.prank(bob);
        open.withdraw(1 ether);
        openGas = _used();
        vm.prank(bob);
        vault.withdraw(1 ether);
        guardedGas = _used();
        _row("small withdraw, 1 ETH (steady state)", openGas, guardedGas);
        assertLt(guardedGas - openGas, 35_000, "small withdraw overhead regressed");

        // small withdraw of what the member deposited in this window: netted, nothing counted
        vm.prank(alice);
        open.withdraw(1 ether);
        openGas = _used();
        vm.prank(alice);
        vault.withdraw(1 ether);
        guardedGas = _used();
        _row("small withdraw, 1 ETH (own deposit of this window)", openGas, guardedGas);
        assertLt(guardedGas - openGas, 35_000, "netted withdraw overhead regressed");
        _nextBlock();

        // attested withdraw
        vm.prank(alice);
        open.withdraw(6 ether);
        openGas = _used();
        _attestedCall(address(vault), alice, _withdrawData(6 ether), 0);
        guardedGas = _used();
        _row("attested withdraw, 6 ETH (1 of 1)", openGas, guardedGas);
        assertLt(guardedGas - openGas, 80_000, "attested withdraw overhead regressed");
        _nextBlock();

        // hold path: only the guarded twin has it
        vm.prank(whale);
        uint256 id = vault.requestWithdraw(30 ether);
        guardedGas = _used();
        _row("requestWithdraw, 30 ETH", 0, guardedGas);

        vm.warp(vault.getHold(id).releaseAt);
        vm.roll(vm.getBlockNumber() + 300);
        vm.prank(stranger);
        vault.finalizeHold(id);
        guardedGas = _used();
        _row("finalizeHold, 30 ETH", 0, guardedGas);

        // For scale: the same 30 ETH leaving the open twin in one call.
        vm.prank(whale);
        open.withdraw(30 ether);
        _row("for scale: withdraw 30 ETH directly on the open twin (the guarded twin needs the two calls above)", 0, _used());
    }
}
