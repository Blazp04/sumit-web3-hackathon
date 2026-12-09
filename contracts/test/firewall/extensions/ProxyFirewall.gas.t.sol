// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";

import {RetrofitFixture} from "./utils/RetrofitFixture.sol";
import {RetrofitVaultLogic} from "./utils/RetrofitVault.sol";

/// @notice What the retrofit costs: gas of the same call on a plain proxy and on a proxy with
///         the firewall in front of the same logic contract.
/// @dev Numbers are whole-transaction gas as isolation mode reports it (intrinsic 21,000 and
///      calldata included, cold storage at the start of every call); the view row is the gas of
///      the call frame alone. Run with `-vv` to see the tables:
///        FOUNDRY_PROFILE=firewall forge test --match-contract ProxyFirewallGasTest -vv
///
///      The invariant module is the larger part of the overhead. It reads the vault through
///      its getters, and every one of those reads goes through the proxy and the firewall
///      again: five reads per guarded call for this module.
contract ProxyFirewallGasTest is RetrofitFixture {
    struct Bounds {
        uint256 passThrough;
        uint256 deposit;
        uint256 withdraw;
        uint256 attested;
    }

    RetrofitVaultLogic internal twin;

    function setUp() public override {
        super.setUp();
        twin = _deployVaultProxy();
        _nextBlock();
    }

    function _used() private view returns (uint256) {
        return vm.lastFrameGas().gasTotalUsed;
    }

    function _row(string memory label, uint256 plain, uint256 retrofitted, uint256 bound) private pure {
        console2.log(
            string.concat(label, " | plain proxy: %s | with firewall: %s | overhead: %s"),
            plain,
            retrofitted,
            retrofitted - plain
        );
        assertLt(retrofitted - plain, bound, string.concat(label, ": overhead regressed"));
    }

    function _compare(Bounds memory bounds) private {
        uint256 plain;

        // Bring the guard to steady state: one outflow has opened the window and written the
        // usage counters.
        vm.prank(bob);
        retro.withdraw(1 ether);
        vm.prank(bob);
        twin.withdraw(1 ether);
        _nextBlock();

        // A function without a policy: one more delegatecall and two more cold storage reads.
        vm.prank(alice);
        twin.whoAmI();
        plain = _used();
        vm.prank(alice);
        retro.whoAmI();
        _row("no policy, a view (call frame only)", plain, _used(), bounds.passThrough);

        vm.prank(alice);
        twin.deposit{value: 1 ether}();
        plain = _used();
        vm.prank(alice);
        retro.deposit{value: 1 ether}();
        _row("deposit, returning member", plain, _used(), bounds.deposit);
        _nextBlock();

        // Counted against the caps: bob put nothing in during this window.
        vm.prank(bob);
        twin.withdraw(1 ether);
        plain = _used();
        vm.prank(bob);
        retro.withdraw(1 ether);
        _row("small withdraw, 1 ETH", plain, _used(), bounds.withdraw);

        // Alice takes back what she deposited in this window: netted, nothing counted.
        vm.prank(alice);
        twin.withdraw(1 ether);
        plain = _used();
        vm.prank(alice);
        retro.withdraw(1 ether);
        _row("small withdraw, 1 ETH (own deposit of this window)", plain, _used(), bounds.withdraw);
        _nextBlock();

        vm.prank(alice);
        twin.withdraw(6 ether);
        plain = _used();
        _attestedCall(address(retro), alice, abi.encodeCall(RetrofitVaultLogic.withdraw, (6 ether)), 0);
        _row("attested withdraw, 6 ETH (1 of 1)", plain, _used(), bounds.attested);
    }

    function test_Gas_PlainProxyVersusRetrofit_NoModule() public {
        _install(address(0));
        _nextBlock();
        console2.log("retrofit without an invariant module");
        _compare(Bounds({passThrough: 11_000, deposit: 50_000, withdraw: 50_000, attested: 95_000}));
    }

    function test_Gas_PlainProxyVersusRetrofit_WithModule() public {
        _install(address(module));
        _nextBlock();
        console2.log("retrofit with the vault's invariant module");
        _compare(Bounds({passThrough: 11_000, deposit: 95_000, withdraw: 85_000, attested: 135_000}));
    }
}
