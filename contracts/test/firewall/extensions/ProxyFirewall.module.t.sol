// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../../src/firewall/IBreachZeroGuard.sol";
import {DemoToken} from "../../../src/firewall/demo/DemoToken.sol";
import {BreachZeroProxyFirewall} from "../../../src/firewall/extensions/BreachZeroProxyFirewall.sol";
import {RetrofitFixture} from "./utils/RetrofitFixture.sol";
import {RetrofitVaultLogic, RetrofitVaultLogicV2, WritingModule} from "./utils/RetrofitVault.sol";

/// @notice The parts of the retrofit a contract that inherits the guard gets at compile time and
///         a retrofitted one has to be given from outside: protocol invariants through a module
///         contract, the choice of the guarded asset, and storage that stays out of the way of
///         a logic contract that was never written with the guard in mind.
contract ProxyFirewallModuleAndStorageTest is RetrofitFixture {
    /// @dev How far into one of the two namespaced structs a plain field can sit.
    uint256 internal constant STRUCT_SPAN = 64;

    // ------------------------------------------------------------------ invariant module

    function test_NoModule_NoProtocolInvariants() public {
        _install(address(0));
        _nextBlock();

        // Defect 2 pays 0.3 ETH out of the pool without booking it. Without a module the
        // firewall has no way to know that this breaks the vault's accounting.
        vm.prank(alice);
        retro.claimLoyaltyRebate();
        assertLt(address(retro).balance, retro.totalDeposits());
    }

    function test_Module_BlocksACallThatBreaksItsPostCondition_AndLetsAGoodOneThrough() public {
        _install(address(module));
        _nextBlock();
        uint256 before_ = alice.balance;

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.InvariantViolated.selector, module.INV_SOLVENCY()));
        vm.prank(alice);
        retro.claimLoyaltyRebate();
        assertEq(address(retro).balance, TVL, "the rebate did not leave");

        vm.prank(alice);
        retro.withdraw(2 ether);
        assertEq(alice.balance - before_, 2 ether - _fee(2 ether), "a withdrawal that keeps the vault solvent passes");
        vm.prank(alice);
        retro.deposit{value: 1 ether}();
    }

    function test_Module_SeesTheCallerOfTheGuardedCall() public {
        _install(address(module));
        _nextBlock();
        bytes memory data = abi.encodeCall(RetrofitVaultLogic.setFeeRecipient, (attacker));

        // Defect 3: no access control. The attacker even holds an attestation; the module's
        // post-condition is what refuses the change, because the caller was not the owner.
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(retro), attacker, data, 0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.InvariantViolated.selector, module.INV_ADMIN_AUTH()));
        vm.prank(attacker);
        guard.attestedCall(att, signature, data);
        assertEq(retro.feeRecipient(), feeRecipient);

        _attestedCall(address(retro), governance, abi.encodeCall(RetrofitVaultLogic.setFeeRecipient, (spare)), 0);
        assertEq(retro.feeRecipient(), spare, "the owner may");
    }

    function test_Module_IsCalledStatically_AndCannotWrite() public {
        WritingModule writer = new WritingModule();
        _install(address(0));
        _replacePolicies(_policies(address(writer)));

        // The module's code tries to store a value; the EVM refuses that inside a STATICCALL,
        // and the guarded call fails with it.
        vm.expectRevert();
        vm.prank(alice);
        retro.withdraw(1 ether);
        assertEq(writer.writes(), 0);
        assertEq(retro.balanceOf(alice), ALICE_DEPOSIT);
    }

    function test_Module_WhoseCodeChanged_IsNotCalled() public {
        _install(address(module));
        _nextBlock();
        // Stand-in for an account whose code can change (an EIP-7702 delegation, for one).
        vm.etch(address(module), address(new WritingModule()).code);

        vm.expectRevert(abi.encodeWithSelector(BreachZeroProxyFirewall.ModuleCodeChanged.selector, address(module)));
        vm.prank(alice);
        retro.withdraw(1 ether);
        // What has no policy does not involve the module.
        assertEq(retro.balanceOf(alice), ALICE_DEPOSIT);
    }

    // ------------------------------------------------------------------ token as the guarded asset

    /// @dev The guarded asset is chosen once, at initialisation. Here the retrofit also moves
    ///      the proxy to the next logic version, which has a function that pays out a token.
    function test_TokenAsset_OutflowIsMeasuredOnTheTokenBalance() public {
        DemoToken token = new DemoToken();
        RetrofitVaultLogicV2 v2 = new RetrofitVaultLogicV2();
        BreachZeroProxyFirewall.PolicySet memory set = _policies(address(0));
        BreachZeroProxyFirewall.SelectorPolicy[] memory policies =
            new BreachZeroProxyFirewall.SelectorPolicy[](set.policies.length + 1);
        for (uint256 i = 0; i < set.policies.length; ++i) {
            policies[i] = set.policies[i];
        }
        policies[set.policies.length] =
            _policy(RetrofitVaultLogicV2.payToken.selector, BreachZeroProxyFirewall.PolicyMode.Guarded, SCOPE_WITHDRAW);
        _sort(policies);
        set.policies = policies;

        vm.prank(governance);
        retro.upgradeToAndCall(address(firewall), _initDataFor(address(v2), address(token), _retrofitConfig(), set));
        token.mint(address(retro), 200 ether);
        _nextBlock();

        assertEq(fw.firewallAsset(), address(token));
        assertEq(guard.guardedAssets(), 200 ether, "the token balance of the proxy");
        RetrofitVaultLogicV2 retroV2 = RetrofitVaultLogicV2(payable(address(retro)));

        vm.prank(governance);
        retroV2.payToken(token, alice, 1 ether);
        assertEq(token.balanceOf(alice), 1 ether);

        bytes memory data = abi.encodeCall(RetrofitVaultLogicV2.payToken, (token, alice, T1));
        vm.expectRevert(
            abi.encodeWithSelector(
                IBreachZeroGuard.AttestationRequired.selector, governance, RetrofitVaultLogicV2.payToken.selector
            )
        );
        vm.prank(governance);
        retroV2.payToken(token, alice, T1);
        _attestedCall(address(retro), governance, data, 0);
        assertEq(token.balanceOf(alice), 1 ether + T1);

        // What is not measured here: ETH. A withdrawal of ETH above the threshold needs no
        // attestation, because the guarded asset of this installation is the token.
        vm.prank(whale);
        retro.withdraw(T1);

        // Nor is ETH that comes in an inflow of the guarded asset. A deposit of T1 wei of ETH
        // does not arm the round trip ban for the token, and buys no room under the token caps.
        _nextBlock();
        vm.startPrank(governance);
        vm.deal(governance, T1);
        retro.deposit{value: T1}();
        retroV2.payToken(token, alice, 1 ether);
        vm.stopPrank();
        (, IBreachZeroGuard.CapUsage memory perBlock,) = guard.capUsage();
        assertEq(perBlock.used, 1 ether, "counted in full: the ETH was no token inflow");
    }

    // ------------------------------------------------------------------ storage isolation

    function test_Storage_FirewallStateLivesAtItsNamespacedSlot() public {
        bytes32 expected =
            keccak256(abi.encode(uint256(keccak256("breachzero.firewall.storage.v1")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(FIREWALL_STORAGE_SLOT, expected);
        assertEq(IMPLEMENTATION_SLOT, bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1));
        assertEq(vm.load(address(retro), FIREWALL_STORAGE_SLOT), bytes32(0), "nothing there before the retrofit");
        assertEq(vm.load(address(retro), GUARD_STORAGE_SLOT), bytes32(0));

        _install(address(module));

        // First slot of the firewall's struct: the logic address, then the policy delay.
        uint256 first = uint256(vm.load(address(retro), FIREWALL_STORAGE_SLOT));
        assertEq(address(uint160(first)), address(logic));
        assertEq(uint32(first >> 160), CONFIG_DELAY);
        // First slot of the guard's struct: the packed hot configuration, `enabled` lowest.
        assertEq(uint256(vm.load(address(retro), GUARD_STORAGE_SLOT)) & 0xff, 1);
        // The two implementation contracts themselves hold no state at all.
        assertEq(vm.load(address(firewall), FIREWALL_STORAGE_SLOT), bytes32(0));
        assertEq(vm.load(address(firewall), GUARD_STORAGE_SLOT), bytes32(0));
        for (uint256 i = 0; i < LOGIC_SLOTS; ++i) {
            assertEq(_slot(address(logic), i), bytes32(0));
            assertEq(_slot(address(firewall), i), bytes32(0));
        }
    }

    function test_Storage_InstallingWritesNoSlotOfTheLogic() public {
        vm.record();
        _install(address(module));
        (, bytes32[] memory writes) = vm.accesses(address(retro));

        assertGt(writes.length, 10, "the installation wrote the guard's and the firewall's state");
        bool sawImplementation;
        bool sawGuard;
        bool sawFirewall;
        for (uint256 i = 0; i < writes.length; ++i) {
            uint256 slot = uint256(writes[i]);
            if (writes[i] == IMPLEMENTATION_SLOT) {
                sawImplementation = true;
            } else if (slot >= uint256(GUARD_STORAGE_SLOT) && slot < uint256(GUARD_STORAGE_SLOT) + STRUCT_SPAN) {
                sawGuard = true;
            } else if (slot >= uint256(FIREWALL_STORAGE_SLOT) && slot < uint256(FIREWALL_STORAGE_SLOT) + STRUCT_SPAN) {
                sawFirewall = true;
            } else {
                // An entry of a mapping or an array inside one of the two structs: a hashed
                // slot, never a low one, and none of the logic's own balance entries.
                assertGt(slot, type(uint128).max, "a low slot was written");
                assertTrue(writes[i] != keccak256(abi.encode(whale, uint256(3))));
                assertTrue(writes[i] != keccak256(abi.encode(alice, uint256(3))));
                assertTrue(writes[i] != keccak256(abi.encode(bob, uint256(3))));
            }
        }
        assertTrue(sawImplementation && sawGuard && sawFirewall);
        _assertLogicLayout(TVL, FEE_BPS);
    }

    /// @dev Everything the firewall and the guard write after the installation: account records,
    ///      the window and its usage counters, a consumed nonce, a pause, a scheduled and an applied guard
    ///      configuration, a scheduled and an applied policy set, a logic change.
    function test_Storage_LogicSlotsHoldNoFirewallData() public {
        _install(address(module));
        _nextBlock();

        vm.prank(alice);
        retro.deposit{value: 3 ether}();
        _nextBlock();
        vm.prank(alice);
        retro.withdraw(1 ether);
        _attestedCall(address(retro), whale, abi.encodeCall(RetrofitVaultLogic.withdraw, (6 ether)), 0);
        vm.prank(guardian);
        guard.guardianPause(SCOPE_ADMIN, 60);
        vm.prank(governance);
        guard.unpause(SCOPE_ADMIN);

        IBreachZeroGuard.GuardConfig memory config = _retrofitConfig();
        config.capFloor = 1 ether;
        _reconfigure(guard, config, _roles());
        vm.prank(governance);
        guard.scheduleConfig(_retrofitConfig(), _roles());
        _replacePolicies(_policies(address(0)));
        vm.prank(governance);
        fw.firewallSchedulePolicies(_emptyPolicies());
        RetrofitVaultLogicV2 v2 = new RetrofitVaultLogicV2();
        vm.prank(governance);
        fw.firewallSetLogic(address(v2), "");

        // The logic's slots changed only by what the logic itself booked: +3, -1, -6 ETH.
        _assertLogicLayout(TVL - 4 ether, FEE_BPS);
        assertEq(retro.balanceOf(alice), ALICE_DEPOSIT + 2 ether);
        assertEq(retro.balanceOf(whale), WHALE_DEPOSIT - 6 ether);
        assertEq(guard.guardConfig().capFloor, 1 ether, "the guard's own state is elsewhere and intact");
        assertTrue(guard.nonceUsed(1));
    }
}
