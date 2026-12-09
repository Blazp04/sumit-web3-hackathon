// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1967} from "@openzeppelin/contracts/interfaces/IERC1967.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {ProxyAdmin} from "@openzeppelin/contracts/proxy/transparent/ProxyAdmin.sol";
import {
    ITransparentUpgradeableProxy,
    TransparentUpgradeableProxy
} from "@openzeppelin/contracts/proxy/transparent/TransparentUpgradeableProxy.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

import {IBreachZeroGuard} from "../../../src/firewall/IBreachZeroGuard.sol";
import {ReentrancyAttacker} from "../../../src/firewall/demo/ReentrancyAttacker.sol";
import {VaultCore} from "../../../src/firewall/demo/VaultCore.sol";
import {BreachZeroProxyFirewall} from "../../../src/firewall/extensions/BreachZeroProxyFirewall.sol";
import {RetrofitFixture} from "./utils/RetrofitFixture.sol";
import {RetrofitVaultLogic, RetrofitVaultLogicV2, SweepLogic} from "./utils/RetrofitVault.sol";

/// @notice The upgrade power after the retrofit: who changes the logic contract behind the
///         firewall, who takes the firewall out again, what the logic itself may not do to the
///         proxy, and the same on a transparent proxy.
contract ProxyFirewallUpgradePowerTest is RetrofitFixture {
    bytes32 internal constant ADMIN_SLOT = 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103;

    // ------------------------------------------------------------------ the logic address

    function test_SetLogic_IsGovernancesAndKeepsThePolicies() public {
        ReentrancyAttacker thief = _primedThief(address(retro));
        RetrofitVaultLogicV2 v2 = new RetrofitVaultLogicV2();
        _install(address(0));
        _nextBlock();
        uint256 moment = vm.getBlockTimestamp();

        address[4] memory others = [stranger, attester, verdictSigner, guardian];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
            vm.prank(others[i]);
            fw.firewallSetLogic(address(v2), "");
        }

        vm.expectEmit(address(retro));
        emit BreachZeroProxyFirewall.FirewallLogicChanged(address(logic), address(v2));
        vm.prank(governance);
        fw.firewallSetLogic(address(v2), abi.encodeCall(RetrofitVaultLogicV2.migrate, (false)));

        RetrofitVaultLogicV2 retroV2 = RetrofitVaultLogicV2(payable(address(retro)));
        assertEq(fw.firewallLogic(), address(v2));
        assertEq(_implementationOf(address(retro)), address(firewall), "the firewall stays where it is");
        assertEq(retroV2.version(), "v2");
        assertEq(retroV2.migratedAt(), moment, "the setup call ran on the new logic, in the proxy's storage");
        assertEq(retroV2.migratedBy(), governance, "as governance");
        assertEq(retro.balanceOf(whale), WHALE_DEPOSIT);
        assertEq(retro.totalDeposits(), TVL + STAKE);

        // The new logic has the same defect, and the same policy still covers its selector.
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vm.prank(attacker);
        thief.attack();
    }

    /// @dev What the delays do NOT bind. `governance` holds the upgrade power after the retrofit,
    ///      and the upgrade power is everything: one call replaces the logic and runs a setup
    ///      call that moves the whole balance, with no policy, no attestation and no waiting.
    ///      The delays are for everyone else and for changes made the regular way.
    function test_SetLogic_IsTheUpgradePower_NoPolicyAndNoDelayBindsIt() public {
        SweepLogic sweeper = new SweepLogic();
        _install(address(module));
        _nextBlock();
        uint256 before_ = spare.balance;

        vm.prank(governance);
        fw.firewallSetLogic(address(sweeper), abi.encodeCall(SweepLogic.sweep, (payable(spare))));

        assertEq(address(retro).balance, 0);
        assertEq(spare.balance - before_, TVL);
        // Nobody else can do it, whatever role they hold.
        address[4] memory others = [attester, verdictSigner, guardian, attacker];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
            vm.prank(others[i]);
            fw.firewallSetLogic(address(logic), "");
        }
    }

    function test_SetLogic_RejectsBadTargetsAndPassesOnAFailedSetup() public {
        RetrofitVaultLogicV2 v2 = new RetrofitVaultLogicV2();
        _install(address(0));

        address[3] memory bad = [stranger, address(firewall), address(retro)];
        for (uint256 i = 0; i < bad.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(BreachZeroProxyFirewall.LogicInvalid.selector, bad[i]));
            vm.prank(governance);
            fw.firewallSetLogic(bad[i], "");
        }

        vm.expectRevert(RetrofitVaultLogicV2.MigrationRefused.selector);
        vm.prank(governance);
        fw.firewallSetLogic(address(v2), abi.encodeCall(RetrofitVaultLogicV2.migrate, (true)));
        assertEq(fw.firewallLogic(), address(logic), "a failed setup leaves the old logic in place");

        // A setup call may not repoint the proxy either.
        vm.expectRevert(BreachZeroProxyFirewall.ImplementationChanged.selector);
        vm.prank(governance);
        fw.firewallSetLogic(address(v2), abi.encodeCall(RetrofitVaultLogic.emergencyMigrate, (address(v2))));
    }

    /// @dev Defect 4 of the test logic is an upgrade function anyone can call. Before the
    ///      retrofit it hands the proxy to the caller's code; behind the firewall the call is
    ///      forwarded (it has no policy) and then refused, because the implementation slot no
    ///      longer points at the firewall when the logic returns.
    function test_LogicCannotMoveTheProxyToAnotherImplementation() public {
        RetrofitVaultLogicV2 evil = new RetrofitVaultLogicV2();
        RetrofitVaultLogic twin = _deployVaultProxy();
        vm.prank(attacker);
        twin.emergencyMigrate(address(evil));
        assertEq(_implementationOf(address(twin)), address(evil), "unprotected: the proxy was taken over");

        _install(address(0));
        vm.expectRevert(BreachZeroProxyFirewall.ImplementationChanged.selector);
        vm.prank(attacker);
        retro.emergencyMigrate(address(evil));
        assertEq(_implementationOf(address(retro)), address(firewall));

        // The logic's own UUPS upgrade refuses by itself: it sees a proxy that does not point
        // at it. Upgrades go through `firewallSetLogic` while the firewall is installed.
        vm.expectRevert(UUPSUpgradeable.UUPSUnauthorizedCallContext.selector);
        vm.prank(governance);
        retro.upgradeToAndCall(address(evil), "");
    }

    // ------------------------------------------------------------------ removing the firewall

    function test_Uninstall_OnlyGovernance() public {
        _install(address(0));
        address[5] memory others = [stranger, attester, verdictSigner, guardian, attacker];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
            vm.prank(others[i]);
            fw.firewallUninstall(address(logic));
        }
        vm.expectRevert(abi.encodeWithSelector(BreachZeroProxyFirewall.LogicInvalid.selector, address(firewall)));
        vm.prank(governance);
        fw.firewallUninstall(address(firewall));
        vm.expectRevert(abi.encodeWithSelector(ERC1967Utils.ERC1967InvalidImplementation.selector, stranger));
        vm.prank(governance);
        fw.firewallUninstall(stranger);
        assertEq(_implementationOf(address(retro)), address(firewall));
    }

    function test_Uninstall_RestoresTheOriginalBehaviour() public {
        ReentrancyAttacker thief = _primedThief(address(retro));
        RetrofitVaultLogicV2 v2 = new RetrofitVaultLogicV2();
        _install(address(module));
        _nextBlock();
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vm.prank(attacker);
        thief.attack();

        vm.expectEmit(address(retro));
        emit IERC1967.Upgraded(address(logic));
        vm.expectEmit(address(retro));
        emit BreachZeroProxyFirewall.FirewallUninstalled(address(logic));
        vm.prank(governance);
        fw.firewallUninstall(address(logic));

        assertEq(_implementationOf(address(retro)), address(logic), "the proxy points at the logic again");
        assertEq(retro.owner(), governance);
        assertEq(retro.balanceOf(whale), WHALE_DEPOSIT);
        assertEq(retro.totalDeposits(), TVL + STAKE);
        // The guard's functions are gone from the proxy's surface.
        vm.expectRevert();
        guard.guardConfig();
        vm.expectRevert();
        fw.firewallLogic();

        // An administrative call needs no attestation any more, the rebate defect pays out
        // again, and the logic's own upgrade function works again.
        vm.prank(governance);
        retro.setFee(60);
        vm.prank(alice);
        assertEq(retro.claimLoyaltyRebate(), 0.3 ether);
        vm.prank(governance);
        retro.setFee(FEE_BPS);

        // The exploit drains the vault as it did before the retrofit.
        vm.prank(attacker);
        thief.attack();
        // 209.7 ETH were in the vault after the rebate: 20 payouts of the 10 ETH stake.
        assertEq(thief.reentries(), 19);
        assertEq(address(retro).balance, 9.7 ether, "what is left is less than one more stake");
        assertEq(address(thief).balance, 200 ether - _fee(200 ether));

        vm.prank(governance);
        retro.upgradeToAndCall(address(v2), "");
        assertEq(retro.version(), "v2");
    }

    function test_Reinstall_ForwardsNothingUntilGovernanceSetsTheLogicAgain() public {
        ReentrancyAttacker thief = _primedThief(address(retro));
        _install(address(0));
        vm.prank(governance);
        fw.firewallUninstall(address(logic));

        // Upgrade back to the firewall without a setup call.
        vm.prank(governance);
        retro.upgradeToAndCall(address(firewall), "");
        assertEq(fw.firewallLogic(), address(0), "uninstalling cleared the logic address");
        vm.expectRevert(BreachZeroProxyFirewall.FirewallNotInitialized.selector);
        retro.owner();
        // The guard was initialised the first time and stays as it is.
        vm.expectRevert(IBreachZeroGuard.GuardAlreadyInitialized.selector);
        vm.prank(governance);
        fw.firewallInitialize(address(logic), address(0), _roles(), _retrofitConfig(), CONFIG_DELAY, _emptyPolicies());
        vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
        vm.prank(attacker);
        fw.firewallSetLogic(address(logic), "");

        vm.prank(governance);
        fw.firewallSetLogic(address(logic), "");
        _nextBlock();
        assertEq(retro.owner(), governance);
        (BreachZeroProxyFirewall.PolicySet memory live,) = fw.firewallPolicies();
        assertEq(live.policies.length, 5, "the policy set of the first installation is in force again");
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vm.prank(attacker);
        thief.attack();
    }

    function test_Reinstall_InOneTransaction() public {
        _install(address(0));
        // A policy set that removes every policy is waiting when the firewall is taken out.
        BreachZeroProxyFirewall.PolicySet memory none = _emptyPolicies();
        vm.prank(governance);
        fw.firewallSchedulePolicies(none);
        vm.prank(governance);
        fw.firewallUninstall(address(logic));
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);

        vm.prank(governance);
        retro.upgradeToAndCall(
            address(firewall), abi.encodeCall(BreachZeroProxyFirewall.firewallSetLogic, (address(logic), ""))
        );
        assertEq(fw.firewallLogic(), address(logic));
        assertEq(retro.totalDeposits(), TVL);

        // It did not survive: nobody can apply it to the new installation.
        (bytes32 pendingHash,) = fw.firewallPendingPolicies();
        assertEq(pendingHash, bytes32(0));
        vm.expectRevert(BreachZeroProxyFirewall.PoliciesNotScheduled.selector);
        fw.firewallApplyPolicies(none);
        assertEq(guard.guardScopes().length, 3);
    }

    // ------------------------------------------------------------------ transparent proxy

    /// @dev The other common ERC-1967 proxy: the upgrade function lives in the proxy and only its
    ///      ProxyAdmin may call it. The initialisation then runs with the ProxyAdmin as caller.
    function test_TransparentProxy_InstallThroughTheProxyAdmin() public {
        TransparentUpgradeableProxy proxy = new TransparentUpgradeableProxy(
            address(logic), governance, abi.encodeCall(RetrofitVaultLogic.initialize, (governance, feeRecipient))
        );
        ProxyAdmin admin = ProxyAdmin(address(uint160(uint256(vm.load(address(proxy), ADMIN_SLOT)))));
        _seed(VaultCore(address(proxy)));
        ReentrancyAttacker thief = _primedThief(address(proxy));
        bytes memory initData = _initData(_retrofitConfig(), _policies(address(module)));

        // The fixture's firewall was deployed for governance as initializer. Here the proxy
        // delegatecalls the setup with its ProxyAdmin as caller, which that firewall refuses.
        vm.expectRevert(BreachZeroProxyFirewall.NotInitializer.selector);
        vm.prank(governance);
        admin.upgradeAndCall(ITransparentUpgradeableProxy(address(proxy)), address(firewall), initData);

        firewall = new BreachZeroProxyFirewall(address(admin));
        vm.prank(governance);
        admin.upgradeAndCall(ITransparentUpgradeableProxy(address(proxy)), address(firewall), initData);
        _nextBlock();

        assertEq(_implementationOf(address(proxy)), address(firewall));
        assertEq(BreachZeroProxyFirewall(payable(address(proxy))).firewallLogic(), address(logic));
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vm.prank(attacker);
        thief.attack();
        vm.prank(alice);
        RetrofitVaultLogic(payable(address(proxy))).withdraw(1 ether);
        assertEq(RetrofitVaultLogic(payable(address(proxy))).balanceOf(alice), ALICE_DEPOSIT - 1 ether);

        // The admin can also take the firewall out directly; the firewall is not asked.
        vm.prank(governance);
        admin.upgradeAndCall(ITransparentUpgradeableProxy(address(proxy)), address(logic), "");
        assertEq(_implementationOf(address(proxy)), address(logic));
    }
}
