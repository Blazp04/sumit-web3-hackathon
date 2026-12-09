// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1967} from "@openzeppelin/contracts/interfaces/IERC1967.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

import {IBreachZeroGuard} from "../../../src/firewall/IBreachZeroGuard.sol";
import {ReentrancyAttacker} from "../../../src/firewall/demo/ReentrancyAttacker.sol";
import {BreachZeroProxyFirewall} from "../../../src/firewall/extensions/BreachZeroProxyFirewall.sol";
import {CallbackAccount} from "../utils/Multicaller.sol";
import {RetrofitFixture} from "./utils/RetrofitFixture.sol";
import {RetrofitVaultLogic} from "./utils/RetrofitVault.sol";

/// @notice Who can switch the retrofit's protection on or off, and how fast: the one-time
///         initialisation, the delayed policy set, and the selectors the firewall takes for
///         itself. The logic address and the removal of the firewall are in
///         `ProxyFirewall.upgrades.t.sol`.
contract ProxyFirewallAuthorityTest is RetrofitFixture {
    uint256 internal constant MAX_POLICIES = 128;

    function _expectPolicyInvalid(BreachZeroProxyFirewall.PolicySet memory set, bytes32 reason) private {
        vm.expectRevert(abi.encodeWithSelector(BreachZeroProxyFirewall.PolicyInvalid.selector, reason));
        vm.prank(governance);
        fw.firewallSchedulePolicies(set);
    }

    function _one(bytes4 selector, BreachZeroProxyFirewall.PolicyMode mode, bytes32 scope)
        private
        pure
        returns (BreachZeroProxyFirewall.PolicySet memory set)
    {
        set.policies = new BreachZeroProxyFirewall.SelectorPolicy[](1);
        set.policies[0] = _policy(selector, mode, scope);
    }

    // ------------------------------------------------------------------ initialisation

    function test_Install_EmitsWhatWasConfigured() public {
        BreachZeroProxyFirewall.PolicySet memory set = _policies(address(module));
        bytes32 policyHash = keccak256(abi.encode(set, address(module).codehash));

        vm.expectEmit(address(retro));
        emit IERC1967.Upgraded(address(firewall));
        vm.expectEmit(address(retro));
        emit IBreachZeroGuard.GuardInitialized(_roles(), _retrofitConfig(), CONFIG_DELAY);
        vm.expectEmit(address(retro));
        emit BreachZeroProxyFirewall.FirewallInitialized(address(logic), address(0), policyHash, set);
        _install(address(module));

        (BreachZeroProxyFirewall.PolicySet memory live, bytes32 liveHash) = fw.firewallPolicies();
        assertEq(liveHash, policyHash);
        assertEq(fw.firewallPolicyHash(set), policyHash);
        assertEq(live.module, address(module));
        assertEq(fw.firewallAsset(), address(0), "ETH");
        assertEq(live.policies.length, set.policies.length);
        for (uint256 i = 0; i < set.policies.length; ++i) {
            assertEq(live.policies[i].selector, set.policies[i].selector);
            assertEq(uint8(live.policies[i].mode), uint8(set.policies[i].mode));
            assertEq(live.policies[i].scope, set.policies[i].scope);
        }
        (BreachZeroProxyFirewall.PolicyMode mode, bytes32 scope) =
            fw.firewallPolicyOf(RetrofitVaultLogic.setFee.selector);
        assertEq(uint8(mode), uint8(BreachZeroProxyFirewall.PolicyMode.Privileged));
        assertEq(scope, SCOPE_ADMIN);
        assertEq(guard.configDelay(), CONFIG_DELAY);
        assertEq(guard.guardRoles().governance, governance);
        assertEq(guard.guardConfig().attestThreshold, T1);
    }

    function test_Initialize_OnlyOnce() public {
        _install(address(0));

        IBreachZeroGuard.GuardRoles memory roles = _roles();
        roles.governance = attacker;
        vm.expectRevert(IBreachZeroGuard.GuardAlreadyInitialized.selector);
        vm.prank(governance);
        fw.firewallInitialize(address(logic), address(0), roles, _retrofitConfig(), 0, _emptyPolicies());
        assertEq(guard.guardRoles().governance, governance);
    }

    /// @dev Whoever initialises chooses the roles and the logic address. The firewall is deployed
    ///      for one initializer, so that an upgrade sent without its setup call cannot be
    ///      completed by somebody else.
    function test_Initialize_OnlyByTheInitializerNamedAtDeployment() public {
        assertEq(firewall.firewallInitializer(), governance);
        vm.expectRevert(BreachZeroProxyFirewall.InitializerInvalid.selector);
        new BreachZeroProxyFirewall(address(0));

        // The upgrade happens without the initialisation.
        vm.prank(governance);
        retro.upgradeToAndCall(address(firewall), "");

        IBreachZeroGuard.GuardRoles memory roles = _roles();
        roles.governance = attacker;
        address[4] memory others = [attacker, stranger, guardian, address(this)];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(BreachZeroProxyFirewall.NotInitializer.selector);
            vm.prank(others[i]);
            fw.firewallInitialize(address(logic), address(0), roles, _retrofitConfig(), 0, _emptyPolicies());
        }
        assertEq(fw.firewallLogic(), address(0));

        vm.prank(governance);
        fw.firewallInitialize(
            address(logic), address(0), _roles(), _retrofitConfig(), CONFIG_DELAY, _policies(address(0))
        );
        assertEq(fw.firewallLogic(), address(logic));
        assertEq(guard.guardRoles().governance, governance);
        assertEq(retro.totalDeposits(), TVL);
    }

    function test_Initialize_OnlyThroughAProxyThatPointsAtTheFirewall() public {
        // On the implementation contract itself.
        vm.expectRevert(BreachZeroProxyFirewall.FirewallNotInstalled.selector);
        vm.prank(governance);
        firewall.firewallInitialize(
            address(logic), address(0), _roles(), _retrofitConfig(), CONFIG_DELAY, _emptyPolicies()
        );
        vm.expectRevert(BreachZeroProxyFirewall.FirewallNotInstalled.selector);
        firewall.firewallSetLogic(address(logic), "");
        vm.expectRevert(BreachZeroProxyFirewall.FirewallNotInstalled.selector);
        firewall.firewallUninstall(address(logic));
        vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
        firewall.firewallSchedulePolicies(_emptyPolicies());
        // Nothing is forwarded from there either.
        vm.expectRevert(BreachZeroProxyFirewall.FirewallNotInitialized.selector);
        RetrofitVaultLogic(payable(address(firewall))).version();
        assertEq(firewall.firewallLogic(), address(0));
    }

    function test_Initialize_RequiresTheHoldThresholdToBeOff() public {
        // The demo configuration has a hold threshold of 25 ETH. Behind the retrofit nothing
        // could ever open the hold it asks for.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigInvalid.selector, bytes32("holdThreshold")));
        vm.prank(governance);
        retro.upgradeToAndCall(address(firewall), _initData(_config(), _policies(address(0))));
        assertEq(_implementationOf(address(retro)), address(logic), "the upgrade did not happen");
    }

    function test_Initialize_RejectsALogicAddressThatCannotBeForwardedTo() public {
        address[3] memory bad = [stranger, address(firewall), address(retro)];
        for (uint256 i = 0; i < bad.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(BreachZeroProxyFirewall.LogicInvalid.selector, bad[i]));
            vm.prank(governance);
            retro.upgradeToAndCall(
                address(firewall), _initDataFor(bad[i], address(0), _retrofitConfig(), _emptyPolicies())
            );
        }
    }

    function test_Initialize_RejectsAnAssetThatCannotBeMeasured() public {
        // Not a contract.
        vm.expectRevert(abi.encodeWithSelector(BreachZeroProxyFirewall.AssetInvalid.selector, stranger));
        vm.prank(governance);
        retro.upgradeToAndCall(
            address(firewall), _initDataFor(address(logic), stranger, _retrofitConfig(), _emptyPolicies())
        );
        // A contract that does not answer `balanceOf`: every guarded call would fail later.
        vm.expectRevert();
        vm.prank(governance);
        retro.upgradeToAndCall(
            address(firewall), _initDataFor(address(logic), address(module), _retrofitConfig(), _emptyPolicies())
        );
        assertEq(_implementationOf(address(retro)), address(logic));
    }

    function test_Initialize_ValidatesTheGuardConfigurationAndThePolicies() public {
        IBreachZeroGuard.GuardConfig memory config = _retrofitConfig();
        config.txCapBps = 10_001;
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ConfigInvalid.selector, bytes32("txCapBps")));
        vm.prank(governance);
        retro.upgradeToAndCall(address(firewall), _initData(config, _policies(address(0))));

        BreachZeroProxyFirewall.PolicySet memory set = _policies(address(0));
        (set.policies[0], set.policies[1]) = (set.policies[1], set.policies[0]);
        vm.expectRevert(abi.encodeWithSelector(BreachZeroProxyFirewall.PolicyInvalid.selector, bytes32("order")));
        vm.prank(governance);
        retro.upgradeToAndCall(address(firewall), _initData(_retrofitConfig(), set));
    }

    function test_Install_WithoutInitialising_ForwardsNothing() public {
        vm.prank(governance);
        retro.upgradeToAndCall(address(firewall), "");

        vm.expectRevert(BreachZeroProxyFirewall.FirewallNotInitialized.selector);
        vm.prank(alice);
        retro.withdraw(1 ether);
        vm.expectRevert(BreachZeroProxyFirewall.FirewallNotInitialized.selector);
        retro.owner();
        assertFalse(guard.guardConfig().enabled);
        assertEq(address(retro).balance, TVL);
    }

    // ------------------------------------------------------------------ policies behind the delay

    function test_Policies_ObeyTheDelay() public {
        _install(address(0));
        BreachZeroProxyFirewall.PolicySet memory next = _policies(address(module));
        bytes32 policyHash = fw.firewallPolicyHash(next);

        vm.expectRevert(BreachZeroProxyFirewall.PoliciesNotScheduled.selector);
        fw.firewallApplyPolicies(next);

        uint64 eta = uint64(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.expectEmit(address(retro));
        emit BreachZeroProxyFirewall.FirewallPoliciesScheduled(policyHash, eta, next);
        vm.prank(governance);
        fw.firewallSchedulePolicies(next);
        (bytes32 pendingHash, uint64 pendingEta) = fw.firewallPendingPolicies();
        assertEq(pendingHash, policyHash);
        assertEq(pendingEta, eta);

        vm.expectRevert(abi.encodeWithSelector(BreachZeroProxyFirewall.PoliciesNotReady.selector, eta));
        vm.prank(governance);
        fw.firewallApplyPolicies(next);
        vm.warp(eta - 1);
        vm.expectRevert(abi.encodeWithSelector(BreachZeroProxyFirewall.PoliciesNotReady.selector, eta));
        fw.firewallApplyPolicies(next);
        (BreachZeroProxyFirewall.PolicySet memory live,) = fw.firewallPolicies();
        assertEq(live.module, address(0), "the old set is still in force");

        vm.warp(eta);
        vm.roll(vm.getBlockNumber() + 1);
        // Only exactly what was scheduled can be applied.
        vm.expectRevert(BreachZeroProxyFirewall.PoliciesMismatch.selector);
        fw.firewallApplyPolicies(_policies(address(0)));

        vm.expectEmit(address(retro));
        emit BreachZeroProxyFirewall.FirewallPoliciesApplied(policyHash);
        vm.prank(stranger);
        fw.firewallApplyPolicies(next);

        bytes32 liveHash;
        (live, liveHash) = fw.firewallPolicies();
        assertEq(liveHash, policyHash);
        assertEq(live.module, address(module));
        (pendingHash, pendingEta) = fw.firewallPendingPolicies();
        assertEq(pendingHash, bytes32(0));
        assertEq(pendingEta, 0);
        vm.expectRevert(BreachZeroProxyFirewall.PoliciesNotScheduled.selector);
        fw.firewallApplyPolicies(next);
    }

    /// @dev The point of the delay: taking the policy off `withdraw` reopens the reentrancy
    ///      exploit, and it cannot be done faster than the configuration delay, by anyone.
    function test_Policies_SwitchingProtectionOffWaitsOutTheDelay() public {
        ReentrancyAttacker thief = _primedThief(address(retro));
        _install(address(0));
        _nextBlock();
        BreachZeroProxyFirewall.PolicySet memory none = _emptyPolicies();

        vm.prank(governance);
        fw.firewallSchedulePolicies(none);
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vm.prank(attacker);
        thief.attack();

        // Scheduling again does not shorten anything: it restarts the delay.
        uint256 firstEta = vm.getBlockTimestamp() + CONFIG_DELAY;
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY / 2);
        vm.prank(governance);
        fw.firewallSchedulePolicies(none);
        uint64 secondEta = uint64(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.warp(firstEta);
        vm.roll(vm.getBlockNumber() + 1);
        vm.expectRevert(abi.encodeWithSelector(BreachZeroProxyFirewall.PoliciesNotReady.selector, secondEta));
        fw.firewallApplyPolicies(none);
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vm.prank(attacker);
        thief.attack();

        vm.warp(secondEta);
        vm.roll(vm.getBlockNumber() + 1);
        fw.firewallApplyPolicies(none);
        assertEq(guard.guardScopes().length, 0);

        // Protection of `withdraw` is off now, after the wait: the exploit works again.
        vm.prank(attacker);
        thief.attack();
        assertEq(address(retro).balance, 0);
    }

    function test_Policies_OnlyGovernanceSchedulesAndCancels() public {
        _install(address(0));
        BreachZeroProxyFirewall.PolicySet memory none = _emptyPolicies();
        address[5] memory others = [stranger, attester, verdictSigner, guardian, attacker];
        for (uint256 i = 0; i < others.length; ++i) {
            vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
            vm.prank(others[i]);
            fw.firewallSchedulePolicies(none);
        }

        vm.expectRevert(BreachZeroProxyFirewall.PoliciesNotScheduled.selector);
        vm.prank(governance);
        fw.firewallCancelPolicies();

        vm.prank(governance);
        fw.firewallSchedulePolicies(none);
        vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
        vm.prank(guardian);
        fw.firewallCancelPolicies();

        vm.expectEmit(address(retro));
        emit BreachZeroProxyFirewall.FirewallPoliciesCancelled(fw.firewallPolicyHash(none));
        vm.prank(governance);
        fw.firewallCancelPolicies();
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.expectRevert(BreachZeroProxyFirewall.PoliciesNotScheduled.selector);
        fw.firewallApplyPolicies(none);
    }

    /// @dev The firewall keeps no copy of the governance address: it follows the guard's roles,
    ///      which change only through the guard's own timelock.
    function test_Policies_GovernanceIsTheGuardsGovernance() public {
        _install(address(0));
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        roles.governance = spare;
        _reconfigure(guard, _retrofitConfig(), roles);

        vm.expectRevert(IBreachZeroGuard.NotGovernance.selector);
        vm.prank(governance);
        fw.firewallSchedulePolicies(_emptyPolicies());
        vm.prank(spare);
        fw.firewallSchedulePolicies(_emptyPolicies());
    }

    function test_Policies_Validation() public {
        _install(address(0));
        BreachZeroProxyFirewall.PolicyMode guarded_ = BreachZeroProxyFirewall.PolicyMode.Guarded;
        bytes4 withdrawSelector = RetrofitVaultLogic.withdraw.selector;

        // The same selector twice, and two selectors in descending order.
        BreachZeroProxyFirewall.PolicySet memory set = _policies(address(0));
        set.policies[1].selector = set.policies[0].selector;
        _expectPolicyInvalid(set, "order");
        set = _policies(address(0));
        (set.policies[3], set.policies[4]) = (set.policies[4], set.policies[3]);
        _expectPolicyInvalid(set, "order");

        _expectPolicyInvalid(_one(withdrawSelector, BreachZeroProxyFirewall.PolicyMode.None, SCOPE_WITHDRAW), "mode");
        _expectPolicyInvalid(_one(withdrawSelector, guarded_, bytes32(0)), "scope");
        // A policy on a selector the firewall serves itself would protect nothing.
        _expectPolicyInvalid(_one(IBreachZeroGuard.unpause.selector, guarded_, SCOPE_ADMIN), "shadowed");
        _expectPolicyInvalid(_one(BreachZeroProxyFirewall.firewallSetLogic.selector, guarded_, SCOPE_ADMIN), "shadowed");

        set = _policies(address(0));
        set.module = stranger;
        _expectPolicyInvalid(set, "module");

        set.module = address(0);
        set.policies = new BreachZeroProxyFirewall.SelectorPolicy[](MAX_POLICIES + 1);
        for (uint256 i = 0; i <= MAX_POLICIES; ++i) {
            set.policies[i] = _policy(bytes4(uint32(i + 1)), guarded_, SCOPE_WITHDRAW);
        }
        _expectPolicyInvalid(set, "count");

        // The largest set that is accepted, including a policy on the zero selector, which is
        // what a plain ETH transfer is looked up as.
        set.policies = new BreachZeroProxyFirewall.SelectorPolicy[](MAX_POLICIES);
        for (uint256 i = 0; i < MAX_POLICIES; ++i) {
            set.policies[i] = _policy(bytes4(uint32(i)), guarded_, SCOPE_DEPOSIT);
        }
        _replacePolicies(set);
        (BreachZeroProxyFirewall.PolicySet memory live,) = fw.firewallPolicies();
        assertEq(live.policies.length, MAX_POLICIES);
        assertEq(guard.guardScopes().length, 1);

        // A donation is now a guarded inflow: it is forwarded and marks the sender.
        vm.prank(alice);
        (bool ok,) = address(retro).call{value: 1 ether}("");
        assertTrue(ok);
        // Replacing the set removes every policy of the old one.
        _replacePolicies(_policies(address(0)));
        (BreachZeroProxyFirewall.PolicyMode mode,) = fw.firewallPolicyOf(bytes4(0));
        assertEq(uint8(mode), uint8(BreachZeroProxyFirewall.PolicyMode.None));
        (live,) = fw.firewallPolicies();
        assertEq(live.policies.length, 5);
        assertEq(guard.guardScopes().length, 3);
    }

    function test_Policies_CannotBeAppliedFromInsideAGuardedCall() public {
        _install(address(0));
        CallbackAccount member = new CallbackAccount();
        vm.prank(alice);
        member.call{value: 5 ether}(address(retro), 5 ether, abi.encodeCall(RetrofitVaultLogic.deposit, ()));
        BreachZeroProxyFirewall.PolicySet memory none = _emptyPolicies();
        vm.prank(governance);
        fw.firewallSchedulePolicies(none);
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.roll(vm.getBlockNumber() + 1);

        // The scheduled set is ready. The member applies it from its `receive`, while its own
        // withdrawal is between the guard's two halves.
        member.arm(address(fw), abi.encodeCall(BreachZeroProxyFirewall.firewallApplyPolicies, (none)));
        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        member.call(address(retro), 0, abi.encodeCall(RetrofitVaultLogic.withdraw, (1 ether)));

        fw.firewallApplyPolicies(none);
    }

    function test_PolicyHash_CommitsToTheCodeOfTheModule() public {
        _install(address(0));
        BreachZeroProxyFirewall.PolicySet memory set = _policies(address(module));
        vm.prank(governance);
        fw.firewallSchedulePolicies(set);
        bytes32 scheduled = fw.firewallPolicyHash(set);

        // The module's code changes while the set waits out its delay.
        vm.etch(address(module), address(logic).code);
        assertTrue(fw.firewallPolicyHash(set) != scheduled);
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.expectRevert(BreachZeroProxyFirewall.PoliciesMismatch.selector);
        fw.firewallApplyPolicies(set);
    }

    // ------------------------------------------------------------------ deployability

    /// @dev The firewall carries the whole guard. EIP-170 allows 24,576 bytes of runtime code.
    function test_CodeSize_FitsTheDeploymentLimit() public view {
        assertLt(address(firewall).code.length, 24_576);
        assertGt(address(firewall).code.length, 0);
    }

    // ------------------------------------------------------------------ shadowed selectors

    function test_Selectors_AreExactlyTheCompiledAbi() public view {
        string memory artifact = vm.readFile("out/BreachZeroProxyFirewall.sol/BreachZeroProxyFirewall.json");
        string[] memory signatures = vm.parseJsonKeys(artifact, ".methodIdentifiers");
        bytes4[] memory own = firewall.firewallSelectors();

        assertEq(own.length, signatures.length, "one entry per external function");
        for (uint256 i = 0; i < signatures.length; ++i) {
            assertTrue(_contains(own, bytes4(keccak256(bytes(signatures[i])))), signatures[i]);
        }
        for (uint256 i = 0; i < own.length; ++i) {
            for (uint256 j = i + 1; j < own.length; ++j) {
                assertTrue(own[i] != own[j], "listed twice");
            }
        }
    }

    function _contains(bytes4[] memory list, bytes4 selector) private pure returns (bool) {
        for (uint256 i = 0; i < list.length; ++i) {
            if (list[i] == selector) return true;
        }
        return false;
    }

    function test_Clashes_ReportsTheSelectorsTheFirewallTakesForItself() public view {
        bytes4[] memory asked = new bytes4[](6);
        asked[0] = RetrofitVaultLogic.withdraw.selector;
        asked[1] = IBreachZeroGuard.unpause.selector;
        asked[2] = RetrofitVaultLogic.deposit.selector;
        asked[3] = BreachZeroProxyFirewall.firewallLogic.selector;
        asked[4] = IBreachZeroGuard.guardConfig.selector;
        asked[5] = bytes4(0);
        bytes4[] memory clashing = firewall.firewallClashes(asked);
        assertEq(clashing.length, 3);
        assertEq(clashing[0], IBreachZeroGuard.unpause.selector);
        assertEq(clashing[1], BreachZeroProxyFirewall.firewallLogic.selector);
        assertEq(clashing[2], IBreachZeroGuard.guardConfig.selector);
        assertEq(firewall.firewallClashes(new bytes4[](0)).length, 0);
    }

    /// @dev The check to run before a retrofit: every selector of the logic's compiled ABI.
    function test_Clashes_OverTheWholeAbiOfTheLogic() public view {
        string memory artifact = vm.readFile("out/RetrofitVault.sol/RetrofitVaultLogic.json");
        string[] memory signatures = vm.parseJsonKeys(artifact, ".methodIdentifiers");
        bytes4[] memory selectors = new bytes4[](signatures.length);
        for (uint256 i = 0; i < signatures.length; ++i) {
            selectors[i] = bytes4(keccak256(bytes(signatures[i])));
        }
        assertGt(selectors.length, 15);

        // One clash: both are ERC-1822 implementations, and both refuse to answer via a proxy.
        bytes4[] memory clashing = firewall.firewallClashes(selectors);
        assertEq(clashing.length, 1);
        assertEq(clashing[0], UUPSUpgradeable.proxiableUUID.selector);
    }

    function test_Shadowing_TheFirewallsFunctionWins() public {
        assertEq(firewall.proxiableUUID(), IMPLEMENTATION_SLOT, "answered on the implementation itself");
        assertEq(logic.proxiableUUID(), IMPLEMENTATION_SLOT);
        _install(address(0));
        // Through the proxy the call no longer reaches the logic's function of the same name.
        vm.expectRevert(BreachZeroProxyFirewall.FirewallNotInstalled.selector);
        retro.proxiableUUID();
    }
}
