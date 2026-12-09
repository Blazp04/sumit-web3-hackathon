// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {IBreachZeroGuard} from "../../../../src/firewall/IBreachZeroGuard.sol";
import {IDemoVault} from "../../../../src/firewall/demo/IDemoVault.sol";
import {ReentrancyAttacker} from "../../../../src/firewall/demo/ReentrancyAttacker.sol";
import {VaultCore} from "../../../../src/firewall/demo/VaultCore.sol";
import {BreachZeroProxyFirewall} from "../../../../src/firewall/extensions/BreachZeroProxyFirewall.sol";
import {FirewallFixture} from "../../utils/FirewallFixture.sol";
import {RetrofitVaultLogic, RetrofitVaultInvariants} from "./RetrofitVault.sol";

/// @notice Shared setup of the proxy retrofit tests: an initialised, funded UUPS vault behind an
///         OpenZeppelin `ERC1967Proxy`, and a firewall implementation that is not installed yet.
/// @dev `retro` and `fw` are the same address, the proxy, seen through the logic's ABI and
///      through the firewall's. The vault's owner is `governance`: the protocol's multisig holds
///      the upgrade power before the retrofit and is the guard's governance after it.
abstract contract RetrofitFixture is FirewallFixture {
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    /// @dev keccak256(abi.encode(uint256(keccak256("breachzero.firewall.storage.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant FIREWALL_STORAGE_SLOT =
        0xf8b3da990ae9e8c862d725e14f054aa9c43230a49bc71bf88e9c308c12277d00;
    uint128 internal constant HOLD_OFF = type(uint128).max;
    /// @dev What the reentrancy attacker deposits and asks for on every (re)entry.
    uint256 internal constant STAKE = 10 ether;
    /// @dev Slots of `RetrofitVaultLogic`: owner, feeRecipient, feeBps, balanceOf, totalDeposits.
    uint256 internal constant LOGIC_SLOTS = 5;
    uint256 internal constant SCANNED_SLOTS = 64;

    RetrofitVaultLogic internal logic;
    BreachZeroProxyFirewall internal firewall;
    RetrofitVaultInvariants internal module;

    RetrofitVaultLogic internal retro;
    BreachZeroProxyFirewall internal fw;
    IBreachZeroGuard internal guard;

    function setUp() public virtual override {
        super.setUp();
        logic = new RetrofitVaultLogic();
        // The vault is a UUPS contract owned by governance: governance runs the upgrade.
        firewall = new BreachZeroProxyFirewall(governance);
        module = new RetrofitVaultInvariants();
        retro = _deployVaultProxy();
        fw = BreachZeroProxyFirewall(payable(address(retro)));
        guard = IBreachZeroGuard(address(retro));
        _nextBlock();
    }

    /// @dev A proxy over `logic`, initialised and seeded with the same 200 ETH as the demo twins.
    function _deployVaultProxy() internal returns (RetrofitVaultLogic proxied) {
        ERC1967Proxy proxy =
            new ERC1967Proxy(address(logic), abi.encodeCall(RetrofitVaultLogic.initialize, (governance, feeRecipient)));
        proxied = RetrofitVaultLogic(payable(address(proxy)));
        _seed(VaultCore(address(proxy)));
    }

    function _implementationOf(address proxy) internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, IMPLEMENTATION_SLOT))));
    }

    /// @dev The demo's reentrancy attacker as a member of the vault behind `target`, one block
    ///      after its deposit so that the round trip ban is not what stops it.
    function _primedThief(address target) internal returns (ReentrancyAttacker thief) {
        vm.startPrank(attacker);
        thief = new ReentrancyAttacker(IDemoVault(target));
        thief.prime{value: STAKE}();
        vm.stopPrank();
        _nextBlock();
    }

    // ------------------------------------------------------------------ the logic's storage

    function _slot(address target, uint256 index) internal view returns (bytes32) {
        return vm.load(target, bytes32(index));
    }

    /// @dev The logic's own storage, read slot by slot from the proxy: exactly what the logic
    ///      declared, with nothing of the guard or the firewall in or after it.
    function _assertLogicLayout(uint256 expectedTotalDeposits, uint256 expectedFeeBps) internal view {
        assertEq(_slot(address(retro), 0), bytes32(uint256(uint160(governance))), "slot 0: owner");
        assertEq(_slot(address(retro), 1), bytes32(uint256(uint160(feeRecipient))), "slot 1: feeRecipient");
        assertEq(_slot(address(retro), 2), bytes32(expectedFeeBps), "slot 2: feeBps");
        assertEq(_slot(address(retro), 3), bytes32(0), "slot 3: base of the balance mapping");
        assertEq(_slot(address(retro), 4), bytes32(expectedTotalDeposits), "slot 4: totalDeposits");
        for (uint256 i = LOGIC_SLOTS; i < SCANNED_SLOTS; ++i) {
            assertEq(_slot(address(retro), i), bytes32(0), "a low slot the logic does not own is not empty");
        }
    }

    // ------------------------------------------------------------------ configuration

    /// @dev The demo configuration with the hold threshold switched off, as the retrofit requires.
    function _retrofitConfig() internal pure returns (IBreachZeroGuard.GuardConfig memory config) {
        config = _config();
        config.holdThreshold = HOLD_OFF;
    }

    function _policy(bytes4 selector, BreachZeroProxyFirewall.PolicyMode mode, bytes32 scope)
        internal
        pure
        returns (BreachZeroProxyFirewall.SelectorPolicy memory)
    {
        return BreachZeroProxyFirewall.SelectorPolicy({selector: selector, mode: mode, scope: scope});
    }

    /// @dev The policy set of the vault: the functions that move ETH are guarded, the two
    ///      administrative ones are privileged, everything else passes through.
    function _policies(address module_) internal pure returns (BreachZeroProxyFirewall.PolicySet memory set) {
        set.policies = new BreachZeroProxyFirewall.SelectorPolicy[](5);
        set.policies[0] =
            _policy(RetrofitVaultLogic.deposit.selector, BreachZeroProxyFirewall.PolicyMode.Guarded, SCOPE_DEPOSIT);
        set.policies[1] =
            _policy(RetrofitVaultLogic.withdraw.selector, BreachZeroProxyFirewall.PolicyMode.Guarded, SCOPE_WITHDRAW);
        set.policies[2] = _policy(
            RetrofitVaultLogic.claimLoyaltyRebate.selector, BreachZeroProxyFirewall.PolicyMode.Guarded, SCOPE_WITHDRAW
        );
        set.policies[3] = _policy(
            RetrofitVaultLogic.setFeeRecipient.selector, BreachZeroProxyFirewall.PolicyMode.Privileged, SCOPE_ADMIN
        );
        set.policies[4] =
            _policy(RetrofitVaultLogic.setFee.selector, BreachZeroProxyFirewall.PolicyMode.Privileged, SCOPE_ADMIN);
        _sort(set.policies);
        set.module = module_;
    }

    function _emptyPolicies() internal pure returns (BreachZeroProxyFirewall.PolicySet memory set) {
        set.policies = new BreachZeroProxyFirewall.SelectorPolicy[](0);
    }

    /// @dev The firewall wants its policies strictly ascending by selector.
    function _sort(BreachZeroProxyFirewall.SelectorPolicy[] memory policies) internal pure {
        for (uint256 i = 1; i < policies.length; ++i) {
            BreachZeroProxyFirewall.SelectorPolicy memory current = policies[i];
            uint256 j = i;
            while (j > 0 && policies[j - 1].selector > current.selector) {
                policies[j] = policies[j - 1];
                --j;
            }
            policies[j] = current;
        }
    }

    // ------------------------------------------------------------------ installing

    function _initData(IBreachZeroGuard.GuardConfig memory config, BreachZeroProxyFirewall.PolicySet memory set)
        internal
        view
        returns (bytes memory)
    {
        return _initDataFor(address(logic), address(0), config, set);
    }

    /// @dev The setup call of the upgrade: forward to `logic_`, measure `asset` (zero for ETH).
    function _initDataFor(
        address logic_,
        address asset,
        IBreachZeroGuard.GuardConfig memory config,
        BreachZeroProxyFirewall.PolicySet memory set
    ) internal view returns (bytes memory) {
        return abi.encodeCall(
            BreachZeroProxyFirewall.firewallInitialize, (logic_, asset, _roles(), config, CONFIG_DELAY, set)
        );
    }

    /// @dev The retrofit: one transaction of the protocol's owner, upgrade and initialisation
    ///      together.
    function _install(address module_) internal {
        vm.prank(governance);
        retro.upgradeToAndCall(address(firewall), _initData(_retrofitConfig(), _policies(module_)));
    }

    /// @dev Schedules `set`, waits out the policy delay and applies it.
    function _replacePolicies(BreachZeroProxyFirewall.PolicySet memory set) internal {
        vm.prank(governance);
        fw.firewallSchedulePolicies(set);
        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.roll(vm.getBlockNumber() + 1);
        fw.firewallApplyPolicies(set);
    }
}
