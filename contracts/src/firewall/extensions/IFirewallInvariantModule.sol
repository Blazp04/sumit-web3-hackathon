// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IFirewallInvariantModule
/// @notice Protocol-specific invariants for a contract that is protected through
///         `BreachZeroProxyFirewall`, where they cannot be compiled into the protected contract.
/// @dev A module is a separate contract written for one protocol (the audit produces it). For
///      every call to a selector that has a policy, the firewall calls `snapshot` before the
///      logic runs and `check` after it, and hands `check` whatever `snapshot` returned.
///
///      Both functions are `view` and the firewall calls them with STATICCALL, so a module cannot
///      write anything, on the protected contract or anywhere else: the EVM reverts the call if
///      it tries. A module reads the protected contract through its public getters on `target`
///      (the proxy). Those getters must not have a firewall policy themselves: a guarded
///      selector takes the reentrancy lock, which is already held while a module runs.
///
///      `check` reports a broken post-condition by reverting with
///      `IBreachZeroGuard.InvariantViolated(bytes32 id)`. Any other revert of a module also
///      reverts the guarded call, so a module that fails for its own reasons blocks every
///      selector that has a policy until the policy set is replaced (which waits out the policy
///      delay) or the guard is disabled (which waits out the configuration delay).
///
///      What a module is trusted with: it can block or let through, nothing else. Its code is
///      pinned by hash when the policy set is scheduled, and the firewall refuses to call a
///      module whose code hash has changed. A module whose answers depend on its own mutable
///      storage or on other contracts is not covered by that pin, so write modules without
///      storage and without an owner.
interface IFirewallInvariantModule {
    /// @notice Pre-state the invariants need, taken before the logic contract runs.
    /// @param target The protected contract (the proxy). Read its state through its getters.
    /// @param caller `msg.sender` of the guarded call.
    /// @param selector First four bytes of the calldata of the guarded call.
    /// @param callData The whole calldata of the guarded call.
    /// @param value `msg.value` of the guarded call.
    /// @return pre Opaque to the firewall; passed to `check` unchanged.
    function snapshot(address target, address caller, bytes4 selector, bytes calldata callData, uint256 value)
        external
        view
        returns (bytes memory pre);

    /// @notice Post-conditions, checked after the logic contract ran. Reverts with
    ///         `InvariantViolated(id)` when one of them does not hold.
    function check(
        address target,
        address caller,
        bytes4 selector,
        bytes calldata callData,
        uint256 value,
        bytes calldata pre
    ) external view;
}
