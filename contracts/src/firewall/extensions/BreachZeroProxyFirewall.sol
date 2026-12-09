// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";

import {BreachZeroGuard} from "../BreachZeroGuard.sol";
import {IBreachZeroGuard} from "../IBreachZeroGuard.sol";
import {IFirewallInvariantModule} from "./IFirewallInvariantModule.sol";

/// @dev The one function of an ERC-20 the firewall needs when the guarded asset is a token.
interface IGuardedAsset {
    function balanceOf(address account) external view returns (uint256);
}

/// @title BreachZeroProxyFirewall
/// @notice The ERC-1967 retrofit of the BreachZero contract firewall. It puts the checks of
///         `BreachZeroGuard` around a contract that is already deployed behind an upgradeable
///         proxy, without changing that contract's code:
///
///           before   proxy --delegatecall--> logic
///           after    proxy --delegatecall--> this firewall --delegatecall--> logic
///
///         The proxy's implementation is pointed at this contract and this contract forwards
///         every call to the real logic contract. `msg.sender`, `msg.value` and `msg.data` reach
///         the logic unchanged, the logic's storage stays where it was, and users keep calling
///         the same address.
///
/// Per-selector policy:
///
///   none         the default. The call is forwarded as it is. Every view function, and every
///                function nobody wrote a policy for, takes this path.
///   guarded      the call runs inside the guard's full sequence: reentrancy lock, scoped pause,
///                outflow measured on the balance, round trip ban, the three caps, attestation
///                at or above the threshold, invariants.
///   privileged   as guarded, and the call always needs an attestation.
///
/// What this retrofit does NOT give you, compared with inheriting the guard:
///
/// - No holds. A hold needs protocol code that debits the user when the hold opens and pays or
///   credits them when it ends, and a generic forwarder cannot add that to someone else's
///   logic. The alternative a forwarder could offer, delaying the whole call and running it
///   later without an attestation, is not a hold: what a delayed call pays is decided by the
///   state at the moment it finally runs, which a verdict given during the delay has not seen.
///   It would be a way around the attestation for anyone willing to wait, so it is not built.
///   Through the retrofit `HoldRequired` would be a dead end, and initialisation therefore
///   requires `holdThreshold == type(uint128).max`, which never triggers. The consequence for
///   liveness: an exit at or above `attestThreshold` has no path while no attestation can be
///   obtained, other than splitting it over several transactions that each stay below the
///   threshold (the block and window caps still bound those). `approveHold`, `cancelHold`,
///   `cancelOwnHold` and `finalizeHold` are still served and always revert with
///   `HoldNotPending`. A later
///   `scheduleConfig` could set a finite `holdThreshold`, because the guard's own configuration
///   functions cannot be wrapped from here; it would then act as a hard ceiling per transaction.
/// - Only what has a policy is checked. A function that moves assets and has no policy is not
///   locked, capped or attested, and it can be entered while a guarded call is running. A
///   policy covers a selector, not the code behind it: an external function that reaches the
///   same code by an internal call (a "withdraw all" variant, a batch function that loops
///   inside the logic) needs a policy of its own. A batch function that delegatecalls
///   `address(this)` per item (OpenZeppelin's Multicall) must NOT have one: each item comes
///   back in through the firewall and is checked there, and a policy on the batch function
///   would hold the lock those items need. A logic `fallback` that moves assets cannot be
///   covered at all, because no list of selectors reaches it. Views have no policy either, so a
///   view read from inside a guarded call sees its unfinished state.
/// - No meta-transactions. The firewall takes `msg.sender` for the account behind a call. A
///   logic contract that reads its sender from the end of the call data when a trusted forwarder
///   calls (ERC-2771) must not be retrofitted: the firewall cannot see that suffix, an
///   attestation would be issued for the forwarder and not for the user, and `attestedCall`
///   would run caller-chosen bytes in which the caller picks the sender (see
///   `BreachZeroGuard.attestedCall`).
/// - The logic runs in the same storage as the guard. Logic code that can write arbitrary
///   storage slots, or that delegatecalls into code an attacker chooses, can overwrite the
///   guard's state. The firewall cannot stop that; it only keeps its own state at ERC-7201
///   slots no ordinary Solidity layout uses.
///
/// Who can change what:
///
///   guard configuration   as in the guard: `scheduleConfig`, wait `configDelay`, `applyConfig`.
///   policies and module   the same pattern and the same delay (`firewallSchedulePolicies`,
///                         wait, `firewallApplyPolicies`). The module's code is pinned by hash
///                         when the set is scheduled.
///   guarded asset         nobody. It is fixed at initialisation: the thresholds, the cap floor
///                         and an open outflow window are amounts of that asset, and changing
///                         the unit under them would void them.
///   logic address         governance, at once (`firewallSetLogic`), including a setup call that
///                         runs in the proxy's storage.
///   removing the firewall governance, at once (`firewallUninstall`). A transparent proxy's
///                         admin can also repoint the proxy directly; the firewall is not asked.
///
/// Read the last two lines for what they are. After the retrofit the guard's `governance` role
/// holds the protocol's upgrade power, and whoever holds that can do anything behind the proxy:
/// new logic may move assets through functions no policy covers, and a setup call may rewrite
/// the guard's own state without any of the events a scheduled change emits. The delays on the
/// configuration and on the policy set therefore do NOT bind governance. They bind everyone
/// else, and they give a change that is made the regular way a public waiting period.
/// What follows from that:
///
/// - name as `governance` the address that held the upgrade power before the retrofit (the
///   owner of a UUPS contract, the owner of a transparent proxy's ProxyAdmin). On a UUPS proxy
///   the logic's own upgrade function stops working while the firewall is installed, so the
///   power MOVES to `governance`; with a wrong address it is lost;
/// - rotating `governance` through the guard's configuration timelock hands the upgrade power
///   over with it, and a policy set the old governance scheduled stays pending: the new
///   governance should cancel what it did not schedule;
/// - a protocol that wants upgrades delayed puts a timelock behind its governance address;
/// - `governance` has to call the proxy from outside. A proxy that governs itself (its logic
///   calls back into the proxy as `governance`) can change the logic but cannot uninstall:
///   the implementation check of the outer call refuses it.
///
/// One thing is checked on every forwarded call, policy or not: the logic may not move the
/// proxy to another implementation. The firewall re-reads the ERC-1967 implementation slot after
/// the logic returns and reverts with `ImplementationChanged` if it no longer points here. An
/// unprotected upgrade function in the logic is therefore not a way around the firewall, and a
/// UUPS logic's own `upgradeToAndCall` stops working while the firewall is installed (use
/// `firewallSetLogic`).
///
/// Shadowing. This contract serves the guard's external functions (attestations, holds, pause,
/// configuration, views) and the `firewall...` functions below itself. A logic function with
/// the same four-byte selector can no longer be reached through the proxy. `firewallClashes`
/// reports which selectors of a list are affected; run it over the logic's ABI before the
/// upgrade. `proxiableUUID()` is one of them when the logic is a UUPS contract, which is
/// harmless: both versions refuse to answer through a proxy.
///
/// @dev Storage. This contract runs in the PROXY's storage (the proxy delegatecalls it). It
///      declares no ordinary state variables: its own state is one struct at the ERC-7201 slot
///      of "breachzero.firewall.storage.v1", next to the guard's struct at
///      "breachzero.guard.storage.v2". One immutable holds this contract's own address; it lives
///      in the code, not in storage.
///
///      Installing. Deploy one firewall per protected proxy, naming the address that will run
///      the upgrade as `initializer` (the owner of a UUPS contract, the ProxyAdmin of a
///      transparent proxy). Then upgrade the proxy to this contract and call
///      `firewallInitialize` in the same transaction (`upgradeToAndCall`). Initialisation runs
///      once and only for that address: whoever initialises chooses the roles and the logic
///      address, which is control over everything behind the proxy, so it is not left to
///      whoever comes first when an upgrade is sent without its setup call. Until it is
///      initialised every forwarded call reverts. Only proxies that keep their implementation in
///      the ERC-1967 implementation slot are supported (ERC1967Proxy,
///      TransparentUpgradeableProxy, UUPS). Beacon proxies are not.
///
///      Reinstalling after `firewallUninstall`: the guard state is still there and cannot be
///      initialised twice. Upgrade back to this contract and have governance call
///      `firewallSetLogic`; until then forwarded calls revert. If the proxy was repointed
///      without `firewallUninstall`, the stored logic address may be stale: set it in the same
///      transaction as the upgrade.
contract BreachZeroProxyFirewall is BreachZeroGuard {
    // ------------------------------------------------------------------ types

    enum PolicyMode {
        None,
        Guarded,
        Privileged
    }

    struct SelectorPolicy {
        bytes4 selector;
        PolicyMode mode; // Guarded or Privileged; None is expressed by leaving the selector out
        bytes32 scope; // the guard scope the selector belongs to (pause, dashboards); not zero
    }

    /// @notice What the firewall adds to the guard's own configuration and what can change
    ///         later. It is replaced as a whole, behind the policy delay.
    struct PolicySet {
        SelectorPolicy[] policies; // strictly ascending by selector, at most 128
        address module; // invariant module, or the zero address for none
    }

    // ------------------------------------------------------------------ events

    event FirewallInitialized(address indexed logic, address indexed asset, bytes32 indexed policyHash, PolicySet set);
    event FirewallLogicChanged(address indexed previous, address indexed next);
    event FirewallPoliciesScheduled(bytes32 indexed policyHash, uint64 eta, PolicySet set);
    event FirewallPoliciesApplied(bytes32 indexed policyHash);
    event FirewallPoliciesCancelled(bytes32 indexed policyHash);
    event FirewallUninstalled(address indexed newImplementation);

    // ------------------------------------------------------------------ errors

    /// @notice No logic address is set: the firewall was never initialised, or it was
    ///         uninstalled and reinstalled without setting the logic again.
    error FirewallNotInitialized();
    /// @notice The call did not come through an ERC-1967 proxy that points at this contract.
    error FirewallNotInstalled();
    error LogicInvalid(address logic);
    /// @notice The guarded asset is neither zero (ETH) nor a contract.
    error AssetInvalid(address asset);
    error PolicyInvalid(bytes32 reason);
    error PoliciesNotScheduled();
    error PoliciesNotReady(uint64 eta);
    error PoliciesMismatch();
    /// @notice The forwarded code changed the proxy's ERC-1967 implementation slot.
    error ImplementationChanged();
    /// @notice The invariant module's code is not the code that was scheduled.
    error ModuleCodeChanged(address module);
    /// @notice The hold path does not exist behind the retrofit (see the contract notes).
    error HoldsNotAvailable();
    error InitializerInvalid();
    /// @notice Only the address named at deployment may initialise.
    error NotInitializer();

    // ------------------------------------------------------------------ constants

    uint256 private constant _MAX_POLICIES = 128;
    /// @dev The only `holdThreshold` initialisation accepts: no outflow reaches it.
    uint128 private constant _HOLD_THRESHOLD_OFF = type(uint128).max;
    uint256 private constant _SELECTOR_LENGTH = 4;

    /// @dev keccak256(abi.encode(uint256(keccak256("breachzero.firewall.storage.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant _FIREWALL_STORAGE_SLOT =
        0xf8b3da990ae9e8c862d725e14f054aa9c43230a49bc71bf88e9c308c12277d00;
    /// @dev Transient flag: a call with a policy is between the guard's two halves.
    ///      keccak256("breachzero.firewall.transient.forwarding")
    bytes32 private constant _T_FORWARDING = 0x58164a75b00fd3af00e88473c212f9ee8c8917be9aa3284a825718d4121e3b4d;

    /// @dev This contract's own address, to tell a delegatecall from a direct call and to
    ///      recognise the proxy's implementation slot.
    address private immutable _SELF = address(this);
    /// @dev The one address that may call `firewallInitialize`.
    address private immutable _INITIALIZER;

    // ------------------------------------------------------------------ storage

    struct StoredPolicy {
        PolicyMode mode;
        bytes32 scope;
    }

    /// @custom:storage-location erc7201:breachzero.firewall.storage.v1
    struct FirewallStorage {
        /// @dev One slot, read on every forwarded call.
        address logic;
        /// @dev Copy of the guard's `configDelay`, which is fixed at initialisation.
        uint32 policyDelay;
        uint64 pendingEta;
        address module;
        address asset;
        bytes32 moduleCodeHash;
        bytes32 policyHash;
        bytes32 pendingHash;
        mapping(bytes4 => StoredPolicy) policies;
        bytes4[] selectors;
        bytes32[] scopes;
    }

    // ------------------------------------------------------------------ installation

    /// @param initializer The address that will upgrade the proxy to this contract and, in the
    ///        same call, initialise it: `msg.sender` of the proxy's `upgradeToAndCall` as the
    ///        implementation sees it (a UUPS contract's owner, a transparent proxy's ProxyAdmin).
    constructor(address initializer) {
        if (initializer == address(0)) revert InitializerInvalid();
        _INITIALIZER = initializer;
    }

    /// @notice One-time initialisation, meant to be the `data` of the proxy's `upgradeToAndCall`.
    ///         Only the initializer named at deployment may call it.
    /// @param logic_ The logic contract the proxy pointed at before the upgrade.
    /// @param asset The guarded asset, for good: an ERC-20 whose balance of the proxy is measured,
    ///        or the zero address for ETH. Thresholds and the cap floor are amounts of it.
    /// @param roles Guard roles (see `IBreachZeroGuard.GuardRoles`). `governance` gets the logic
    ///        address and the removal of the firewall on top: see the contract notes.
    /// @param config Guard configuration; `holdThreshold` must be `type(uint128).max`.
    /// @param configDelay_ Delay of guard configuration changes and of policy changes, in seconds.
    /// @param set Initial policies and invariant module. Applied at once: this is the moment
    ///        protection is switched on.
    function firewallInitialize(
        address logic_,
        address asset,
        GuardRoles calldata roles,
        GuardConfig calldata config,
        uint32 configDelay_,
        PolicySet calldata set
    ) external {
        _requireInstalled();
        if (msg.sender != _INITIALIZER) revert NotInitializer();
        if (config.holdThreshold != _HOLD_THRESHOLD_OFF) revert ConfigInvalid("holdThreshold");
        // Reverts with `GuardAlreadyInitialized` on a second call: the roles can never be empty.
        _guardInit(roles, config, configDelay_);
        FirewallStorage storage $ = _firewallStorage();
        _setLogic(logic_);
        if (asset != address(0) && asset.code.length == 0) revert AssetInvalid(asset);
        $.asset = asset;
        // A token that does not answer `balanceOf` would fail every guarded call later.
        _guardAssets();
        $.policyDelay = configDelay_;
        _validatePolicies(set);
        emit FirewallInitialized(logic_, asset, _storePolicies(set), set);
    }

    /// @notice Points the firewall at another logic contract and, when `setupCall` is not empty,
    ///         runs it on the new logic by delegatecall (a migration or re-initialiser).
    ///         Governance only, no delay: see "Who can change what" in the contract notes.
    function firewallSetLogic(address newLogic, bytes calldata setupCall) external {
        _requireInstalled();
        _requireGovernance();
        _requireNotForwarding();
        FirewallStorage storage $ = _firewallStorage();
        address previous = $.logic;
        _setLogic(newLogic);
        emit FirewallLogicChanged(previous, newLogic);
        if (setupCall.length != 0) {
            (bool ok, bytes memory result) = newLogic.delegatecall(setupCall);
            if (!ok) _bubble(result);
            _requireImplementationUnchanged();
        }
    }

    /// @notice Takes the firewall out: points the proxy at `newImplementation` (normally the
    ///         logic contract itself). Governance only, no delay. The guard's state stays in the
    ///         proxy's storage, unused. The stored logic address is cleared, so a later
    ///         reinstall forwards nothing until governance sets the logic again, and a pending
    ///         policy set is dropped.
    function firewallUninstall(address newImplementation) external {
        _requireInstalled();
        _requireGovernance();
        _requireNotForwarding();
        if (newImplementation == _SELF) revert LogicInvalid(newImplementation);
        FirewallStorage storage $ = _firewallStorage();
        $.logic = address(0);
        // A policy set that was waiting does not outlive the installation it was scheduled for.
        $.pendingHash = bytes32(0);
        $.pendingEta = 0;
        // Rejects an address without code and emits the ERC-1967 `Upgraded` event.
        ERC1967Utils.upgradeToAndCall(newImplementation, "");
        emit FirewallUninstalled(newImplementation);
    }

    /// @notice ERC-1822: lets a UUPS logic contract accept this firewall as an upgrade target.
    /// @dev Answers only when called on this contract directly, like every UUPS implementation.
    function proxiableUUID() external view returns (bytes32) {
        if (address(this) != _SELF) revert FirewallNotInstalled();
        return ERC1967Utils.IMPLEMENTATION_SLOT;
    }

    // ------------------------------------------------------------------ policies (timelocked)

    /// @notice Schedules a replacement of the whole policy set. Governance only. Scheduling
    ///         again replaces the pending set and restarts its delay.
    function firewallSchedulePolicies(PolicySet calldata set) external {
        _requireGovernance();
        _validatePolicies(set);
        FirewallStorage storage $ = _firewallStorage();
        bytes32 policyHash = _hashPolicies(set);
        uint64 eta = uint64(block.timestamp) + $.policyDelay;
        $.pendingHash = policyHash;
        $.pendingEta = eta;
        emit FirewallPoliciesScheduled(policyHash, eta, set);
    }

    /// @notice Applies the scheduled policy set once its delay has passed. Anyone may call it,
    ///         with exactly the set that was scheduled, but not from inside a guarded call.
    /// @dev The hash covers the module's code hash, so a module whose code changed between
    ///      scheduling and applying is a mismatch.
    function firewallApplyPolicies(PolicySet calldata set) external {
        FirewallStorage storage $ = _firewallStorage();
        bytes32 policyHash = $.pendingHash;
        if (policyHash == bytes32(0)) revert PoliciesNotScheduled();
        uint64 eta = $.pendingEta;
        if (block.timestamp < eta) revert PoliciesNotReady(eta);
        if (_hashPolicies(set) != policyHash) revert PoliciesMismatch();
        _requireNotForwarding();
        $.pendingHash = bytes32(0);
        $.pendingEta = 0;
        _storePolicies(set);
        emit FirewallPoliciesApplied(policyHash);
    }

    function firewallCancelPolicies() external {
        _requireGovernance();
        FirewallStorage storage $ = _firewallStorage();
        bytes32 policyHash = $.pendingHash;
        if (policyHash == bytes32(0)) revert PoliciesNotScheduled();
        $.pendingHash = bytes32(0);
        $.pendingEta = 0;
        emit FirewallPoliciesCancelled(policyHash);
    }

    // ------------------------------------------------------------------ views

    function firewallLogic() external view returns (address) {
        return _firewallStorage().logic;
    }

    /// @notice The address that may (or did) initialise a proxy that points at this contract.
    function firewallInitializer() external view returns (address) {
        return _INITIALIZER;
    }

    /// @notice The guarded asset: an ERC-20, or the zero address for ETH. Fixed at initialisation.
    function firewallAsset() external view returns (address) {
        return _firewallStorage().asset;
    }

    /// @notice The policy set in force and its hash.
    function firewallPolicies() external view returns (PolicySet memory set, bytes32 policyHash) {
        FirewallStorage storage $ = _firewallStorage();
        uint256 count = $.selectors.length;
        set.policies = new SelectorPolicy[](count);
        for (uint256 i = 0; i < count; ++i) {
            bytes4 selector = $.selectors[i];
            StoredPolicy storage policy = $.policies[selector];
            set.policies[i] = SelectorPolicy({selector: selector, mode: policy.mode, scope: policy.scope});
        }
        set.module = $.module;
        policyHash = $.policyHash;
    }

    /// @notice The policy of one selector. `None` with a zero scope means plain pass-through.
    function firewallPolicyOf(bytes4 selector) external view returns (PolicyMode mode, bytes32 scope) {
        StoredPolicy storage policy = _firewallStorage().policies[selector];
        return (policy.mode, policy.scope);
    }

    function firewallPendingPolicies() external view returns (bytes32 policyHash, uint64 eta) {
        FirewallStorage storage $ = _firewallStorage();
        return ($.pendingHash, $.pendingEta);
    }

    /// @notice The hash a policy set is scheduled and applied under:
    ///         `keccak256(abi.encode(set, codeHashOfModule))`, with a zero code hash for no
    ///         module. It depends on the module's code as it is now.
    function firewallPolicyHash(PolicySet calldata set) external view returns (bytes32) {
        return _hashPolicies(set);
    }

    /// @notice Every selector this contract serves itself: the guard's external functions and
    ///         the firewall's own. A logic function with one of these selectors is shadowed.
    function firewallSelectors() external pure returns (bytes4[] memory selectors) {
        bytes memory own = _OWN_SELECTORS;
        uint256 count = own.length / _SELECTOR_LENGTH;
        selectors = new bytes4[](count);
        for (uint256 i = 0; i < count; ++i) {
            selectors[i] = _selectorAt(own, i);
        }
    }

    /// @dev The selectors this contract serves itself, four bytes each, one after the other:
    ///      the guard's external functions in the order of `IBreachZeroGuard`, then the
    ///      firewall's own in the order of this file. Written out as bytes to keep them out of
    ///      the code size; `test_Selectors_AreExactlyTheCompiledAbi` holds the list to the
    ///      compiled ABI, so a function that is added, removed or changed fails that test until
    ///      the list follows.
    bytes private constant _OWN_SELECTORS =
        // IBreachZeroGuard
            hex"4c20c83b9c65c0579b9e3d7bf698da2594d0d3a66e4ccecb"
            hex"245506708ca558307e75bc5fe00ea66838b545408ee9b389"
            hex"5ae4172cecbf23112f5a04402f4dae9f6bbac0b2694832e3"
            hex"473f6f40f7473b44aeddb7d8e28b473a7e1ca5b1f46d0676"
            hex"73c6a288c3c36c98d943e2b9672d1fe2f1836c61"
        // BreachZeroProxyFirewall
            hex"37022b774c53722edbeb49a052d1902da9ec93eb2b6280d1"
            hex"50c27abfbba49aafde18af020ac67ae9be0bc91cf06a71cd"
            hex"fdc815c1e4aeb00a82580aa038674d3b";

    /// @notice Which of `selectors` (for example every selector of the logic's ABI) this
    ///         contract serves itself, so that the logic's function with that selector cannot be
    ///         reached through the proxy. Returned in the order given.
    function firewallClashes(bytes4[] calldata selectors) external pure returns (bytes4[] memory clashing) {
        bytes memory own = _OWN_SELECTORS;
        clashing = new bytes4[](selectors.length);
        uint256 found;
        for (uint256 i = 0; i < selectors.length; ++i) {
            if (_contains(own, selectors[i])) clashing[found++] = selectors[i];
        }
        assembly ("memory-safe") {
            mstore(clashing, found)
        }
    }

    /// @inheritdoc BreachZeroGuard
    /// @dev The distinct scopes of the policy set in force.
    function guardScopes() public view override returns (bytes32[] memory) {
        return _firewallStorage().scopes;
    }

    // ------------------------------------------------------------------ forwarding

    /// @dev The one way in for everything this contract does not serve itself. Calldata shorter
    ///      than four bytes, a plain ETH transfer included, is looked up as its bytes
    ///      right-padded with zeros. A policy on 0x00000000 therefore covers the logic's
    ///      `receive` function. There is no separate `receive` here on purpose: the payable
    ///      fallback takes plain transfers as well, and a second entry point would put the
    ///      forwarding code into the contract twice.
    fallback() external payable {
        _forward();
    }

    /// @dev Never returns to its caller: it ends in a raw return or a revert.
    function _forward() private {
        FirewallStorage storage $ = _firewallStorage();
        address logic_ = $.logic;
        if (logic_ == address(0)) revert FirewallNotInitialized();
        StoredPolicy storage policy = $.policies[msg.sig];
        PolicyMode mode = policy.mode;

        bool active;
        uint256 assetsBefore;
        bytes memory pre;
        if (mode != PolicyMode.None) {
            (active, assetsBefore, pre) = _guardBefore(policy.scope);
            // `active` means the guard holds its lock, so this flag is never set twice.
            if (active) _setForwarding(1);
        }

        (bool ok, bytes memory result) = logic_.delegatecall(msg.data);
        if (!ok) _bubble(result);
        _requireImplementationUnchanged();

        if (active) {
            _guardAfter(mode == PolicyMode.Privileged, assetsBefore, pre);
            _setForwarding(0);
        }
        assembly ("memory-safe") {
            return(add(result, 0x20), mload(result))
        }
    }

    // ------------------------------------------------------------------ guard hooks

    /// @dev Nothing here opens a hold, so none can ever be pending.
    function _guardHasHolds() internal pure override returns (bool) {
        return false;
    }

    /// @dev Holds can never be opened here, so these two are unreachable.
    function _onHoldReleased(address, uint256) internal pure override {
        revert HoldsNotAvailable();
    }

    function _onHoldCancelled(address, uint256) internal pure override {
        revert HoldsNotAvailable();
    }

    /// @dev Runs inside the forwarded call, so `msg.sender`, `msg.sig`, `msg.data` and
    ///      `msg.value` are those of the guarded call. The module is called with STATICCALL.
    function _guardSnapshot() internal view override returns (bytes memory) {
        FirewallStorage storage $ = _firewallStorage();
        address module = $.module;
        if (module == address(0)) return "";
        if (module.codehash != $.moduleCodeHash) revert ModuleCodeChanged(module);
        return IFirewallInvariantModule(module).snapshot(address(this), msg.sender, msg.sig, msg.data, msg.value);
    }

    function _guardInvariants(bytes memory pre) internal view override {
        address module = _firewallStorage().module;
        if (module == address(0)) return;
        IFirewallInvariantModule(module).check(address(this), msg.sender, msg.sig, msg.data, msg.value, pre);
    }

    function _guardAssets() internal view override returns (uint256) {
        address asset = _firewallStorage().asset;
        return asset == address(0) ? address(this).balance : IGuardedAsset(asset).balanceOf(address(this));
    }

    /// @dev ETH sent along with a call is an inflow of the guarded asset only when that is ETH.
    function _guardAssetIsNative() internal view override returns (bool) {
        return _firewallStorage().asset == address(0);
    }

    // ------------------------------------------------------------------ plumbing

    /// @dev Strictly ascending selectors make the encoding of a set unique and rule out a
    ///      selector with two policies. A policy on a selector this contract serves itself would
    ///      never be reached, so it is refused instead of being stored as if it protected
    ///      something.
    function _validatePolicies(PolicySet calldata set) private view {
        uint256 count = set.policies.length;
        if (count > _MAX_POLICIES) revert PolicyInvalid("count");
        bytes memory own = _OWN_SELECTORS;
        bytes4 previous;
        for (uint256 i = 0; i < count; ++i) {
            SelectorPolicy calldata policy = set.policies[i];
            if (i != 0 && policy.selector <= previous) revert PolicyInvalid("order");
            if (policy.mode == PolicyMode.None) revert PolicyInvalid("mode");
            if (policy.scope == bytes32(0)) revert PolicyInvalid("scope");
            if (_contains(own, policy.selector)) revert PolicyInvalid("shadowed");
            previous = policy.selector;
        }
        if (set.module != address(0) && set.module.code.length == 0) revert PolicyInvalid("module");
    }

    function _storePolicies(PolicySet calldata set) private returns (bytes32 policyHash) {
        FirewallStorage storage $ = _firewallStorage();
        uint256 count = $.selectors.length;
        for (uint256 i = 0; i < count; ++i) {
            delete $.policies[$.selectors[i]];
        }
        delete $.selectors;
        delete $.scopes;

        count = set.policies.length;
        for (uint256 i = 0; i < count; ++i) {
            SelectorPolicy calldata policy = set.policies[i];
            $.policies[policy.selector] = StoredPolicy({mode: policy.mode, scope: policy.scope});
            $.selectors.push(policy.selector);
            if (!_hasScope(policy.scope)) $.scopes.push(policy.scope);
        }
        $.module = set.module;
        $.moduleCodeHash = _codeHashOf(set.module);
        policyHash = _hashPolicies(set);
        $.policyHash = policyHash;
    }

    function _hasScope(bytes32 scope) private view returns (bool) {
        FirewallStorage storage $ = _firewallStorage();
        uint256 count = $.scopes.length;
        for (uint256 i = 0; i < count; ++i) {
            if ($.scopes[i] == scope) return true;
        }
        return false;
    }

    function _hashPolicies(PolicySet calldata set) private view returns (bytes32) {
        return keccak256(abi.encode(set, _codeHashOf(set.module)));
    }

    function _codeHashOf(address module) private view returns (bytes32) {
        return module == address(0) ? bytes32(0) : module.codehash;
    }

    function _setLogic(address logic_) private {
        FirewallStorage storage $ = _firewallStorage();
        if (logic_.code.length == 0 || logic_ == _SELF || logic_ == address(this)) revert LogicInvalid(logic_);
        $.logic = logic_;
    }

    function _contains(bytes memory packed, bytes4 selector) private pure returns (bool) {
        uint256 count = packed.length / _SELECTOR_LENGTH;
        for (uint256 i = 0; i < count; ++i) {
            if (_selectorAt(packed, i) == selector) return true;
        }
        return false;
    }

    function _selectorAt(bytes memory packed, uint256 index) private pure returns (bytes4 selector) {
        assembly ("memory-safe") {
            // A 32-byte read that starts at the selector; the 28 bytes after it are shifted out.
            selector := shl(224, shr(224, mload(add(add(packed, 0x20), mul(index, _SELECTOR_LENGTH)))))
        }
    }

    /// @dev True only for a delegatecall from a proxy whose ERC-1967 implementation is this
    ///      contract.
    function _requireInstalled() private view {
        if (address(this) == _SELF || ERC1967Utils.getImplementation() != _SELF) revert FirewallNotInstalled();
    }

    function _requireImplementationUnchanged() private view {
        if (ERC1967Utils.getImplementation() != _SELF) revert ImplementationChanged();
    }

    function _requireGovernance() private view {
        if (msg.sender != _guardGovernance()) revert NotGovernance();
    }

    /// @dev The policy set, the logic and the installation do not change under a guarded call.
    function _requireNotForwarding() private view {
        bool forwarding;
        assembly ("memory-safe") {
            forwarding := tload(_T_FORWARDING)
        }
        if (forwarding) revert GuardReentrancy();
    }

    function _setForwarding(uint256 value) private {
        assembly ("memory-safe") {
            tstore(_T_FORWARDING, value)
        }
    }

    function _bubble(bytes memory result) private pure {
        assembly ("memory-safe") {
            revert(add(result, 0x20), mload(result))
        }
    }

    /// @dev Fetched inside every function that needs it, never passed as an argument: see
    ///      `BreachZeroGuard._guardStorage`.
    function _firewallStorage() private pure returns (FirewallStorage storage $) {
        assembly ("memory-safe") {
            $.slot := _FIREWALL_STORAGE_SLOT
        }
    }
}
