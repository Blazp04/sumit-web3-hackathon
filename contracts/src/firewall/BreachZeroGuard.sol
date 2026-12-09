// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "./IBreachZeroGuard.sol";

/// @title BreachZeroGuard
/// @notice The on-chain part of the BreachZero contract firewall. A protected contract inherits
///         this, initializes it once and puts `guarded(scope)` on the functions that move assets
///         and `guardedPrivileged(scope)` on its administrative functions.
///
/// What a guarded call goes through, in order:
///
///   before the body   kill switch, reentrancy lock, scoped pause, a new outflow window if the
///                     previous one has ended, snapshot of the guarded assets and of the
///                     protocol's own pre-state;
///   after the body    the inflow and the outflow are MEASURED from the balance change (never
///                     taken from an argument), then: same-block round trip ban, the actor's own
///                     inflow of the window is netted off, transaction cap, block cap, window
///                     cap, hold threshold, attestation threshold, the protocol's own invariants.
///
/// Money rules of the guard itself:
/// - every role can block or delay a call; no role can move assets or change who is paid;
/// - a hold is only ever paid to the account that opened it, `finalizeHold` can be called by
///   anyone once the delay has passed, and the account can take a pending hold back whenever it
///   likes (`cancelOwnHold`);
/// - the verdict signer can cancel a hold once; the account's next hold, whenever it is opened,
///   is forced and cannot be cancelled, so a verdict can delay an exit but not freeze it;
/// - the guardian can pause one scope for a bounded time and then has to wait out a cooldown that
///   is at least as long, so a scope is never paused more than half of the time;
/// - every configuration change, the kill switch included, waits out `configDelay`.
///
/// How long an exit can be delayed. An account that asks again as soon as it can is paid after at
/// most
///
///     holdDelay + forcedHoldDelay + 3 * maxPauseDuration
///
/// One ordinary hold cancelled just before its release, then one forced hold that nobody but the
/// account can cancel. The pause term is one pause for each of the three moments at which
/// something has to be done while the scope is open: the first request, the second request, the
/// payout. A pause cannot be extended or followed by another before `pauseCooldown` has passed,
/// so each of those moments is put off by one pause at most, provided the step is taken within
/// `pauseCooldown` of the pause ending. The forced entitlement does not expire, so an account
/// that is slower than that loses the time it took and nothing else.
///
/// The cap model. All three caps are measured against one base, per outflow window:
///
/// - a window opens with the first guarded call (inflow or outflow) at or after the end of the
///   previous one, and lasts the `windowSeconds` in force at that moment;
/// - its base is the guarded value at that moment: `_guardAssets()` minus what is owed to pending
///   holds, and minus the value arriving with the opening call itself;
/// - nothing raises the base afterwards: not a deposit in the same transaction, the same block or
///   later in the window;
/// - value that the base counted and that has since been promised to a hold stops counting at
///   once (and counts again if the hold is cancelled): the caps are measured against the base or,
///   when that is less, against the guarded value as it is now plus what the window has already
///   counted out. So the caps follow what will be left once the hold is paid;
/// - `cap(bps) = max(capFloor, base * bps / 10_000)`, and at most `capCeiling` when one is set.
///
/// Netting. Every actor has an inflow credit: what it put in during the current window and has
/// not taken out again. An outflow is counted against the caps only for the part that exceeds the
/// actor's credit, and uses the credit up. So an account can always take back what it added in
/// this window without spending anyone else's budget, and washing money through the contract no
/// longer exhausts the caps. The invariants the arithmetic below is written to keep:
///
///   N1  credit only comes from measured inflow of calls in which the account was the actor, and
///       each unit of it is used once: by a direct outflow of that actor, or by a hold (N3);
///   N2  credit belongs to one window: when the next window opens, what is left counts for
///       nothing (the money it stood for is part of the new base);
///   N3  opening a hold uses up the credit it covers. The hold is how that money leaves, outside
///       the caps; if the credit survived, the same deposit would pay for a second, direct
///       outflow, and that one would be other people's money;
///   N4  the sum of what is counted against the window cap never exceeds the cap, so within one
///       window the guarded assets cannot fall by more than the window cap below what they were
///       when it opened, released holds aside. Per block and per transaction likewise.
///
/// Thresholds are about size, not about whose money it is: `attestThreshold` and `holdThreshold`
/// are compared with the GROSS outflow of the transaction.
///
/// Known limits of this model, by design:
/// - windows are fixed, not sliding: the end of one window and the start of the next can together
///   let up to two windows' worth out in a short time;
/// - capital that is deposited before a window opens is part of that window's base and so raises
///   its caps. `capCeiling` is the bound on that: set it;
/// - the first window after deployment opens on whatever the contract holds at its first guarded
///   call (usually nothing), so until it ends the caps are `capFloor`. What an account deposits
///   during that window it can still take back uncounted;
/// - the thresholds work per transaction. Across transactions only the block cap and the window
///   cap bind;
/// - the outflow accumulator belongs to the transaction, so unrelated accounts whose calls share
///   one transaction (a bundle, a batch) share the thresholds: the second may need an attestation
///   or a hold because of the first. That is the price of counting a split exit as one;
/// - an actor that really takes cap-sized liquidity out each window keeps the direct path at its
///   cap for everyone. The hold path stays open; a function with no hold path is then unavailable
///   until the window ends. Any circuit breaker has this trade-off;
/// - inflow is measured, not attributed: whatever raises the guarded balance during a guarded
///   call counts as the actor's inflow, whoever paid for it;
/// - one call is measured by its net balance change. Value that arrives with the call
///   (`msg.value`) is seen separately, but an asset that the body itself pulls in and pays out
///   again in the same call cancels out before the guard looks: such a call shows no outflow, to
///   the caps and to the thresholds alike;
/// - to the guard a contract that calls for many users (a router) is one account: its users share
///   one inflow credit and one round trip ban;
/// - the round trip ban arms when an account has put in `attestThreshold` or more during a
///   block. With that threshold "off" (type(uint128).max) the ban never arms.
///
/// Hosts whose sender is not `msg.sender`. The guard keys attestations, the round trip ban, the
/// netting and `cancelOwnHold` on `_guardActor()`, which is `msg.sender` unless the host says
/// otherwise. A host that takes meta-transactions (ERC-2771: the sender is read from the end of
/// the call data when a trusted forwarder calls) MUST override `_guardActor` and
/// `_guardContextSuffixLength` together. If it does not, `attestedCall` is a way to act as any
/// account: see there.
///
/// @dev Storage. The guard has no ordinary state variables. Everything persistent lives in one
///      struct at an ERC-7201 slot and everything per-transaction lives in EIP-1153 transient
///      storage at slots derived from namespace strings, so the guard cannot collide with the
///      layout of the contract that inherits it, in whatever order, and can run by delegatecall
///      inside a proxy. The contract has no immutables and no constructor for the same reason.
///
///      Transient state is cleared by the EVM at the end of the transaction. Within a transaction
///      it is shared by every call into this contract on purpose: several senders working
///      together in one transaction share one outflow accumulator.
///
///      Units. Thresholds, caps and hold amounts are denominated in the guarded asset, which is
///      whatever `_guardAssets()` measures (this contract's ETH balance unless overridden).
///      The base, the caps and what is counted against them are stored in 104 bits, an
///      account's inflow credit and its inflow of the block in 88 bits. Anything larger is
///      clamped: a clamped base or cap is a stricter cap, a clamped credit means the rest of the
///      outflow is counted, and an `attestThreshold` above 2^88 - 1 never arms the round trip
///      ban. Block numbers and timestamps are stored in 40 bits, the window counter in 32.
///
///      Only external entry points should be guarded: a guarded function that calls another
///      guarded function of the same contract hits the reentrancy lock.
abstract contract BreachZeroGuard is IBreachZeroGuard {
    // ------------------------------------------------------------------ limits

    uint256 private constant _BPS = 10_000;
    /// @dev Longest delay before anyone may finalize an ordinary hold. The shortest is one second:
    ///      a hold that could be released in the transaction that opened it would be a way around
    ///      every cap and threshold, not a hold.
    uint256 private constant _MAX_HOLD_DELAY = 7 days;
    /// @dev Longest delay of a forced hold. A forced hold cannot be cancelled, so this bounds how
    ///      long the verdict signer can keep an account waiting.
    uint256 private constant _MAX_FORCED_HOLD_DELAY = 30 days;
    uint256 private constant _MAX_PAUSE_DURATION = 7 days;
    /// @dev Longest outflow window. A used-up window cap blocks direct exits until the window
    ///      ends, so an unbounded window would turn a rate limit into a freeze for a contract
    ///      that offers no hold path.
    uint256 private constant _MAX_WINDOW_SECONDS = 30 days;
    /// @dev Shortest configuration timelock. With none, governance could switch the guard off
    ///      in the transaction that drains the contract.
    uint256 private constant _MIN_CONFIG_DELAY = 1 hours;
    /// @dev Longest configuration timelock. If an invariant is ever broken for good, every guarded
    ///      call reverts until governance switches the guard off, and that waits out this delay.
    uint256 private constant _MAX_CONFIG_DELAY = 30 days;
    /// @dev How long after its eta a scheduled change can still be applied. A change that
    ///      governance scheduled and then forgot must not stay loaded for anyone to fire.
    uint256 private constant _CONFIG_GRACE = 14 days;
    uint256 private constant _MAX_ATTESTERS = 16;
    /// @dev Largest base, cap and counter the caps can track (see the contract notes).
    uint256 private constant _MAX_TRACKED = type(uint104).max;
    /// @dev Largest inflow credit and inflow of one block an account record can hold.
    uint256 private constant _MAX_CREDIT = type(uint88).max;

    string private constant _VERSION = "2";
    /// @dev Id reported through `InvariantViolated` when a hold release takes more out of the
    ///      guarded assets than the hold was opened for.
    bytes32 private constant _INV_HOLD_PAYOUT = "guard.hold.payout";
    /// @dev Reason reported through `HoldCancelled` when the account took its own hold back.
    bytes32 private constant _REASON_ACCOUNT = "account";

    // ------------------------------------------------------------------ EIP-712 and ECDSA

    /// @dev keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    bytes32 private constant _DOMAIN_TYPEHASH = 0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f;
    /// @dev keccak256("Attestation(address account,address target,bytes4 selector,bytes32 callDataHash,uint256 value,uint256 nonce,uint64 deadline,uint64 maxBlock)")
    bytes32 private constant _ATTESTATION_TYPEHASH = 0x529e3b29a4068cc5601444cdeda8b66af1fd5101be05c7f0d6e1186d09f5f5c8;
    /// @dev keccak256("BreachZeroGuard")
    bytes32 private constant _NAME_HASH = 0x7a00336113a1f22427317f4d54b7682e24a73f0b2dc5267c3549f99ec61cfbd5;
    /// @dev keccak256("1"). The EIP-712 domain version is the version of the signed type, which
    ///      did not change; it is not `guardVersion()`.
    bytes32 private constant _DOMAIN_VERSION_HASH = 0xc89efdaa54c0f20c7adf612882df0950f5a951637e0307cdcb4c672f298b8bc6;
    uint256 private constant _SIGNATURE_LENGTH = 65;
    /// @dev Half of the secp256k1 group order. Signatures with a larger `s` are the malleable
    ///      twin of a valid signature and are rejected.
    uint256 private constant _SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // ------------------------------------------------------------------ slots

    /// @dev keccak256(abi.encode(uint256(keccak256("breachzero.guard.storage.v2")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant _STORAGE_SLOT = 0x4971c69e6bae30265dce78a754de6fac64517edb32d68464839d639e1b3e9a00;

    /// @dev Transient slot of the reentrancy lock. keccak256("breachzero.guard.transient.lock")
    bytes32 private constant _T_LOCK = 0x08fbdfd95f0541652113a688be6ff75feb8efc9149c418e2cf8b7c335901c9f0;
    /// @dev Transient slot of the gross outflow accumulated in this transaction, which the two
    ///      thresholds are compared with. keccak256("breachzero.guard.transient.txOutflow")
    bytes32 private constant _T_TX_OUTFLOW = 0x4e226f7bd744779010fac8be74237424e54680bd1479f8b92f205d7b407a0ec4;
    /// @dev Transient slot of the outflow counted against the transaction cap in this
    ///      transaction. keccak256("breachzero.guard.transient.txCharged")
    bytes32 private constant _T_TX_CHARGED = 0x5e808901699debfa79d3e0d0dca1ef65f8a41c8e6741d9aefbdf801be748e119;
    /// @dev Transient slot of the guarded assets at the end of the latest guarded call of this
    ///      transaction that moved any. The top bit is the "seen" flag, so a balance of zero is
    ///      still a recorded balance. keccak256("breachzero.guard.transient.assetsSeen")
    bytes32 private constant _T_ASSETS_SEEN = 0x8c0e03239d7e41143f59c5bd9fb541aa3580d7e301a523a354153c0556d46cc4;
    /// @dev Namespace hashed together with the call key to find the transient slot of a staged
    ///      attestation. keccak256("breachzero.guard.transient.attestation")
    bytes32 private constant _T_ATTESTATION = 0x8e1492232b21a43b583ce967ee10c39564d8e136a338be349b2a6a37c15113b5;
    uint256 private constant _SEEN = 1 << 255;

    // ------------------------------------------------------------------ storage

    /// @dev Read on every guarded call, and for a call that moves little or nothing the only
    ///      configuration slot that is read. Exactly one slot.
    struct HotConfig {
        bool enabled;
        bool banSameBlockRoundTrip;
        uint16 txCapBps;
        uint16 blockCapBps;
        uint16 windowCapBps;
        uint32 windowSeconds;
        /// @dev Not configuration: the latest moment any scope is paused until, saturated at
        ///      32 bits. Later than this no scope can be paused, so the per-scope slot is not read.
        uint32 pauseHorizon;
        uint128 attestThreshold;
    }

    /// @dev Read when a window opens, and when an outflow is not covered by the plain percentage
    ///      of a window in which the ceiling cannot bind. One slot.
    struct CapBounds {
        uint128 capFloor;
        uint128 capCeiling;
    }

    /// @dev Holds, pauses and the configuration timelock. One slot.
    struct SlowConfig {
        uint32 holdDelay;
        uint32 forcedHoldDelay;
        uint32 maxPauseDuration;
        uint32 pauseCooldown;
        uint32 configDelay;
        uint64 pendingEta;
    }

    /// @dev The outflow window and the base of all three caps. One slot, read on every guarded
    ///      call while a cap is on, written when a window opens.
    struct WindowState {
        /// @dev First second after the window. Fixed when the window opens: a change of
        ///      `windowSeconds` applies from the next window on.
        uint40 end;
        /// @dev Counts the windows: which window an account's credit belongs to. Kept instead
        ///      of comparing times or block numbers, so that "the same window" is exact on every
        ///      chain, whatever its blocks and its clock do.
        uint32 seq;
        uint104 base;
        /// @dev True when no cap of this window can reach `capCeiling` (or there is none), so an
        ///      outflow within the plain percentage needs no look at the bounds.
        bool plain;
        /// @dev True until this window counts its first outflow: `Usage.windowUsed` is then
        ///      still the previous window's and stands for zero.
        bool fresh;
    }

    /// @dev What has been counted against the block cap and the window cap. One slot, written by
    ///      every outflow that is counted.
    struct Usage {
        uint40 blockNumber; // block of the latest counted outflow
        uint104 blockUsed; // counted in that block
        uint104 windowUsed; // counted in the window of that outflow (see `WindowState.fresh`)
    }

    struct PauseState {
        uint64 until;
        uint64 availableAt;
    }

    /// @dev Everything the guard keeps per account. One slot.
    struct AccountState {
        uint40 inflowBlock; // block of the account's latest inflow
        uint88 blockInflow; // what it put in during that block (round trip ban)
        uint32 creditSeq; // the window `credit` belongs to
        /// @dev What it put in during window `creditSeq` and has not taken out again. Worth
        ///      nothing in any other window.
        uint88 credit;
        /// @dev The verdict signer cancelled a hold of this account: its next hold is forced.
        bool forcedNext;
    }

    /// @dev `IBreachZeroGuard.Hold`, packed into three slots instead of four.
    struct HoldRecord {
        address account;
        HoldStatus status;
        bool forced;
        bool approved;
        uint128 amount;
        uint64 requestedAt;
        uint64 releaseAt;
        bytes32 scope;
    }

    struct HoldTotals {
        uint64 count;
        uint128 pending;
    }

    /// @custom:storage-location erc7201:breachzero.guard.storage.v2
    struct GuardStorage {
        HotConfig hot;
        /// @dev Read only when the outflow of a transaction reaches the attestation threshold.
        uint128 holdThreshold;
        CapBounds bounds;
        SlowConfig slow;
        address governance;
        address verdictSigner;
        address guardian;
        address[] attesters;
        /// @dev attester => quorum of the current set, zero for a non-member. Keeping the quorum
        ///      next to the membership flag lets staging check a signer with one storage read.
        mapping(address => uint256) attesterQuorumOf;
        bytes32 pendingHash;
        WindowState window;
        Usage usage;
        HoldTotals holdTotals;
        mapping(bytes32 => PauseState) pauses;
        mapping(address => AccountState) accounts;
        mapping(uint256 => HoldRecord) holds;
        /// @dev nonce >> 8 => bitmap of consumed nonces.
        mapping(uint256 => uint256) nonceBitmap;
    }

    // ------------------------------------------------------------------ modifiers

    /// @notice The standard path for a function that can move the guarded assets.
    modifier guarded(bytes32 scope) {
        (bool active, uint256 assetsBefore, bytes memory pre) = _guardBefore(scope);
        _;
        if (active) _guardAfter(false, assetsBefore, pre);
    }

    /// @notice As `guarded`, and the call always needs an attestation, whatever it moves.
    modifier guardedPrivileged(bytes32 scope) {
        (bool active, uint256 assetsBefore, bytes memory pre) = _guardBefore(scope);
        _;
        if (active) _guardAfter(true, assetsBefore, pre);
    }

    // ------------------------------------------------------------------ hooks for the protected contract

    /// @dev Pays a released hold. `amount` is in units of the guarded asset; the release may not
    ///      take more than `amount` out of the guarded assets.
    function _onHoldReleased(address account, uint256 amount) internal virtual;

    /// @dev Hands a cancelled hold back to `account` inside the protected contract.
    function _onHoldCancelled(address account, uint256 amount) internal virtual;

    /// @dev Pre-state the invariants need, taken before the body runs.
    function _guardSnapshot() internal view virtual returns (bytes memory) {
        return "";
    }

    /// @dev Post-conditions, checked after the body. Revert with `InvariantViolated(id)`.
    function _guardInvariants(bytes memory pre) internal view virtual {}

    /// @dev The balance the outflow is measured on. A host that overrides this to measure
    ///      anything but its ETH balance MUST override `_guardAssetIsNative` to return false.
    function _guardAssets() internal view virtual returns (uint256) {
        return address(this).balance;
    }

    /// @dev Whether the guarded asset is ETH. Only then is the `msg.value` of a guarded call an
    ///      inflow of the guarded asset. On a host that guards a token and leaves this at true,
    ///      wei sent along with a call would count as token units put in: inflow credit, and so
    ///      room under the caps, for the price of dust.
    function _guardAssetIsNative() internal view virtual returns (bool) {
        return true;
    }

    /// @dev The account a guarded call is made by: who an attestation is for, who the round trip
    ///      ban and the inflow credit belong to, and who may take a hold back. `msg.sender` by
    ///      default. A host that derives its sender some other way (ERC-2771's `_msgSender()`)
    ///      returns that here, and overrides `_guardContextSuffixLength` with it.
    function _guardActor() internal view virtual returns (address) {
        return msg.sender;
    }

    /// @dev How many bytes at the end of the current call data were appended by a trusted
    ///      forwarder and are not part of the call itself: 20 on an ERC-2771 host WHEN THE
    ///      CALLER IS THE TRUSTED FORWARDER, zero otherwise (the same condition under which the
    ///      host's `_msgSender()` reads them). Zero by default. An attestation's `callDataHash`
    ///      covers the call data without these bytes, and `attestedCall` passes them on.
    function _guardContextSuffixLength() internal view virtual returns (uint256) {
        return 0;
    }

    /// @dev Whether this host has a hold path at all. A host that never calls `_openHold` (the
    ///      proxy retrofit) returns false: no hold can then be pending, the hold entry points
    ///      answer `HoldNotPending` straight away, exactly as they would after looking, and the
    ///      compiler leaves the code that pays and returns holds out of the host. The switch
    ///      only ever removes the hold path; it cannot change what a hold does.
    function _guardHasHolds() internal pure virtual returns (bool) {
        return true;
    }

    /// @inheritdoc IBreachZeroGuard
    function guardScopes() public view virtual returns (bytes32[] memory);

    // ------------------------------------------------------------------ initialization

    /// @dev Call once, from the constructor or the initializer of the protected contract.
    function _guardInit(GuardRoles memory roles, GuardConfig memory config, uint32 configDelay_) internal {
        GuardStorage storage $ = _guardStorage();
        if ($.governance != address(0)) revert GuardAlreadyInitialized();
        if (configDelay_ < _MIN_CONFIG_DELAY || configDelay_ > _MAX_CONFIG_DELAY) revert ConfigInvalid("configDelay");
        _validate(config, roles);
        _store(config, roles);
        $.slow.configDelay = configDelay_;
        emit GuardInitialized(roles, config, configDelay_);
    }

    // ------------------------------------------------------------------ layer 2: the guarded call

    /// @dev First half of `guarded`. Internal so that a contract whose own virtual modifier has to
    ///      stand in for `guarded` can wrap a body in exactly the same three lines. Always pair it
    ///      with `_guardAfter`, and skip `_guardAfter` when `active` is false (the kill switch).
    function _guardBefore(bytes32 scope) internal returns (bool active, uint256 assetsBefore, bytes memory pre) {
        GuardStorage storage $ = _guardStorage();
        HotConfig memory hot = $.hot;
        if (!hot.enabled) return (false, 0, "");
        _lock();
        _requireNotPaused(hot.pauseHorizon, scope);
        assetsBefore = _guardAssets();
        if (_capped(hot) && block.timestamp >= $.window.end) _openWindow(hot, assetsBefore);
        pre = _guardSnapshot();
        active = true;
    }

    /// @dev Second half of `guarded`.
    function _guardAfter(bool privileged, uint256 assetsBefore, bytes memory pre) internal {
        address actor = _guardActor();
        (uint256 outflow, uint256 txOutflow, bool needsAttestation) = _checkFlows(actor, assetsBefore);
        if (needsAttestation || privileged) _consumeAttestation(actor, outflow, txOutflow);
        _guardInvariants(pre);
        _unlock();
    }

    /// @dev Layer 2 on what the call moved: measures the inflow and the outflow, then the round
    ///      trip ban, the netting, the caps and the two thresholds. Returns the outflow of the
    ///      call, the gross outflow of the transaction so far, and whether the outflow needs an
    ///      attestation.
    function _checkFlows(address actor, uint256 assetsBefore)
        private
        returns (uint256 outflow, uint256 txOutflow, bool needsAttestation)
    {
        GuardStorage storage $ = _guardStorage();
        uint256 assetsAfter = _guardAssets();
        txOutflow = _tload(_T_TX_OUTFLOW);

        // The body's own balance change does not show ETH that arrived with the call (it is in
        // the balance before the body runs), so that value counts as an inflow by itself.
        uint256 inflow = _valueArrived(assetsBefore);
        if (assetsAfter > assetsBefore) inflow += assetsAfter - assetsBefore;
        else outflow = assetsBefore - assetsAfter;
        if (outflow == 0 && inflow == 0) return (0, txOutflow, false); // nothing moved
        _tstore(_T_ASSETS_SEEN, _SEEN | assetsAfter);

        HotConfig memory hot = $.hot;
        bool capped = _capped(hot);
        WindowState memory window;
        if (capped) window = $.window; // open: `_guardBefore` saw to that
        // What is counted against the caps: all of the outflow, unless the actor's own inflow of
        // this window covers some of it.
        uint256 counted = outflow;
        if (capped || hot.banSameBlockRoundTrip) {
            counted = _settleActor(hot, window, actor, inflow, outflow, capped);
        }
        if (outflow == 0) return (0, txOutflow, false);

        txOutflow += outflow;
        _tstore(_T_TX_OUTFLOW, txOutflow);
        if (capped) _checkCaps(hot, window, assetsBefore, counted);
        if (txOutflow >= hot.attestThreshold) {
            // holdThreshold >= attestThreshold, so its slot is only read up here.
            uint256 holdThreshold = $.holdThreshold;
            if (txOutflow >= holdThreshold) revert HoldRequired(txOutflow, holdThreshold);
            needsAttestation = true;
        }
    }

    /// @dev The ETH that arrived with this call, on a host whose guarded asset is ETH.
    ///
    ///      `msg.value` is taken at its word once per transaction. A host that runs several of
    ///      its own functions by delegatecall inside one call (a multicall) shows every one of
    ///      them the same `msg.value`, although the ETH arrived once. After the first guarded
    ///      call that moved assets, the value is therefore only believed as far as the balance
    ///      actually rose since that call (or a later one) ended; otherwise one payment would be
    ///      credited as many times as the batch has items.
    function _valueArrived(uint256 assetsBefore) private view returns (uint256 value) {
        if (msg.value == 0 || !_guardAssetIsNative()) return 0;
        value = msg.value;
        uint256 seen = _tload(_T_ASSETS_SEEN);
        if (seen != 0) {
            seen &= ~_SEEN;
            uint256 arrived = assetsBefore > seen ? assetsBefore - seen : 0;
            if (arrived < value) value = arrived;
        }
    }

    /// @dev The actor's side of a call: the round trip ban, then its inflow credit. Returns the
    ///      part of `outflow` that its credit does not cover.
    ///
    ///      The ban looks at what the actor put in during this block BEFORE this call: one call is
    ///      never its own round trip. The credit, on the other hand, takes this call's inflow
    ///      first, so value that comes in and goes straight back out in one call is not counted
    ///      against anybody's cap.
    function _settleActor(
        HotConfig memory hot,
        WindowState memory window,
        address actor,
        uint256 inflow,
        uint256 outflow,
        bool capped
    ) private returns (uint256 counted) {
        GuardStorage storage $ = _guardStorage();
        AccountState storage stored = $.accounts[actor];
        AccountState memory account = stored;
        bool sameBlock = account.inflowBlock == block.number;
        if (
            outflow != 0 && hot.banSameBlockRoundTrip && sameBlock && account.blockInflow >= hot.attestThreshold
        ) revert SameBlockRoundTrip(actor);

        if (inflow > _MAX_CREDIT) inflow = _MAX_CREDIT;
        uint256 credit;
        uint256 spent;
        if (capped) {
            // N2: credit of another window counts for nothing.
            if (account.creditSeq == window.seq) credit = account.credit;
            credit += inflow;
            if (credit > _MAX_CREDIT) credit = _MAX_CREDIT;
            // N1: what is spent here is gone.
            spent = credit < outflow ? credit : outflow;
            credit -= spent;
        }
        counted = outflow - spent;

        if (inflow != 0) {
            uint256 blockInflow = (sameBlock ? account.blockInflow : 0) + inflow;
            account.blockInflow = uint88(blockInflow > _MAX_CREDIT ? _MAX_CREDIT : blockInflow);
            account.inflowBlock = uint40(block.number);
        } else if (spent == 0) {
            return counted; // nothing to record
        }
        // With every cap off there is no window, and `credit` is zero here: an inflow recorded
        // now must not turn into credit when a cap is switched on later.
        account.creditSeq = window.seq;
        account.credit = uint88(credit);
        $.accounts[actor] = account;
    }

    /// @dev Reverts while `scope` is paused. `pauseHorizon` bounds every pause there is, so past it
    ///      (the usual case) nothing more is read from storage. A clock beyond 32 bits makes the
    ///      horizon meaningless and the per-scope slot is then always read.
    function _requireNotPaused(uint256 pauseHorizon, bytes32 scope) private view {
        GuardStorage storage $ = _guardStorage();
        if (block.timestamp > pauseHorizon && block.timestamp < type(uint32).max) return;
        uint64 until = $.pauses[scope].until;
        if (until > block.timestamp) revert ScopeIsPaused(scope, until);
    }

    function _capped(HotConfig memory hot) private pure returns (bool) {
        return (hot.txCapBps | hot.blockCapBps | hot.windowCapBps) != 0;
    }

    /// @dev Opens a window on the guarded value as it is before this call's own value: what
    ///      arrives with the opening call must not raise the base it is measured against.
    function _openWindow(HotConfig memory hot, uint256 assets) private {
        GuardStorage storage $ = _guardStorage();
        uint256 arriving = msg.value != 0 && _guardAssetIsNative() ? msg.value : 0;
        uint256 base = _guardedValue(assets, arriving);
        uint256 ceiling = $.bounds.capCeiling;
        uint256 maxBps = hot.txCapBps > hot.blockCapBps ? hot.txCapBps : hot.blockCapBps;
        if (hot.windowCapBps > maxBps) maxBps = hot.windowCapBps;
        uint32 seq;
        unchecked {
            seq = $.window.seq + 1;
        }
        $.window = WindowState({
            end: uint40(block.timestamp + hot.windowSeconds),
            seq: seq,
            base: uint104(base),
            plain: ceiling == 0 || (base * maxBps) / _BPS <= ceiling,
            fresh: true
        });
    }

    /// @dev `assets` minus what is owed to pending holds and minus `arriving`, not below zero,
    ///      clamped to what the caps can track.
    function _guardedValue(uint256 assets, uint256 arriving) private view returns (uint256) {
        GuardStorage storage $ = _guardStorage();
        uint256 excluded = $.holdTotals.pending + arriving;
        return assets > excluded ? _clamp(assets - excluded) : 0;
    }

    /// @dev Transaction, block and window caps, in that order, for an outflow of which `counted`
    ///      is not covered by the actor's own inflow. `assetsBefore` is the guarded balance
    ///      before the outflow.
    function _checkCaps(
        HotConfig memory hot,
        WindowState memory window,
        uint256 assetsBefore,
        uint256 counted
    ) private {
        GuardStorage storage $ = _guardStorage();
        if (counted == 0) return; // all of it was the actor's own
        Usage memory usage = $.usage;
        // The block counter carries on across a window boundary: a window can open in the middle
        // of a block. The window counter starts from zero with the window's first counted outflow.
        uint256 blockUsed = (usage.blockNumber == block.number ? usage.blockUsed : 0) + counted;
        uint256 windowUsed;
        if (window.fresh) $.window.fresh = false;
        else windowUsed = usage.windowUsed;
        window.base = uint104(_liveBase(window.base, assetsBefore, windowUsed));
        windowUsed += counted;

        if (hot.txCapBps != 0) {
            uint256 used = _tload(_T_TX_CHARGED) + counted;
            _tstore(_T_TX_CHARGED, used);
            (bool over, uint256 cap) = _overCap(window, used, hot.txCapBps);
            if (over) revert TxOutflowCapExceeded(used, cap);
        }
        if (hot.blockCapBps != 0) {
            (bool over, uint256 cap) = _overCap(window, blockUsed, hot.blockCapBps);
            if (over) revert BlockOutflowCapExceeded(blockUsed, cap);
        }
        if (hot.windowCapBps != 0) {
            (bool over, uint256 cap) = _overCap(window, windowUsed, hot.windowCapBps);
            if (over) revert WindowOutflowCapExceeded(windowUsed, cap);
        }
        // A counter whose cap is on is at most that cap, which fits; one whose cap is off is only
        // kept from overflowing.
        $.usage = Usage({
            blockNumber: uint40(block.number),
            blockUsed: uint104(_clamp(blockUsed)),
            windowUsed: uint104(_clamp(windowUsed))
        });
    }

    /// @dev What the caps of the open window are measured against at this moment: the base the
    ///      window opened with, or less.
    ///
    ///      `assets` minus pending holds is the guarded value now, and adding back what the window
    ///      has counted out gives what the base would be had nothing else happened. Inflow only
    ///      makes that larger, and then the base stands. It is smaller when value the base
    ///      counted was promised to a hold after the window opened (or left the contract by a way
    ///      the guard does not see): then that value no longer counts. Cancelling the hold makes
    ///      it count again, so opening and cancelling holds cannot wear a base down.
    ///
    ///      A host without a hold path keeps the base as it is, and does not read the totals.
    function _liveBase(uint256 base, uint256 assets, uint256 windowUsed) private view returns (uint256) {
        if (_guardHasHolds()) {
            uint256 live = _guardedValue(assets, 0) + windowUsed;
            if (live < base) base = live;
        }
        return base;
    }

    /// @dev Whether `attempted` exceeds the cap for `bps` in `window`. The floor and the ceiling
    ///      are only read from storage when the plain percentage does not settle it, which keeps
    ///      the common small outflow off that slot. `window.base` is at most `_MAX_TRACKED`, and
    ///      so is every cap, so an amount that passes fits a counter.
    function _overCap(WindowState memory window, uint256 attempted, uint256 bps)
        private
        view
        returns (bool over, uint256 cap)
    {
        GuardStorage storage $ = _guardStorage();
        cap = (uint256(window.base) * bps) / _BPS;
        if (attempted <= cap && window.plain) return (false, cap);
        cap = _bounded(cap, $.bounds);
        over = attempted > cap;
    }

    /// @dev The cap for `bps` on `base`, or zero when that cap is off.
    function _capOf(uint256 base, uint256 bps, CapBounds memory bounds) private pure returns (uint256) {
        if (bps == 0) return 0;
        return _bounded((base * bps) / _BPS, bounds);
    }

    /// @dev `max(capFloor, cap)`, at most `capCeiling` when one is set.
    function _bounded(uint256 cap, CapBounds memory bounds) private pure returns (uint256) {
        if (bounds.capFloor > cap) cap = bounds.capFloor;
        if (bounds.capCeiling != 0 && cap > bounds.capCeiling) cap = bounds.capCeiling;
        return _clamp(cap);
    }

    // ------------------------------------------------------------------ layer 3: attestations

    /// @inheritdoc IBreachZeroGuard
    function stageAttestation(Attestation calldata att, bytes calldata signatures) external {
        _stage(att, signatures);
    }

    /// @inheritdoc IBreachZeroGuard
    /// @dev The delegatecall targets this very contract, so the code that runs is this contract's
    ///      own, with the caller's `msg.sender` and `msg.value` exactly as in a direct call. It
    ///      gives the caller nothing a direct call would not. Revert data is passed on unchanged,
    ///      so the caller sees the guard's named error.
    ///
    ///      HAZARD on a host that reads its sender from the end of the call data (ERC-2771).
    ///      There the inner call would take its sender from the last bytes of `data`, which the
    ///      caller of this function chooses: any account with one valid attestation for anything
    ///      could act as any other account. The guard closes this the way OpenZeppelin's
    ///      Multicall does: it appends the suffix of the CURRENT call (the sender the forwarder
    ///      vouched for) to `data`, so the inner call sees the sender the outer call had. It can
    ///      only do that if the host tells it about the suffix. Such a host MUST override
    ///      `_guardContextSuffixLength` and `_guardActor`; one that does not is exposed.
    function attestedCall(Attestation calldata att, bytes calldata signatures, bytes calldata data)
        external
        payable
        returns (bytes memory result)
    {
        _stage(att, signatures);
        // The inner call gets the forwarder's suffix of this call, if the host has one.
        bytes memory inner = data;
        uint256 suffix = _guardContextSuffixLength();
        if (suffix != 0) inner = bytes.concat(data, msg.data[msg.data.length - suffix:]);
        bool ok;
        (ok, result) = address(this).delegatecall(inner);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 0x20), mload(result))
            }
        }
    }

    /// @inheritdoc IBreachZeroGuard
    function attestationDigest(Attestation calldata att) external view returns (bytes32) {
        return _digest(att);
    }

    /// @inheritdoc IBreachZeroGuard
    function domainSeparator() public view returns (bytes32) {
        // Computed on every use: no immutable to go stale behind a proxy or after a chain split.
        return keccak256(abi.encode(_DOMAIN_TYPEHASH, _NAME_HASH, _DOMAIN_VERSION_HASH, block.chainid, address(this)));
    }

    /// @inheritdoc IBreachZeroGuard
    function nonceUsed(uint256 nonce) external view returns (bool) {
        return _nonceUsed(nonce);
    }

    function _stage(Attestation calldata att, bytes calldata signatures) private {
        if (att.target != address(this)) revert AttestationWrongTarget(att.target);
        if (block.timestamp > att.deadline || block.number > att.maxBlock) revert AttestationExpired();
        if (_nonceUsed(att.nonce)) revert AttestationReplayed(att.nonce);
        _verifySignatures(_digest(att), signatures);

        bytes32 slot = _attestationSlot(att.account, att.selector, att.callDataHash, att.value);
        _tstore(slot, 1);
        _tstore(_nonceSlot(slot), att.nonce);
        emit AttestationStaged(att.account, att.selector, att.nonce);
    }

    /// @dev The staged entry is looked up by what this call actually is: actor, selector, the
    ///      hash of the call data (without a forwarder's suffix) and the value. It is cleared
    ///      before anything else, and its nonce is burned here, so one attestation lets one call
    ///      through, once.
    function _consumeAttestation(address actor, uint256 outflow, uint256 txOutflow) private {
        GuardStorage storage $ = _guardStorage();
        bytes32 callDataHash = keccak256(msg.data[:msg.data.length - _guardContextSuffixLength()]);
        bytes32 slot = _attestationSlot(actor, msg.sig, callDataHash, msg.value);
        if (_tload(slot) == 0) revert AttestationRequired(actor, msg.sig);
        uint256 nonce = _tload(_nonceSlot(slot));
        _tstore(slot, 0);
        _tstore(_nonceSlot(slot), 0);

        uint256 word = nonce >> 8;
        uint256 bit = 1 << (nonce & 0xff);
        uint256 bitmap = $.nonceBitmap[word];
        if (bitmap & bit != 0) revert AttestationReplayed(nonce);
        $.nonceBitmap[word] = bitmap | bit;
        emit AttestationConsumed(actor, msg.sig, outflow, txOutflow);
    }

    function _nonceUsed(uint256 nonce) private view returns (bool) {
        GuardStorage storage $ = _guardStorage();
        return $.nonceBitmap[nonce >> 8] & (1 << (nonce & 0xff)) != 0;
    }

    function _attestationSlot(address account, bytes4 selector, bytes32 callDataHash, uint256 value)
        private
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(_T_ATTESTATION, account, selector, callDataHash, value));
    }

    function _nonceSlot(bytes32 slot) private pure returns (bytes32) {
        unchecked {
            return bytes32(uint256(slot) + 1);
        }
    }

    function _digest(Attestation calldata att) private view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                _ATTESTATION_TYPEHASH,
                att.account,
                att.target,
                att.selector,
                att.callDataHash,
                att.value,
                att.nonce,
                att.deadline,
                att.maxBlock
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }

    /// @dev Concatenated 65-byte (r, s, v) signatures, ordered by signer address, strictly
    ///      ascending. Every signature has to come from a member of the attester set and there
    ///      have to be at least `attesterQuorum` of them. The ordering rule makes a duplicate
    ///      signer impossible, and it rejects a failed recovery (the zero address) as well.
    function _verifySignatures(bytes32 digest, bytes calldata signatures) private view {
        GuardStorage storage $ = _guardStorage();
        uint256 count = signatures.length / _SIGNATURE_LENGTH;
        if (count == 0 || count * _SIGNATURE_LENGTH != signatures.length) revert AttestationBadSignature();
        address last;
        uint256 quorum;
        for (uint256 i = 0; i < count; ++i) {
            address signer = _recover(digest, signatures[i * _SIGNATURE_LENGTH:(i + 1) * _SIGNATURE_LENGTH]);
            if (signer <= last) revert AttestationBadSignature();
            quorum = $.attesterQuorumOf[signer];
            if (quorum == 0) revert AttestationBadSignature();
            last = signer;
        }
        if (count < quorum) revert AttestationBadSignature();
    }

    /// @dev Returns the zero address for anything that is not a canonical signature: `v` outside
    ///      27 and 28, a high `s`, or a failed recovery.
    function _recover(bytes32 digest, bytes calldata signature) private pure returns (address) {
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (uint256(s) > _SECP256K1_HALF_N) return address(0);
        if (v != 27 && v != 28) return address(0);
        return ecrecover(digest, v, r, s);
    }

    // ------------------------------------------------------------------ layer 4: holds

    /// @dev Opens a pending hold of `amount` for `account`. The protected contract debits the
    ///      account first; the guard only keeps the record and decides when it may be released.
    ///      `account` has to be the account whose claim was debited.
    ///
    ///      What a hold does to the cap model. The hold is an exit outside the caps, so:
    ///      - (N3) the inflow credit of `account` (and of the actor of the call, when that is
    ///        someone else) is used up as far as it covers the hold. Otherwise a deposit followed
    ///        by a hold request would leave credit behind for a direct, uncounted outflow on top
    ///        of the hold: the same money leaving twice, the second time out of other people's.
    ///        The credit is not given back when the hold is cancelled: the amount returns to the
    ///        account, and its later direct exits are counted like anyone's;
    ///      - the amount is added to the pending total, and with that it stops counting towards
    ///        the caps of the open window (`_liveBase`) and of every window that opens while it
    ///        is pending.
    function _openHold(bytes32 scope, address account, uint256 amount) internal returns (uint256 id) {
        // A host that says it has no hold path must not open a hold: nothing could end it.
        assert(_guardHasHolds());
        if (amount == 0) revert HoldAmountZero();
        uint128 amount128 = _toUint128(amount);
        GuardStorage storage $ = _guardStorage();

        // A forced hold uses up the entitlement a cancellation left behind.
        (bool forced, uint32 delay) = _holdTerms(account);
        if (forced) $.accounts[account].forcedNext = false;

        // Credit only exists inside an open window.
        WindowState storage window = $.window;
        if (block.timestamp < window.end) {
            uint256 seq = window.seq;
            uint256 uncovered = _spendCredit(account, seq, amount);
            address actor = _guardActor();
            if (actor != account) _spendCredit(actor, seq, uncovered);
        }

        HoldTotals memory totals = $.holdTotals;
        id = ++totals.count;
        totals.pending += amount128;
        $.holdTotals = totals;

        uint64 releaseAt = uint64(block.timestamp) + delay;
        $.holds[id] = HoldRecord({
            account: account,
            status: HoldStatus.Pending,
            forced: forced,
            approved: false,
            amount: amount128,
            requestedAt: uint64(block.timestamp),
            releaseAt: releaseAt,
            scope: scope
        });
        emit HoldRequested(id, account, scope, amount, releaseAt, forced);
    }

    /// @dev Uses up to `amount` of the credit `account` has in window `seq`, and returns what the
    ///      credit did not cover.
    function _spendCredit(address account, uint256 seq, uint256 amount)
        private
        returns (uint256)
    {
        GuardStorage storage $ = _guardStorage();
        AccountState storage stored = $.accounts[account];
        uint256 credit = stored.credit;
        if (amount == 0 || credit == 0 || stored.creditSeq != seq) return amount;
        uint256 spent = credit < amount ? credit : amount;
        stored.credit = uint88(credit - spent);
        return amount - spent;
    }

    /// @inheritdoc IBreachZeroGuard
    function approveHold(uint256 id, bytes32 digest) external {
        HoldRecord storage hold = _verdictHold(id, digest);
        // Approval only ever brings the release forward.
        if (block.timestamp < hold.releaseAt) hold.releaseAt = uint64(block.timestamp);
        hold.approved = true;
        emit HoldApproved(id);
    }

    /// @inheritdoc IBreachZeroGuard
    /// @dev Once the delay has passed the verdict signer has lost its say, and a forced hold was
    ///      never its to cancel. The cancellation marks the account: its next hold is forced, and
    ///      that mark stays until a hold uses it, however long the account takes and whatever is
    ///      paused in between.
    function cancelHold(uint256 id, bytes32 reason, bytes32 digest) external {
        GuardStorage storage $ = _guardStorage();
        HoldRecord storage hold = _verdictHold(id, digest);
        if (hold.forced || block.timestamp >= hold.releaseAt) revert HoldNotCancellable(id);
        $.accounts[hold.account].forcedNext = true;
        _cancel(id, hold, reason);
    }

    /// @inheritdoc IBreachZeroGuard
    /// @dev The way out of a hold that cannot be paid (a recipient that refuses ETH, liquidity
    ///      that is lent out): the account takes it back and asks again, for less or from an
    ///      address that can be paid. It is not a verdict, so it does not mark the account. A
    ///      forced hold used the mark up when it was opened; taking that hold back restores it,
    ///      or an account could be made to waste its forced hold and be cancelled once more.
    function cancelOwnHold(uint256 id) external {
        GuardStorage storage $ = _guardStorage();
        HoldRecord storage hold = $.holds[id];
        if (!_guardHasHolds() || hold.status != HoldStatus.Pending) revert HoldNotPending(id);
        address account = hold.account;
        if (account != _guardActor()) revert NotHoldAccount();
        if (hold.forced) $.accounts[account].forcedNext = true;
        _cancel(id, hold, _REASON_ACCOUNT);
    }

    /// @inheritdoc IBreachZeroGuard
    /// @dev The payout goes to the account stored in the hold; the caller chooses nothing. A
    ///      released hold is not counted against the caps or the thresholds: it already waited.
    ///      What it can take out is bounded by its own amount instead. The hold state machine
    ///      keeps working when the guard is disabled; the pause, the payout bound and the
    ///      invariants are part of the guard and are then skipped like everywhere else.
    function finalizeHold(uint256 id) external {
        GuardStorage storage $ = _guardStorage();
        _lock();
        HoldRecord storage hold = $.holds[id];
        if (!_guardHasHolds() || hold.status != HoldStatus.Pending) revert HoldNotPending(id);
        uint64 releaseAt = hold.releaseAt;
        if (block.timestamp < releaseAt) revert HoldNotReleasable(id, releaseAt);
        address account = hold.account;
        uint256 amount = hold.amount;

        bool enabled = $.hot.enabled;
        uint256 assetsBefore;
        bytes memory pre;
        if (enabled) {
            _requireNotPaused($.hot.pauseHorizon, hold.scope);
            assetsBefore = _guardAssets();
            pre = _guardSnapshot();
        }

        hold.status = HoldStatus.Released;
        $.holdTotals.pending -= uint128(amount);
        emit HoldReleased(id, account, amount);
        _onHoldReleased(account, amount);

        if (enabled) {
            uint256 assetsAfter = _guardAssets();
            if (assetsAfter < assetsBefore && assetsBefore - assetsAfter > amount) {
                revert InvariantViolated(_INV_HOLD_PAYOUT);
            }
            _guardInvariants(pre);
        }
        _unlock();
    }

    /// @inheritdoc IBreachZeroGuard
    /// @dev Ids start at 1 and run to `holdCount()`.
    function holdCount() external view returns (uint256) {
        return _guardStorage().holdTotals.count;
    }

    /// @inheritdoc IBreachZeroGuard
    function getHold(uint256 id) external view returns (Hold memory none) {
        if (!_guardHasHolds()) return none;
        HoldRecord storage hold = _guardStorage().holds[id];
        return Hold({
            account: hold.account,
            amount: hold.amount,
            requestedAt: hold.requestedAt,
            releaseAt: hold.releaseAt,
            scope: hold.scope,
            status: hold.status,
            forced: hold.forced,
            approved: hold.approved
        });
    }

    /// @inheritdoc IBreachZeroGuard
    function holdDigest(uint256 id) external view returns (bytes32) {
        return _holdDigest(_guardStorage().holds[id]);
    }

    /// @inheritdoc IBreachZeroGuard
    function pendingHoldTotal() public view returns (uint256) {
        return _guardStorage().holdTotals.pending;
    }

    /// @inheritdoc IBreachZeroGuard
    function nextHoldTerms(address account) external view returns (bool forced, uint32 delay) {
        return _holdTerms(account);
    }

    function _holdTerms(address account) private view returns (bool forced, uint32 delay) {
        GuardStorage storage $ = _guardStorage();
        forced = $.accounts[account].forcedNext;
        delay = forced ? $.slow.forcedHoldDelay : $.slow.holdDelay;
    }

    function _holdDigest(HoldRecord storage hold) private view returns (bytes32) {
        return keccak256(abi.encode(hold.account, hold.amount, hold.requestedAt, hold.scope));
    }

    /// @dev The hold a verdict is about: the caller is the verdict signer, the hold is pending,
    ///      and it is the hold the verdict was given for.
    function _verdictHold(uint256 id, bytes32 digest)
        private
        view
        returns (HoldRecord storage hold)
    {
        GuardStorage storage $ = _guardStorage();
        if (msg.sender != $.verdictSigner) revert NotVerdictSigner();
        hold = $.holds[id];
        if (!_guardHasHolds() || hold.status != HoldStatus.Pending) revert HoldNotPending(id);
        if (_holdDigest(hold) != digest) revert HoldMismatch(id);
    }

    function _cancel(uint256 id, HoldRecord storage hold, bytes32 reason) private {
        GuardStorage storage $ = _guardStorage();
        _lock();
        address account = hold.account;
        uint128 amount = hold.amount;
        hold.status = HoldStatus.Cancelled;
        $.holdTotals.pending -= amount;
        emit HoldCancelled(id, reason);
        _onHoldCancelled(account, amount);
        _unlock();
    }

    // ------------------------------------------------------------------ layer 5: scoped pause

    /// @inheritdoc IBreachZeroGuard
    function guardianPause(bytes32 scope, uint32 duration) external {
        GuardStorage storage $ = _guardStorage();
        if (msg.sender != $.guardian) revert NotGuardian();
        SlowConfig memory slow = $.slow;
        if (duration > slow.maxPauseDuration) revert PauseTooLong(duration, slow.maxPauseDuration);
        PauseState memory pause = $.pauses[scope];
        if (block.timestamp < pause.availableAt) revert PauseCoolingDown(scope, pause.availableAt);
        pause.until = uint64(block.timestamp) + duration;
        // The cooldown starts when the pause ends, and pauseCooldown >= maxPauseDuration >= duration.
        pause.availableAt = pause.until + slow.pauseCooldown;
        $.pauses[scope] = pause;
        uint256 horizon = pause.until > type(uint32).max ? type(uint32).max : pause.until;
        if (horizon > $.hot.pauseHorizon) $.hot.pauseHorizon = uint32(horizon);
        emit ScopePaused(scope, pause.until, msg.sender);
    }

    /// @inheritdoc IBreachZeroGuard
    /// @dev Ends the pause now. The cooldown is left as it was: lifting a pause early does not
    ///      buy the guardian an earlier next one.
    function unpause(bytes32 scope) external {
        GuardStorage storage $ = _guardStorage();
        if (msg.sender != $.guardian && msg.sender != $.governance) revert NotGuardian();
        PauseState storage pause = $.pauses[scope];
        if (pause.until <= block.timestamp) return;
        pause.until = uint64(block.timestamp);
        emit ScopeUnpaused(scope, msg.sender);
    }

    /// @inheritdoc IBreachZeroGuard
    function pausedUntil(bytes32 scope) external view returns (uint64) {
        return _guardStorage().pauses[scope].until;
    }

    /// @inheritdoc IBreachZeroGuard
    function pauseAvailableAt(bytes32 scope) external view returns (uint64) {
        return _guardStorage().pauses[scope].availableAt;
    }

    // ------------------------------------------------------------------ configuration (timelocked)

    /// @inheritdoc IBreachZeroGuard
    /// @dev Scheduling again replaces the pending change and restarts its delay.
    function scheduleConfig(GuardConfig calldata config, GuardRoles calldata roles) external {
        GuardStorage storage $ = _guardStorage();
        if (msg.sender != $.governance) revert NotGovernance();
        _validate(config, roles);
        bytes32 configHash = keccak256(abi.encode(config, roles));
        uint64 eta = uint64(block.timestamp) + $.slow.configDelay;
        $.pendingHash = configHash;
        $.slow.pendingEta = eta;
        emit ConfigScheduled(configHash, eta, config, roles);
    }

    /// @inheritdoc IBreachZeroGuard
    /// @dev Anyone may apply a change that governance scheduled and that has waited out its
    ///      delay, but not from inside a guarded call (the limits do not move under a call) and
    ///      not more than 14 days late. An expired change stays pending, and useless, until
    ///      governance schedules again or cancels it.
    function applyConfig(GuardConfig calldata config, GuardRoles calldata roles) external {
        GuardStorage storage $ = _guardStorage();
        bytes32 configHash = $.pendingHash;
        if (configHash == bytes32(0)) revert ConfigNotScheduled();
        uint64 eta = $.slow.pendingEta;
        if (block.timestamp < eta) revert ConfigNotReady(eta);
        if (block.timestamp > eta + _CONFIG_GRACE) revert ConfigExpired(eta + uint64(_CONFIG_GRACE));
        if (keccak256(abi.encode(config, roles)) != configHash) revert ConfigMismatch();
        if (_tload(_T_LOCK) != 0) revert GuardReentrancy();
        $.pendingHash = bytes32(0);
        $.slow.pendingEta = 0;
        _store(config, roles);
        emit ConfigApplied(configHash);
    }

    /// @inheritdoc IBreachZeroGuard
    function cancelConfig() external {
        GuardStorage storage $ = _guardStorage();
        if (msg.sender != $.governance) revert NotGovernance();
        bytes32 configHash = $.pendingHash;
        if (configHash == bytes32(0)) revert ConfigNotScheduled();
        $.pendingHash = bytes32(0);
        $.slow.pendingEta = 0;
        emit ConfigCancelled(configHash);
    }

    /// @inheritdoc IBreachZeroGuard
    function guardConfig() external view returns (GuardConfig memory config) {
        GuardStorage storage $ = _guardStorage();
        HotConfig memory hot = $.hot;
        CapBounds memory bounds = $.bounds;
        SlowConfig memory slow = $.slow;
        config = GuardConfig({
            enabled: hot.enabled,
            banSameBlockRoundTrip: hot.banSameBlockRoundTrip,
            txCapBps: hot.txCapBps,
            blockCapBps: hot.blockCapBps,
            windowCapBps: hot.windowCapBps,
            windowSeconds: hot.windowSeconds,
            holdDelay: slow.holdDelay,
            forcedHoldDelay: slow.forcedHoldDelay,
            maxPauseDuration: slow.maxPauseDuration,
            pauseCooldown: slow.pauseCooldown,
            attestThreshold: hot.attestThreshold,
            holdThreshold: $.holdThreshold,
            capFloor: bounds.capFloor,
            capCeiling: bounds.capCeiling
        });
    }

    /// @inheritdoc IBreachZeroGuard
    function guardRoles() external view returns (GuardRoles memory roles) {
        GuardStorage storage $ = _guardStorage();
        roles.governance = $.governance;
        roles.verdictSigner = $.verdictSigner;
        roles.guardian = $.guardian;
        roles.attesters = $.attesters;
        if (roles.attesters.length != 0) roles.attesterQuorum = uint8($.attesterQuorumOf[roles.attesters[0]]);
    }

    /// @dev The governance address, for a host that gates functions of its own on it.
    function _guardGovernance() internal view returns (address) {
        return _guardStorage().governance;
    }

    /// @inheritdoc IBreachZeroGuard
    function configDelay() external view returns (uint32) {
        return _guardStorage().slow.configDelay;
    }

    /// @inheritdoc IBreachZeroGuard
    function pendingConfig() external view returns (bytes32 configHash, uint64 eta) {
        GuardStorage storage $ = _guardStorage();
        return ($.pendingHash, $.slow.pendingEta);
    }

    /// @dev Every rule here exists so that a limit stays a limit: a delay cannot become a freeze or
    ///      shrink to nothing, a pause cannot become permanent and a role cannot be left empty.
    ///
    ///        txCapBps, blockCapBps, windowCapBps   at most 10_000
    ///        windowSeconds                         at most 30 days, and not zero while any cap is on
    ///                                              (the transaction and block caps need the window's base)
    ///        capFloor                              not zero while any cap is on (a window that opens
    ///                                              on dust must not pin the caps near zero)
    ///        capCeiling                            zero (none) or at least capFloor
    ///        attestThreshold                       not zero (with zero every outflow would need a hold
    ///                                              or an attestation; "off" is type(uint128).max)
    ///        holdThreshold                         at least attestThreshold, so not zero either
    ///        holdDelay                             1 second to 7 days
    ///        forcedHoldDelay                       holdDelay to 30 days
    ///        maxPauseDuration                      at most 7 days
    ///        pauseCooldown                         at least maxPauseDuration
    ///        governance, verdictSigner, guardian   not the zero address
    ///        attesters                             1 to 16, strictly ascending, no zero address
    ///        attesterQuorum                        1 to attesters.length
    ///
    ///      `configDelay` is fixed at initialization: 1 hour to 30 days.
    ///
    ///      The round trip ban arms at `attestThreshold`. With the threshold "off" at
    ///      type(uint128).max, or anywhere above what the guard can track (2^104 - 1), the ban
    ///      can never arm.
    function _validate(GuardConfig memory config, GuardRoles memory roles) private pure {
        // The first rule that is broken names the error. One revert at the end instead of one
        // per rule keeps this function, which every host carries, small.
        bool capped = (config.txCapBps | config.blockCapBps | config.windowCapBps) != 0;
        uint256 count = roles.attesters.length;
        bytes32 reason;
        if (config.txCapBps > _BPS) reason = "txCapBps";
        else if (config.blockCapBps > _BPS) reason = "blockCapBps";
        else if (config.windowCapBps > _BPS) reason = "windowCapBps";
        else if (
            config.windowSeconds > _MAX_WINDOW_SECONDS || (capped && config.windowSeconds == 0)
        ) reason = "windowSeconds";
        else if (capped && config.capFloor == 0) reason = "capFloor";
        else if (config.capCeiling != 0 && config.capCeiling < config.capFloor) reason = "capCeiling";
        else if (config.attestThreshold == 0) reason = "attestThreshold";
        else if (config.holdThreshold < config.attestThreshold) reason = "holdThreshold";
        else if (config.holdDelay == 0 || config.holdDelay > _MAX_HOLD_DELAY) reason = "holdDelay";
        else if (
            config.forcedHoldDelay > _MAX_FORCED_HOLD_DELAY || config.forcedHoldDelay < config.holdDelay
        ) reason = "forcedHoldDelay";
        else if (config.maxPauseDuration > _MAX_PAUSE_DURATION) reason = "maxPauseDuration";
        else if (config.pauseCooldown < config.maxPauseDuration) reason = "pauseCooldown";
        else if (roles.governance == address(0)) reason = "governance";
        else if (roles.verdictSigner == address(0)) reason = "verdictSigner";
        else if (roles.guardian == address(0)) reason = "guardian";
        else if (count == 0 || count > _MAX_ATTESTERS) reason = "attesters";
        if (reason == 0) {
            address last;
            for (uint256 i = 0; i < count; ++i) {
                // Strictly ascending from the zero address: no zero entry and no duplicate.
                if (roles.attesters[i] <= last) reason = "attesters";
                last = roles.attesters[i];
            }
            if (reason == 0 && (roles.attesterQuorum == 0 || roles.attesterQuorum > count)) {
                reason = "attesterQuorum";
            }
        }
        if (reason != 0) revert ConfigInvalid(reason);
    }

    function _store(GuardConfig memory config, GuardRoles memory roles) private {
        GuardStorage storage $ = _guardStorage();
        $.hot = HotConfig({
            enabled: config.enabled,
            banSameBlockRoundTrip: config.banSameBlockRoundTrip,
            txCapBps: config.txCapBps,
            blockCapBps: config.blockCapBps,
            windowCapBps: config.windowCapBps,
            windowSeconds: config.windowSeconds,
            pauseHorizon: $.hot.pauseHorizon, // pauses in force outlive a configuration change
            attestThreshold: config.attestThreshold
        });
        $.holdThreshold = config.holdThreshold;
        $.bounds = CapBounds({capFloor: config.capFloor, capCeiling: config.capCeiling});
        // An open window keeps its end and its base. Whether the ceiling can bind in it was
        // worked out for the old percentages and the old ceiling: look at the bounds again.
        if ($.window.plain) $.window.plain = false;
        SlowConfig storage slow = $.slow;
        slow.holdDelay = config.holdDelay;
        slow.forcedHoldDelay = config.forcedHoldDelay;
        slow.maxPauseDuration = config.maxPauseDuration;
        slow.pauseCooldown = config.pauseCooldown;

        $.governance = roles.governance;
        $.verdictSigner = roles.verdictSigner;
        $.guardian = roles.guardian;
        uint256 count = $.attesters.length;
        for (uint256 i = 0; i < count; ++i) {
            delete $.attesterQuorumOf[$.attesters[i]];
        }
        $.attesters = roles.attesters;
        count = roles.attesters.length;
        for (uint256 i = 0; i < count; ++i) {
            $.attesterQuorumOf[roles.attesters[i]] = roles.attesterQuorum;
        }
    }

    // ------------------------------------------------------------------ introspection

    /// @inheritdoc IBreachZeroGuard
    function guardedAssets() external view returns (uint256) {
        return _guardAssets();
    }

    /// @inheritdoc IBreachZeroGuard
    function capUsage()
        external
        view
        returns (CapUsage memory perTx, CapUsage memory perBlock, CapUsage memory perWindow)
    {
        GuardStorage storage $ = _guardStorage();
        HotConfig memory hot = $.hot;
        perTx.used = _tload(_T_TX_OUTFLOW);
        if (!_capped(hot)) return (perTx, perBlock, perWindow);

        WindowState memory window = $.window;
        Usage memory usage = $.usage;
        CapBounds memory bounds = $.bounds;
        bool open = block.timestamp < window.end;
        uint256 windowUsed = open && !window.fresh ? usage.windowUsed : 0;
        // No window open: the next guarded call opens one on the guarded value as it is now.
        uint256 base = open
            ? _liveBase(window.base, _guardAssets(), windowUsed)
            : _guardedValue(_guardAssets(), 0);

        perTx.cap = _capOf(base, hot.txCapBps, bounds);
        perBlock.cap = _capOf(base, hot.blockCapBps, bounds);
        perWindow.cap = _capOf(base, hot.windowCapBps, bounds);
        if (hot.blockCapBps != 0) {
            perBlock.used = usage.blockNumber == block.number ? usage.blockUsed : 0;
            perBlock.resetsAt = uint64(block.number) + 1;
        }
        if (hot.windowCapBps != 0) perWindow.used = windowUsed;
        perWindow.resetsAt = open ? window.end : uint64(block.timestamp) + hot.windowSeconds;
    }

    /// @inheritdoc IBreachZeroGuard
    function guardVersion() external pure returns (string memory) {
        return _VERSION;
    }

    // ------------------------------------------------------------------ oracle helpers

    /// @dev For a Chainlink-style feed: reverts unless `updatedAt` is set, not in the future and
    ///      at most `maxAge` seconds old.
    function _requireFreshFeed(uint256 updatedAt, uint256 maxAge) internal view {
        if (updatedAt == 0 || updatedAt > block.timestamp || block.timestamp - updatedAt > maxAge) {
            revert OracleStale(updatedAt, maxAge);
        }
    }

    /// @dev Reverts unless `spot` is within `maxDeviationBps` of `feed`. A feed price of zero is
    ///      never within any deviation.
    function _requireWithinDeviation(uint256 spot, uint256 feed, uint256 maxDeviationBps) internal pure {
        if (feed == 0) revert OracleDeviation(spot, feed, maxDeviationBps);
        uint256 diff = spot > feed ? spot - feed : feed - spot;
        // diff / feed <= maxDeviationBps / 10_000, compared as whole part then remainder so that a
        // huge `diff` or an "unlimited" `maxDeviationBps` cannot overflow a multiplication.
        uint256 whole = diff / feed;
        uint256 allowedWhole = maxDeviationBps / _BPS;
        if (whole > allowedWhole || (whole == allowedWhole && (diff % feed) * _BPS > (maxDeviationBps % _BPS) * feed)) {
            revert OracleDeviation(spot, feed, maxDeviationBps);
        }
    }

    // ------------------------------------------------------------------ plumbing

    /// @dev Every function fetches this pointer itself; none takes it as an argument. It is a
    ///      constant, and a constant passed to a function that is called from several places
    ///      makes the optimizer's choice between one shared copy of that function and one copy
    ///      per caller depend on unrelated details of the code. Measured: a contract that
    ///      inherits the guard changed by more than a thousand bytes when a line elsewhere did.
    function _guardStorage() private pure returns (GuardStorage storage $) {
        assembly ("memory-safe") {
            $.slot := _STORAGE_SLOT
        }
    }

    function _lock() private {
        if (_tload(_T_LOCK) != 0) revert GuardReentrancy();
        _tstore(_T_LOCK, 1);
    }

    function _unlock() private {
        _tstore(_T_LOCK, 0);
    }

    function _tload(bytes32 slot) private view returns (uint256 value) {
        assembly ("memory-safe") {
            value := tload(slot)
        }
    }

    function _tstore(bytes32 slot, uint256 value) private {
        assembly ("memory-safe") {
            tstore(slot, value)
        }
    }

    function _clamp(uint256 amount) private pure returns (uint256) {
        return amount > _MAX_TRACKED ? _MAX_TRACKED : amount;
    }

    /// @dev Fails like checked arithmetic does (Panic 0x11) when the amount does not fit.
    function _toUint128(uint256 amount) private pure returns (uint128) {
        if (amount > type(uint128).max) {
            assembly ("memory-safe") {
                mstore(0x00, 0x4e487b7100000000000000000000000000000000000000000000000000000000)
                mstore(0x04, 0x11)
                revert(0x00, 0x24)
            }
        }
        return uint128(amount);
    }
}
