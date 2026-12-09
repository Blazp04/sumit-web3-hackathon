// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IBreachZeroGuard
/// @notice External surface of the BreachZero contract firewall.
/// @dev The firewall is a hook, not a gateway: users keep calling the protected contract directly
///      and the protected contract runs these checks on itself. It is subtractive by design: every
///      role below can block or delay a call, and none of them can move funds or change who is
///      paid. Four enforcement layers live on-chain:
///
///        2. On-chain guard      reentrancy lock, outflow caps, round-trip ban, invariants.
///                               No off-chain dependency.
///        3. Attestation         tx-cumulative outflow at or above `attestThreshold`, and every
///                               privileged function, needs an EIP-712 attestation signed by the
///                               screener. Fails closed; the hold path stays open.
///        4. Hold                at or above `holdThreshold`, or when no attestation is available,
///                               the caller opens a pending hold. A later verdict approves or
///                               cancels it; after the delay anyone can finalize it. After a
///                               cancelled hold the account's next hold is forced, whenever it is
///                               opened: it cannot be cancelled again, so a verdict service can
///                               delay an exit but never freeze it. The account itself can take
///                               any of its pending holds back at any time.
///        5. Scoped pause        the guardian can pause one scope for a bounded time, then has to
///                               wait out a cooldown that is at least as long as the pause.
///
///      (Layer 1 is the audit that produces the configuration and the invariants.)
interface IBreachZeroGuard {
    // ------------------------------------------------------------------ types

    /// @notice What the screener signs. EIP-712 type string:
    ///         Attestation(address account,address target,bytes4 selector,bytes32 callDataHash,uint256 value,uint256 nonce,uint64 deadline,uint64 maxBlock)
    /// @dev Domain: name "BreachZeroGuard", version "1", chainId, verifyingContract = the protected
    ///      contract. (The domain version is the version of the signed type and stays "1";
    ///      `guardVersion()` is the version of the contract.)
    ///
    ///      `account` is the guard actor of the guarded call: its `msg.sender` (a smart account or
    ///      router when one is used), or, on a host that takes meta-transactions, the sender the
    ///      host derives. Never `tx.origin`.
    ///
    ///      An attestation is bound to the actor, not to whoever the actor acts for. A contract
    ///      that calls on behalf of many users (a router) therefore has to make the call data
    ///      itself specific to the user, or one user's attestation serves another: see
    ///      `demo/DemoRouter.sol`, which appends the user's address to the call data.
    struct Attestation {
        address account;
        address target;
        bytes4 selector;
        bytes32 callDataHash; // keccak256 of the guarded call's data, without a trusted forwarder's suffix
        uint256 value; // msg.value of the guarded call
        uint256 nonce; // single use: burned when a guarded call consumes the attestation
        uint64 deadline; // unix seconds, inclusive
        uint64 maxBlock; // last block in which it may be staged, inclusive
    }

    /// @notice Tunable limits. Every change goes through the configuration timelock.
    /// @dev Caps. All three caps are measured against ONE base: the guarded value at the moment
    ///      the current window opened (the guarded asset balance minus what is owed to pending
    ///      holds). A window opens with the first guarded call at or after the end of the previous
    ///      one and lasts `windowSeconds`; nothing that arrives during a window raises a cap, and
    ///      value that is promised to a hold during the window stops counting towards the base
    ///      for as long as that hold is pending.
    ///
    ///          cap(bps) = max(capFloor, base * bps / 10_000), and at most capCeiling when that is set
    ///
    ///      A bps of zero turns that cap off. Caps count what an account takes out beyond what it
    ///      put in during the same window. Thresholds compare against the gross outflow
    ///      accumulated in the current transaction, which defeats splitting one large exit into
    ///      many small calls.
    struct GuardConfig {
        bool enabled; // kill switch: false makes every modifier a plain pass-through
        /// @dev An account that added `attestThreshold` or more during a block cannot remove
        ///      assets in that block.
        bool banSameBlockRoundTrip;
        uint16 txCapBps;
        uint16 blockCapBps;
        uint16 windowCapBps;
        uint32 windowSeconds; // not zero while any cap is on; at most 30 days
        uint32 holdDelay; // D: seconds before anyone may finalize an ordinary hold
        uint32 forcedHoldDelay; // delay of the hold that follows a cancelled one; at least holdDelay
        uint32 maxPauseDuration;
        uint32 pauseCooldown; // must be >= maxPauseDuration
        uint128 attestThreshold; // T1 (wei of the guarded asset), not zero; type(uint128).max is "off"
        uint128 holdThreshold; // T2 >= T1; type(uint128).max is "off"
        uint128 capFloor; // not zero while any cap is on
        uint128 capCeiling; // zero for none, otherwise >= capFloor
    }

    /// @notice Who may do what. Changed only together with the configuration, behind the timelock.
    /// @dev An attestation is valid when at least `attesterQuorum` members of `attesters` signed it.
    ///      One attester with a quorum of one is the single-screener setup.
    struct GuardRoles {
        address governance; // the protocol's own timelock or multisig
        address verdictSigner; // approves or cancels holds (BreachZero verdict service)
        address guardian; // bounded scoped pause (BreachZero monitor)
        address[] attesters; // sign attestations (BreachZero screeners): strictly ascending, no zero address, 1 to 16 entries
        uint8 attesterQuorum; // 1 .. attesters.length
    }

    enum HoldStatus {
        None,
        Pending,
        Released,
        Cancelled
    }

    struct Hold {
        address account;
        uint128 amount;
        uint64 requestedAt;
        uint64 releaseAt; // from this timestamp anyone may finalize
        bytes32 scope;
        HoldStatus status;
        bool forced; // the verdict signer cannot cancel it
        bool approved; // a verdict released it early
    }

    /// @notice Outflow already counted against a cap, and the cap itself. `cap == 0` means off.
    struct CapUsage {
        uint256 used;
        uint256 cap;
        uint64 resetsAt; // block number (block cap) or timestamp (window cap); 0 for the tx cap
    }

    // ------------------------------------------------------------------ events

    event GuardInitialized(GuardRoles roles, GuardConfig config, uint32 configDelay);
    /// @notice Somebody staged this attestation. Anyone can, any number of times, and staging
    ///         uses nothing up: this event does NOT mean the attestation was used.
    ///         `AttestationConsumed` is the authoritative event.
    event AttestationStaged(address indexed account, bytes4 indexed selector, uint256 nonce);
    /// @notice A guarded call used an attestation and its nonce is burned. `outflow` is the gross
    ///         outflow of that call, `txOutflow` the gross outflow of the transaction so far.
    event AttestationConsumed(address indexed account, bytes4 indexed selector, uint256 outflow, uint256 txOutflow);
    event HoldRequested(
        uint256 indexed id, address indexed account, bytes32 indexed scope, uint256 amount, uint64 releaseAt, bool forced
    );
    event HoldApproved(uint256 indexed id);
    /// @notice `reason` is the verdict signer's, or "account" when the account took its own hold
    ///         back.
    event HoldCancelled(uint256 indexed id, bytes32 reason);
    event HoldReleased(uint256 indexed id, address indexed account, uint256 amount);
    event ScopePaused(bytes32 indexed scope, uint64 until, address indexed by);
    event ScopeUnpaused(bytes32 indexed scope, address indexed by);
    event ConfigScheduled(bytes32 indexed configHash, uint64 eta, GuardConfig config, GuardRoles roles);
    event ConfigApplied(bytes32 indexed configHash);
    event ConfigCancelled(bytes32 indexed configHash);

    // ------------------------------------------------------------------ errors

    // Layer 2
    error GuardReentrancy();
    error ScopeIsPaused(bytes32 scope, uint64 until);
    error SameBlockRoundTrip(address account);
    /// @dev In the three cap errors `attempted` is what would have been counted against the cap
    ///      had the call gone through (outflow beyond the account's own inflow of the window), and
    ///      `cap` is the cap in force.
    error TxOutflowCapExceeded(uint256 attempted, uint256 cap);
    error BlockOutflowCapExceeded(uint256 attempted, uint256 cap);
    error WindowOutflowCapExceeded(uint256 attempted, uint256 cap);
    error InvariantViolated(bytes32 id);
    error OracleStale(uint256 updatedAt, uint256 maxAge);
    error OracleDeviation(uint256 spot, uint256 feed, uint256 maxDeviationBps);
    // Layer 3
    error AttestationRequired(address account, bytes4 selector);
    error AttestationWrongTarget(address target);
    error AttestationExpired();
    error AttestationBadSignature();
    error AttestationReplayed(uint256 nonce);
    // Layer 4
    error HoldRequired(uint256 attempted, uint256 threshold);
    error HoldNotPending(uint256 id);
    error HoldNotCancellable(uint256 id);
    error HoldNotReleasable(uint256 id, uint64 releaseAt);
    error HoldAmountZero();
    /// @notice The hold with this id is not the hold the verdict was given for.
    error HoldMismatch(uint256 id);
    error NotHoldAccount();
    // Layer 5
    error PauseTooLong(uint32 requested, uint32 max);
    error PauseCoolingDown(bytes32 scope, uint64 availableAt);
    // Roles and configuration
    error NotGovernance();
    error NotVerdictSigner();
    error NotGuardian();
    error GuardAlreadyInitialized();
    error ConfigInvalid(bytes32 reason);
    error ConfigNotScheduled();
    error ConfigNotReady(uint64 eta);
    /// @notice The scheduled change was not applied in time. `expiredAt` is the last second in
    ///         which it could have been; it has to be scheduled again.
    error ConfigExpired(uint64 expiredAt);
    error ConfigMismatch();

    // ------------------------------------------------------------------ layer 3: attestations

    /// @notice Verifies an attestation and stages it in transient storage for a guarded call later
    ///         in this transaction. Anyone may stage it; it only ever helps `att.account`.
    /// @dev `signatures` is the concatenation of 65-byte (r, s, v) signatures over
    ///      `attestationDigest(att)`, ordered by recovered signer address, strictly ascending (the
    ///      Safe convention, which rules out duplicates). At least `attesterQuorum` signatures are
    ///      needed and every one of them must come from a member of the attester set; anything
    ///      else is `AttestationBadSignature`.
    ///
    ///      The nonce is burned when the guarded call CONSUMES the attestation, not when it is
    ///      staged. Burning at staging would let anyone who sees a pending transaction stage the
    ///      attestation first and void it. `AttestationReplayed` is raised when a consumed nonce
    ///      is staged or consumed again. Used by multicalls, ERC-4337 and EIP-7702 batches, and
    ///      routers.
    function stageAttestation(Attestation calldata att, bytes calldata signatures) external;

    /// @notice Stages an attestation, then runs `data` on this contract with the caller's
    ///         `msg.sender` and `msg.value` preserved (a delegatecall to self). For plain EOAs.
    /// @dev On a host that reads its sender from the end of the call data (ERC-2771) the host
    ///      MUST override the guard's sender hooks, or this function lets any forwarded caller
    ///      act as anybody: see `BreachZeroGuard.attestedCall`.
    function attestedCall(Attestation calldata att, bytes calldata signatures, bytes calldata data)
        external
        payable
        returns (bytes memory result);

    function attestationDigest(Attestation calldata att) external view returns (bytes32);
    function domainSeparator() external view returns (bytes32);
    function nonceUsed(uint256 nonce) external view returns (bool);

    // ------------------------------------------------------------------ layer 4: holds

    /// @notice Releases a pending hold immediately. Verdict signer only.
    /// @dev `digest` must be `holdDigest(id)` of the hold the verdict was given for, or the
    ///      call reverts with `HoldMismatch`: ids are a counter, and after a chain reorganisation
    ///      the same id can belong to another hold. An approved hold can be finalized at once and
    ///      a released hold is not counted against any cap or threshold. That is what a verdict
    ///      is, and it is why the verdict key matters.
    function approveHold(uint256 id, bytes32 digest) external;

    /// @notice Cancels a pending, non-forced hold before its release time and hands the amount back
    ///         to the account inside the protected contract. Verdict signer only. The account's
    ///         next hold, whenever it opens it, is forced.
    /// @dev `digest` as in `approveHold`.
    function cancelHold(uint256 id, bytes32 reason, bytes32 digest) external;

    /// @notice Takes back a pending hold of the caller: the amount is handed back inside the
    ///         protected contract. Only the hold's own account, at any time while the hold is
    ///         pending, forced or not, before or after its release time. Emits
    ///         `HoldCancelled(id, "account")`. It is not a verdict: it does not make the next
    ///         hold forced, and a forced hold taken back leaves the account entitled to a forced
    ///         hold as before.
    function cancelOwnHold(uint256 id) external;

    /// @notice Pays out a hold whose release time has passed. Anyone may call it.
    function finalizeHold(uint256 id) external;

    function holdCount() external view returns (uint256);
    function getHold(uint256 id) external view returns (Hold memory);
    /// @notice What identifies hold `id` beyond its number:
    ///         `keccak256(abi.encode(account, uint128 amount, uint64 requestedAt, scope))`, the
    ///         fields that never change after the hold was opened.
    function holdDigest(uint256 id) external view returns (bytes32);
    function pendingHoldTotal() external view returns (uint256);
    /// @notice Whether the next hold of `account` would be forced, and its delay.
    function nextHoldTerms(address account) external view returns (bool forced, uint32 delay);

    // ------------------------------------------------------------------ layer 5: scoped pause

    /// @notice Pauses one scope for `duration` seconds. Guardian only, bounded and rate-limited.
    function guardianPause(bytes32 scope, uint32 duration) external;

    /// @notice Lifts a pause early. Governance or the guardian.
    function unpause(bytes32 scope) external;

    function pausedUntil(bytes32 scope) external view returns (uint64);
    function pauseAvailableAt(bytes32 scope) external view returns (uint64);

    // ------------------------------------------------------------------ configuration (timelocked)

    function scheduleConfig(GuardConfig calldata config, GuardRoles calldata roles) external;
    /// @notice Applies the scheduled change. From its eta and for 14 days after; later it has
    ///         expired (`ConfigExpired`) and must be scheduled again.
    function applyConfig(GuardConfig calldata config, GuardRoles calldata roles) external;
    function cancelConfig() external;

    function guardConfig() external view returns (GuardConfig memory);
    function guardRoles() external view returns (GuardRoles memory);
    function configDelay() external view returns (uint32);
    function pendingConfig() external view returns (bytes32 configHash, uint64 eta);

    // ------------------------------------------------------------------ introspection

    /// @notice The balance the caps are measured against (ETH by default).
    function guardedAssets() external view returns (uint256);
    /// @notice Cap usage as of now.
    /// @dev `perTx.used` is the gross outflow of the current transaction so far, the number the
    ///      two thresholds are compared with; it is reported whether or not the transaction cap
    ///      is on, and is zero outside a transaction. `perBlock.used` and `perWindow.used` are
    ///      what has been counted against those caps (outflow beyond each account's own inflow of
    ///      the window). All three caps are quoted against the base of the current window (less
    ///      what has been promised to a hold since it opened), or, when the next guarded call
    ///      would open a new window, against the base that window would get now.
    ///      `perWindow.resetsAt` is the end of the window: it is reported while any cap is on,
    ///      because that is when the base of all three is measured again.
    function capUsage() external view returns (CapUsage memory perTx, CapUsage memory perBlock, CapUsage memory perWindow);
    /// @notice The scopes this contract guards, for dashboards and the monitor.
    function guardScopes() external view returns (bytes32[] memory);
    function guardVersion() external pure returns (string memory);
}
