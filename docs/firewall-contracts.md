# Contract firewall: the on-chain part

Everything in `contracts/src/firewall/`. Compiler settings are the project's (`solc 0.8.39`,
`evm_version = prague`, IR pipeline). The guard uses EIP-1153 transient storage, so it needs a
chain with the Cancun opcodes.

For the big picture (the five layers, what a withdrawal goes through, how to run the demo) read
[firewall.md](firewall.md) first. For the screener, the verdict service, the guardian, the API and
the CLI see [firewall-services.md](firewall-services.md).

## Map

```
src/firewall/
  IBreachZeroGuard.sol          the external surface: types, events, errors, functions
  BreachZeroGuard.sol           the guard (abstract). A protected contract inherits it.
  demo/                         CONTROLLED TEST FIXTURES, local chains only
    VaultCore.sol               an ETH vault with three deliberate defects
    OpenVault.sol               VaultCore with no protection
    GuardedVault.sol            VaultCore behind the guard (the twin)
    LenderCore.sol, OpenLender.sol, GuardedLender.sol     a lender priced off a spot pool, and its twin
    DemoRouter.sol              a contract that calls the vault for many users
    ReentrancyAttacker.sol, RebateDrainer.sol, SplitWithdrawer.sol, SybilSplitter.sol,
    PriceManipulationAttacker.sol                         the attack contracts of the drill
    SpotPool.sol, FlashLender.sol, MockPriceFeed.sol, DemoToken.sol   what the lender scenario needs
  extensions/                   later-phase contracts
    BreachZeroProxyFirewall.sol put the guard in front of an already deployed ERC-1967 proxy
    IFirewallInvariantModule.sol  post-conditions for a retrofitted contract
    AttestationLookup.sol       EIP-3668 (CCIP Read) helper: one eth_call returns ready calldata
    CREVerdictReceiver.sol      hold verdicts delivered as Chainlink CRE reports
    AuditRegistry.sol           ERC-7512 style audit records tied to the live guard configuration
```

## What the guard is

A hook, not a gateway. Users keep calling the protected contract at its own address; the contract
runs the checks on itself. Nothing is routed through a BreachZero contract and no BreachZero key
can move funds. Every role the guard knows can **block or delay** a call. None can transfer assets
or change who is paid.

### Using it

```solidity
contract GuardedVault is VaultCore, BreachZeroGuard {
    constructor(address feeRecipient, GuardRoles memory roles, GuardConfig memory config, uint32 configDelay)
        VaultCore(feeRecipient)
    {
        _guardInit(roles, config, configDelay);
    }

    function withdraw(uint256 amount) external guarded("withdrawals") { ... }          // moves assets
    function setFee(uint256 bps) external guardedPrivileged("admin") { ... }           // administrative

    // the hold path: debit now, pay later
    function requestWithdraw(uint256 amount) external guarded("withdrawals") returns (uint256 id) {
        balanceOf[msg.sender] -= amount;
        totalDeposits -= amount;
        id = _openHold("withdrawals", msg.sender, amount);
    }

    function _onHoldReleased(address account, uint256 amount) internal override { /* pay account */ }
    function _onHoldCancelled(address account, uint256 amount) internal override { /* credit it back */ }
    function _guardSnapshot() internal view override returns (bytes memory) { /* pre-state */ }
    function _guardInvariants(bytes memory pre) internal view override { /* revert InvariantViolated(id) */ }
    function guardScopes() public pure override returns (bytes32[] memory) { ... }
}
```

A **scope** is a short name in a `bytes32` ("withdrawals", "deposits", "admin", "borrowing",
"supply"). Pauses are per scope.

Hooks a host can override:

| Hook | Default | What it is for |
|---|---|---|
| `_guardAssets()` | this contract's ETH balance | the balance the caps and thresholds measure |
| `_guardAssetIsNative()` | `true` | whether `msg.value` is an inflow of the guarded asset. A token host MUST return `false` |
| `_guardSnapshot()` / `_guardInvariants(pre)` | nothing | the protocol's own post-conditions, checked after every guarded call |
| `_onHoldReleased` / `_onHoldCancelled` | revert | how a hold is paid, and how a cancelled one is credited back |
| `_guardActor()` | `msg.sender` | the account an attestation is for, and the key of the netting and the round trip ban |
| `_guardContextSuffixLength()` | `0` | bytes a trusted forwarder appends to the call data (20 for ERC-2771) |
| `_guardHasHolds()` | `true` | a host without a hold path compiles the hold code out (the proxy retrofit does) |
| `guardScopes()` | none | the scopes, for dashboards and the monitor |

Only external entry points should be guarded: a guarded function that calls another guarded
function of the same contract hits the reentrancy lock.

Storage: the guard has no ordinary state variables, no immutables and no constructor. Persistent
state is one struct at the ERC-7201 slot of `breachzero.guard.storage.v2`
(`0x4971c69e6bae30265dce78a754de6fac64517edb32d68464839d639e1b3e9a00`); per-transaction state is in
transient storage. It cannot collide with the layout of the contract that inherits it and it can
run by delegatecall inside a proxy.

## What a guarded call goes through

Before the body: kill switch, reentrancy lock, scoped pause, a new outflow window if the previous
one has ended, a snapshot of the guarded balance and of the protocol's own pre-state.

After the body the guard **measures** the inflow and the outflow from the balance change. It never
trusts an argument. Then, in this order:

1. same-block round trip ban,
2. the actor's own inflow of this window is netted off,
3. transaction cap, block cap, window cap,
4. hold threshold,
5. attestation threshold (and every `guardedPrivileged` call needs an attestation whatever it moves),
6. the protocol's own invariants.

Every refusal is a named custom error, so the reason is in the revert data:

| Layer | Errors |
|---|---|
| 2, on-chain guard | `GuardReentrancy`, `ScopeIsPaused(scope, until)`, `SameBlockRoundTrip(account)`, `TxOutflowCapExceeded(attempted, cap)`, `BlockOutflowCapExceeded`, `WindowOutflowCapExceeded`, `InvariantViolated(id)`, `OracleStale`, `OracleDeviation` |
| 3, attestation | `AttestationRequired(account, selector)`, `AttestationWrongTarget`, `AttestationExpired`, `AttestationBadSignature`, `AttestationReplayed(nonce)` |
| 4, hold | `HoldRequired(attempted, threshold)`, `HoldNotPending`, `HoldNotCancellable`, `HoldNotReleasable(id, releaseAt)`, `HoldMismatch(id)`, `NotHoldAccount`, `HoldAmountZero` |
| 5, pause | `PauseTooLong(requested, max)`, `PauseCoolingDown(scope, availableAt)` |
| roles and configuration | `NotGovernance`, `NotVerdictSigner`, `NotGuardian`, `ConfigInvalid(reason)`, `ConfigNotScheduled`, `ConfigNotReady(eta)`, `ConfigExpired(expiredAt)`, `ConfigMismatch` |

## Configuration

```solidity
struct GuardConfig {
    bool enabled;                 // kill switch: false makes every modifier a plain pass-through
    bool banSameBlockRoundTrip;
    uint16 txCapBps;              // 0 turns a cap off
    uint16 blockCapBps;
    uint16 windowCapBps;
    uint32 windowSeconds;         // not zero while any cap is on; at most 30 days
    uint32 holdDelay;             // seconds before anyone may finalize an ordinary hold (1 s to 7 days)
    uint32 forcedHoldDelay;       // delay of the hold that follows a cancelled one (>= holdDelay, at most 30 days)
    uint32 maxPauseDuration;      // at most 7 days
    uint32 pauseCooldown;         // >= maxPauseDuration
    uint128 attestThreshold;      // T1, not zero; type(uint128).max is "off"
    uint128 holdThreshold;        // T2 >= T1; type(uint128).max is "off"
    uint128 capFloor;             // not zero while any cap is on
    uint128 capCeiling;           // zero for none, otherwise >= capFloor
}

struct GuardRoles {
    address governance;           // the protocol's own timelock or multisig
    address verdictSigner;        // approves or cancels holds
    address guardian;             // bounded scoped pause
    address[] attesters;          // sign attestations: strictly ascending, 1 to 16
    uint8 attesterQuorum;         // 1 .. attesters.length
}
```

Every change, the kill switch and the roles included, goes through a timelock:
`scheduleConfig(config, roles)` by governance, then `applyConfig(config, roles)` by anyone from the
eta and for 14 days after it (later it is `ConfigExpired` and has to be scheduled again).
`configDelay` is fixed at initialisation, between 1 hour and 30 days.

The demo configuration (`firewall/deploy.py`, the same numbers as `FirewallFixture.sol`):

| | |
|---|---|
| Attestation from (T1) | 5 ETH |
| Hold from (T2) | 25 ETH |
| Caps | 20% per transaction, 25% per block, 50% per window of 1 hour, floor 10 ETH, no ceiling |
| Hold delay | 1 hour, forced 6 hours |
| Longest pause | 1 hour, then 1 hour of cooldown |
| Configuration delay | 1 day |

On the 200 ETH demo vault the caps are 40, 50 and 100 ETH.

## Layer 2: limits that need nothing off-chain

**Reentrancy lock.** One transient lock for all guarded functions of the contract. A second entry
while one is running reverts with `GuardReentrancy`.

**Outflow caps.** All three caps are measured against one base per outflow window:

- a window opens with the first guarded call (inflow or outflow) at or after the end of the
  previous one and lasts `windowSeconds`;
- its base is the guarded balance at that moment, minus what is owed to pending holds, minus the
  value arriving with the opening call itself;
- nothing raises the base afterwards: not a deposit in the same transaction, the same block or
  later in the window;
- value that has since been promised to a hold stops counting at once;
- `cap(bps) = max(capFloor, base * bps / 10_000)`, and at most `capCeiling` when one is set.

**Netting.** Every account has an inflow credit: what it put in during the current window and has
not taken out again. An outflow counts against the caps only beyond that credit. So an account can
always take back what it added in this window without spending anyone else's budget, and washing
money through the contract does not exhaust the caps. Within one window the guarded balance cannot
fall by more than the window cap below what it was when the window opened (released holds aside).

**Same-block round trip.** An account that put in `attestThreshold` or more during a block cannot
take assets out in that block (`SameBlockRoundTrip`). This is the flash-loan shape: large money in
and out inside one block. Small same-block round trips pass.

**Invariants.** The protocol's own post-conditions, written in `_guardInvariants`, run after every
guarded call. The demo vault checks `solvency` (the balance covers all deposits plus pending holds)
and `admin-auth` (owner and fee recipient only change in a call made by the previous owner).

**Oracle checks** (the lender only): `GuardedLender` compares the pool's spot price with a
Chainlink-style feed before a call that prices a debt and reverts with `OracleDeviation` or
`OracleStale`. An account with no debt can always take its collateral back.

## Layer 3: attestations

The thresholds compare against the **gross** outflow accumulated in the current transaction, so
splitting one large exit into many small calls, or across helper contracts, changes nothing. At or
above T1, and for every privileged function, the call needs an attestation:

```solidity
struct Attestation {
    address account;        // the guard actor of the call (its msg.sender), never tx.origin
    address target;         // the protected contract
    bytes4 selector;
    bytes32 callDataHash;   // keccak256 of the guarded call's data
    uint256 value;          // msg.value of the guarded call
    uint256 nonce;          // single use
    uint64 deadline;        // unix seconds, inclusive
    uint64 maxBlock;        // last block in which it may be staged
}
```

EIP-712 domain: name `BreachZeroGuard`, version `1`, the chain id, `verifyingContract` = the
protected contract. `signatures` is the concatenation of 65-byte `r || s || v` signatures ordered by
signer address, strictly ascending; at least `attesterQuorum` of them, each from a member of the
attester set.

Two ways to use one:

- `attestedCall(att, signatures, data)`: stages the attestation and runs `data` on the contract
  itself with the caller's `msg.sender` and `msg.value` preserved. For plain accounts.
- `stageAttestation(att, signatures)` then the call, in one transaction. For multicalls, ERC-4337
  and EIP-7702 batches, and routers. Anyone may stage; it only ever helps `att.account`.

The nonce is burned when a guarded call **consumes** the attestation, not when it is staged, so
front-running a staging voids nothing. `AttestationConsumed` is the authoritative event.

The layer fails closed: no attestation, no direct exit at or above T1. The hold path stays open.

**Routers.** An attestation is bound to the actor. A contract that calls for many users has to make
the call data specific to the user, or one user's attestation serves another. `DemoRouter` appends
the user's address to the vault call (`withdrawCallData(user, amount)`: Solidity ignores trailing
call data), so the hash in the attestation is for that user only.

**Meta-transaction hosts.** A host that reads its sender from the end of the call data (ERC-2771)
MUST override `_guardActor` and `_guardContextSuffixLength` together. If it does not, `attestedCall`
lets a forwarded caller act as any account. The suite has both cases:
`Guard.review.h1.t.sol`.

## Layer 4: holds

At or above T2 (`HoldRequired`), or whenever no attestation can be had, the exit goes through the
hold path: the host debits the account and calls `_openHold`. Nothing leaves the contract yet.

```
            requestWithdraw                                finalizeHold (anyone, after releaseAt)
  account ───────────────────▶ Pending ──────────────────────────────────────────────▶ Released
                                 │  ▲                                                     (paid to the
                                 │  └── approveHold(id, digest) by the verdict signer:     hold's account)
                                 │      releasable at once
                                 ├── cancelHold(id, reason, digest) by the verdict signer,
                                 │   only before releaseAt, never a forced hold ───────▶ Cancelled
                                 │                                                        (credited back;
                                 └── cancelOwnHold(id) by the account, any time ───────▶  next hold forced
                                                                                          only after a verdict)
```

- A hold is only ever paid to the account that opened it.
- `finalizeHold` is permissionless once the delay has passed, so no service has to be alive for an
  exit to complete.
- The verdict signer can cancel a hold once. The account's **next** hold, whenever it opens it, is
  forced: longer delay, and nobody but the account can cancel it. A verdict can delay an exit, it
  cannot freeze one.
- The account can take any of its pending holds back at any time (`cancelOwnHold`), for example
  when the contract cannot pay it and a smaller amount would go through.
- A verdict names the hold by id **and** by `holdDigest(id)` =
  `keccak256(abi.encode(account, uint128 amount, uint64 requestedAt, scope))`. Ids are a counter;
  after a chain reorganisation the same id can belong to another hold, and then the verdict is
  refused with `HoldMismatch`.
- A released hold is not counted against any cap or threshold. That is what a verdict is, and it is
  why the verdict key matters.

How long an exit can be delayed, for an account that asks again as soon as it can:

```
holdDelay + forcedHoldDelay + 3 * maxPauseDuration        (10 hours with the demo configuration)
```

One ordinary hold cancelled just before its release, one forced hold, and one pause in front of
each of the three moments at which something has to be done (first request, second request,
payout). `test_Forced_WorstCase_VerdictSignerAndGuardianTogether` reaches that bound.

## Layer 5: scoped pause

`guardianPause(scope, duration)`: the guardian pauses one scope for at most `maxPauseDuration`,
then has to wait out `pauseCooldown`, which is at least as long. A scope is therefore never paused
more than half of the time, and a pause ends by itself. Governance or the guardian can lift it
early with `unpause(scope)`. Other scopes keep working: pausing withdrawals does not stop deposits.

## Introspection

`guardConfig()`, `guardRoles()`, `configDelay()`, `pendingConfig()`, `guardedAssets()`,
`capUsage()` (used, cap and reset point for the transaction, block and window caps),
`guardScopes()`, `pausedUntil(scope)`, `pauseAvailableAt(scope)`, `holdCount()`, `getHold(id)`,
`holdDigest(id)`, `pendingHoldTotal()`, `nextHoldTerms(account)`, `nonceUsed(nonce)`,
`attestationDigest(att)`, `domainSeparator()`, `guardVersion()` (returns `"2"`).

## The demo contracts

All of them carry `CONTROLLED TEST FIXTURE` in their NatSpec. They exist to show an exploit working
on the open twin and reverting on the guarded twin, with the vulnerable business logic byte for
byte the same in both.

| Contract | What it is |
|---|---|
| `OpenVault` / `GuardedVault` | ETH vault. Defects left in on purpose: withdrawal pays before it debits (reentrancy), a loyalty rebate paid out of the pool without booking it, and an unprotected fee recipient setter |
| `OpenLender` / `GuardedLender` | lender that prices collateral off a spot pool, so a flash loan can move the price |
| `DemoRouter` | calls the vault for its users; shows the shared-sender pattern |
| `ReentrancyAttacker`, `RebateDrainer`, `SplitWithdrawer`, `SybilSplitter`, `PriceManipulationAttacker` | one attack each |

## Extensions

### `BreachZeroProxyFirewall`: retrofit an already deployed proxy

For a contract behind an ERC-1967 proxy that was deployed without the guard. The owner upgrades the
proxy to the firewall and initialises it in the same transaction
(`upgradeToAndCall(firewall, firewallInitialize(logic, asset, roles, config, configDelay, policies))`).
The proxy now points at the firewall, the firewall forwards to the untouched logic contract, and
the vault's own storage does not move.

- A policy per selector says whether a function is guarded or privileged and in which scope. Only
  selectors with a policy are checked.
- An optional `IFirewallInvariantModule` supplies the post-conditions (`snapshot`, `check`).
- The whole guard surface is served at the proxy address; attestations name the proxy as target.

What the retrofit does **not** give, compared with a contract that inherits the guard:

- no hold path (a generic forwarder cannot debit and later pay a user of someone else's logic), so
  `holdThreshold` must be "off" and an exit at or above T1 has no route while no attestation can be
  had, other than splitting it;
- governance can replace the logic (`firewallSetLogic`) or uninstall the firewall
  (`firewallUninstall`) in one transaction with no delay: after the retrofit the guard's governance
  role **is** the proxy's upgrade power;
- a logic contract that uses ERC-2771 behind the retrofit is not supported.

### `AttestationLookup`: EIP-3668

`lookup(guard, account, data, value)` always reverts with `OffchainLookup`. A client that speaks
CCIP Read fetches the attestation from the gateway and calls `lookupCallback`, which verifies it and
returns the calldata of `guard.attestedCall(...)`, ready to send. One `eth_call`, no SDK.

### `CREVerdictReceiver`: verdicts as reports

Becomes the guard's `verdictSigner`. It accepts a report only from one forwarder and one workflow
identity, checks the chain id, an expiry and the hold digest, and then calls `approveHold` or
`cancelHold`. With it, no single key can sign a verdict. In this repository it has only ever run
against `MockKeystoneForwarder`, a test helper that checks no signature.

### `AuditRegistry`: ERC-7512 style audit records

A signed summary of an audit run, registered on-chain together with the hash of the guard spec and
the hash of the guard's configuration and roles. `guardConfigMatches(deployment)` says whether the
configuration that is live is still the one the record was written for. It says nothing about the
contract's code.

## Size and gas

Runtime size (bytes, full build): `GuardedVault` 20,638 (`OpenVault` 1,429), `GuardedLender`
22,324, `BreachZeroProxyFirewall` 23,523. The EIP-170 limit is 24,576, so the retrofit has about
1 KB of headroom and a host with a large body of its own may not fit.

Whole-transaction gas on the vault twins (`test/firewall/Gas.t.sol`, single transactions, not a
benchmark):

| Call | Open | Guarded | Overhead |
|---|---|---|---|
| deposit, returning member | 33,064 | 55,394 | +22,330 |
| deposit, new member | 50,164 | 89,594 | +39,430 |
| withdraw 1 ETH, steady state | 54,048 | 78,459 | +24,411 |
| withdraw 1 ETH of the member's own deposit of this window | 54,048 | 74,093 | +20,045 |
| withdraw 1 ETH, first outflow ever | 54,048 | 127,977 | +73,929 |
| attested withdraw 6 ETH | 54,048 | 122,652 | +68,604 |
| `requestWithdraw` 30 ETH | n/a | 141,797 | |
| `finalizeHold` 30 ETH | n/a | 71,934 | |

## The review, and what changed because of it

After the guard was written an independent adversarial review was run against it: a separate
reviewer with the code and no access to the author's reasoning, asked to break it and to prove
every claim with a Foundry test. It is not an external audit. It produced 44 passing
proofs-of-concept against version 1. The guard in this repository is version 2, the response to
that review:

| Finding | What was wrong | What version 2 does |
|---|---|---|
| H1 | On an ERC-2771 host, `attestedCall` let a caller choose the sender | `_guardActor` and `_guardContextSuffixLength` hooks; `attestedCall` forwards the real suffix. A host that forgets them is still exposed, and the NatSpec says so |
| M1 | The verdict signer could keep an account waiting for ever: the "next hold is forced" memory expired | The entitlement is a flag with no clock. The bound above is real |
| M2, L2 | Cap bases counted pending holds and same-transaction deposits | One base per window, frozen at opening, holds excluded |
| M3 | Anyone could use up the shared block and window budget by wash trading | Per-account netting |
| M4 | A router's users shared one round trip ban (1 wei per block blocked everyone) and one attestation | The ban arms at T1 of inflow; the router binds the user into the call data |
| L3 | A hold that could not be paid had no exit | `cancelOwnHold` |
| L4 | Validation and timelock gaps | Delay bounds, non-zero thresholds and floor, 14-day expiry of a scheduled change |
| L5 | A verdict named a hold only by id | `holdDigest` on both verdict calls |
| I1, I2, I4 | Token host counted `msg.value`; `capUsage` under-reported; debt-free collateral was behind the oracle | Fixed |

Of the reviewer's 44 tests, 25 now fail (the attack is dead) and 19 still pass: 10 that assert the
guard held, 1 control, 5 that document a limit kept by decision, 2 whose fix is an exit the test
never tries (`cancelOwnHold`), and 1 open item (below). Each finding has regression tests in
`test/firewall/Guard.review.*.t.sol`.

## Known limits

Stated in the contract's own notes; repeated here so nobody has to find them the hard way.

- **Fixed windows.** The end of one window and the start of the next can together let up to two
  windows' worth out in a short time.
- **Parked capital raises the caps.** Whatever sits in the contract when a window opens is in its
  base. `capCeiling` is the bound on that: set it in production.
- **First window after deployment.** It opens on whatever the contract holds at its first guarded
  call, usually nothing, so until it ends every cap is the floor.
- **Thresholds are per transaction.** Across transactions only the block and window caps bind.
- **A bundle shares the thresholds.** Unrelated accounts whose calls share one transaction share
  one outflow accumulator. That is the price of counting a split exit as one.
- **Capital griefing.** An actor that really takes cap-sized liquidity out each window keeps the
  direct path at its cap for everyone. The hold path stays open; a function with no hold path (the
  demo lender's `borrow`) is unavailable until the window ends.
- **Net measurement.** A token that a guarded call's body pulls in and pays out again in the same
  call cancels out before the guard looks. This is the review's one open item
  (`test_TokenHost_PulledInflowHidesAPayoutOfTheSameCall`).
- **A router is one account** to the guard: its users share one inflow credit and one round trip
  ban.
- **The retrofit's policy timelock never expires**, and its governance is the upgrade power (see
  above).
- **A firewall cannot make a failing call succeed.** A denial-of-service bug is outside what any
  of the five layers can cover.

## Tests

```bash
cd contracts
FOUNDRY_PROFILE=firewall forge test     # 409 tests: the guard, the demo scenarios, the extensions
forge test                              # 137 tests (4 skipped): the rest of the project, unaffected
```

The firewall suite runs in Foundry's isolate mode (`[profile.firewall]` in `foundry.toml`) because
transient storage only resets between real transactions. It includes fuzz tests of the cap and
netting arithmetic against a model, an invariant test of the vault, a storage layout test, a
selector-list test for the retrofit. The suite was also checked by mutation: 88 one-line changes
to the guard, one at a time. Two survived the first pass; tests were added for both, and every
mutation is now caught.

`DemoCommunityVault`, the fixture of the audit marketplace, is not touched by any of this: its
runtime code hash is still `0x2ced47df…29c1`.
