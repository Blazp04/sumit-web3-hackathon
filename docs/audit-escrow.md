# AuditEscrow

`contracts/src/AuditEscrow.sol`. One contract holds any number of requests; each request has its
own terms, its own pool and its own accounting.

## Roles

| Role | Who | Can |
|---|---|---|
| Requester | any account | open a request, name the matching sponsor |
| Donor / sponsor | any account | contribute; the designated sponsor opens the matching pool |
| Operator | immutable `OPERATOR` (BreachZero backend key) | attest the controller, name the matching sponsor, start the audit, commit the report, publish the report location, settle early (one challenge window after disclosure) |
| Controller | set per request by the operator | register the pact, acknowledge delivery |
| Arbiter | immutable `ARBITER` | reject a finding or lower its tier during the challenge window |
| Treasury | immutable `TREASURY` | receives base fees |
| Claimant | fixed per request at `startAudit` | receives rewards |
| Anyone | | fail an expired request, release the base fee after the ack window, submit a proven finding, finalize, reveal the report, settle after the lock deadline, trigger any payout |

The operator never holds funds and cannot redirect them.

## Lifecycle

```
            donate / sponsor            startAudit            commitReport
   Open ───────────────────▶ Funded ───────────────▶ Auditing ───────────▶ Delivered
    │  goal reached            │                         │                     │
    │                          │ not started in          │ nothing delivered   │ acknowledge, or
    │ deadline passed          │ startWindow             │ by lockDeadline     │ ackWindow lapsed
    ▼                          ▼                         ▼                     ▼
  Failed ◀──────────────────────────────────────────────────            Acknowledged
  (full refunds)                                                              │
                                                    submitFinding or          │ disclosureAt reached
                                                    revealReport              ▼
                                                                          Disclosed
                                                                              │ settle
                                                                              ▼
                                                                           Settled
                                                              (rewards, leftover refunds)
```

| Phase | Entered by | Leaves by |
|---|---|---|
| `Open` | `createRequest` | goal reached, or `markFailed` after `fundingDeadline` |
| `Funded` | the contribution that reaches the goal | `startAudit`, or `markFailed` after `fundingDeadline + startWindow` |
| `Auditing` | `startAudit` (operator) | `commitReport`, or `settle` at `lockDeadline` (fails the request) |
| `Delivered` | `commitReport` (operator) | `acknowledge` (controller), or on its own once `ackDeadline` has passed |
| `Acknowledged` | see above; sets `disclosureAt` | first `submitFinding` or `revealReport` at or after `disclosureAt`, or `settle` |
| `Disclosed` | see above | `settle` |
| `Settled` | `settle` | terminal |
| `Failed` | `markFailed`, or `settle` with nothing delivered | terminal |

Phases only move forward (checked by the invariant suite).

## Terms

Passed to `createRequest` and never changed afterwards. There is no function that writes to them.

| Field | Meaning | Demo value |
|---|---|---|
| `repoCommit` | commit under audit | |
| `target`, `targetChainId` | audited contract and its chain | demo vault, 31337 |
| `token` | `address(0)` for the native token, otherwise an ERC-20 | mUSDC |
| `goal` | funding goal | 1,000 mUSDC |
| `minDonation` | smallest accepted contribution | 1 mUSDC |
| `fundingDeadline` | last moment to contribute | +7 days |
| `lockDeadline` | from here anyone can settle | funding + 84 days |
| `startWindow` | time after `fundingDeadline` to start the audit | 14 days |
| `ackWindow` | time for the controller to acknowledge | 7 days |
| `disclosureDelay` | embargo after acknowledgement | 30 days |
| `challengeWindow` | arbiter's window per finding | 3 days |
| `baseFeeBps` | base fee, in bps of the **collected** amount | 3000 |
| `tierBps[5]` | reward per tier in bps of the **goal**: informational, low, medium, high, critical | 0, 100, 500, 1500, 4000 |
| `leftover` | `RefundProRata` (0) or `FixBounty` (1) | pro rata |

Checks at creation: goal and minimum donation non-zero, minimum not above the goal, goal at most
`type(uint120).max` (so no sum of rewards can overflow), fee and tiers at most 100%, tiers
non-decreasing, deadline in the future, windows non-zero, an ERC-20 `token` has code,
`lockDeadline >= fundingDeadline + startWindow + ackWindow + disclosureDelay + challengeWindow` so
the normal path fits before the lock, and `lockDeadline` at most 730 days away
(`MAX_REQUEST_DURATION`) so funds are never locked for an unbounded time.

## Controller and pact

1. `setController(id, controller)`: operator only, while `Open` or `Funded`. It is the on-chain
   record of an off-chain check (repository file, owner signature). It is frozen once the pact is
   registered, and it rejects an address that already received matching in this request.
2. `registerPact(id, setupHash, targetCodeHash, InvariantSpec[] specs)`: controller only, once.
   The escrow stores one tier byte per invariant and computes
   `invariantsHash = keccak256(abi.encode(1, specs))` itself. A proof that carries this hash is
   therefore bound to exactly the registered selectors **and** tiers. If the request's `target`
   is a contract on this chain, `targetCodeHash` must equal its code hash (`TargetCodeMismatch`);
   a target on another chain, or one that is not deployed yet, cannot be checked on-chain.

`startAudit` requires both. Severity is fixed here, before any audit work exists.

## Funding

| Function | Notes |
|---|---|
| `donate(id, amount)` | For a native request send `amount` as value. Matched if a pool is open. |
| `sponsor(id, amount)` | Fixed contribution. Counts toward the goal, never matched. |
| `designateSponsor(id, sponsor)` | Requester or operator names the one account that may open matching. Fixed once the pool is open. |
| `openMatching(id, amount, perAddressCap)` | Designated sponsor only. Opens the pool (at least one minimum donation) or tops it up. The cap can be raised, never lowered. |
| `withdrawUnusedMatch(id)` | After funding closed (or failed): returns the unused pool to the sponsor. Anyone may call. |
| `fundingProgress(id)` | `(collected, goal, bps)` |

Matching is 1:1: `matched = min(donation, cap - alreadyMatchedForDonor, pool)`. The requester,
the controller and the sponsor itself are never matched. Only the designated sponsor can open the
pool, so nobody can occupy the single sponsor slot with a dust pool, and a top-up cannot cut the
cap donors were promised. Matched money counts as the sponsor's
contribution for refunds. ERC-20 amounts are credited by balance difference, so a token that
takes a transfer fee cannot inflate the books.

Funding closes the moment `collected >= goal`. The last contribution is accepted in full, so
`collected` can exceed the goal; the base fee follows `collected`, the tiers follow `goal`.

## Money

```
collected = donations + fixed sponsorship + matched amounts
baseFee   = collected * baseFeeBps / 10000          claimable once acknowledged
bonusPool = collected - baseFee
nominal_i = goal * tierBps[tier_i] / 10000          per finalized finding
budget    = min(sum(nominal), bonusPool)
reward_i  = nominal_i * budget / sum(nominal)       equals nominal_i unless the pool is short
leftover  = bonusPool - budget
refund_a  = leftover * contributed_a / collected    RefundProRata
```

Demo request 1: collected 1,000, base fee 300, pool 700; one critical (400) and one high (150)
finding; budget 550, leftover 150; refunds 52.50 (donor A, contributed 350), 30.00 (donor B, 200)
and 67.50 (sponsor, 450).

Properties, each covered by tests:

- rewards never exceed the bonus pool; when they would, every reward is scaled by the same factor;
- one reward per invariant per request, and one reward per scenario: a scenario commitment can be
  used once across the whole contract. A scenario that breaks several invariants is one root
  cause, so it is paid once, for the invariant it is submitted against first (submit the highest
  tier). Committing the same salted scenario against two invariants wastes the second leaf;
- every payment goes through `_payOut`, which reverts if a request would pay out more than it
  collected;
- rounding loses at most one base unit per contributor or finding; that dust stays in the
  contract;
- a failed request refunds every contributor in full and never pays a base fee.

## Delivery, acknowledgement, disclosure

`commitReport(id, reportCommitment, findingsRoot, runHash)` publishes three hashes and nothing
else:

- `reportCommitment = keccak256(abi.encode(summaryHash, technicalHash, salt))`. Two parts, so the
  summary can be revealed without the technical write-up.
- `findingsRoot`: root of a Merkle tree whose leaves are
  `keccak256(bytes.concat(keccak256(abi.encode(exploitCommitment, invariantId))))`. Off-chain the
  tree is always padded with random leaves to 32 (`bzprove findings-tree`), so a clean audit and
  one with ten findings publish the same shape.
- `runHash`: hash of the run record (pipeline version, model).

A report that could not be acknowledged, embargoed and challenged before `lockDeadline` is
refused (`DeliveryTooLate`).

`acknowledge(id)` (controller) starts the embargo: `disclosureAt = ackTime + disclosureDelay`,
where `ackTime` is now or `ackDeadline`, whichever is earlier. A late acknowledgement therefore
cannot push the disclosure date into the window reserved for submitting and challenging findings.

If the controller stays silent, nothing has to be done: once `ackDeadline` has passed the report
counts as acknowledged at the deadline. `submitFinding`, `revealReport`, `settle` and
`releaseBaseFee` all apply that lapse themselves before doing anything else.

`releaseBaseFee(id)` pays the treasury once, any time from acknowledgement on, including after
settlement. It is the only place the treasury is paid. No other function waits for it, so a
treasury that cannot receive the payment delays its own fee and nothing else.

Before `disclosureAt` the chain holds no finding, no count and no severity. `submitFinding` and
`revealReport` revert until then, and the operator cannot settle until one challenge window after
it, so a clean request and a request with findings look identical during the embargo.

## Submitting a finding

```solidity
function submitFinding(
    uint256 requestId,
    bytes calldata publicValues,   // abi.encode(ProofTypes.PublicValues), 288 bytes
    bytes calldata proof,          // SP1 Groth16 proof (or a mock seal on the mock escrow)
    bytes32[] calldata merkleProof
) external;
```

In order:

| # | Check | Error |
|---|---|---|
| | phase is `Acknowledged` or `Disclosed` | `WrongPhase` |
| 10 | `block.timestamp >= disclosureAt` and `< lockDeadline` | `DisclosureNotReached`, `SubmissionsClosed` |
| 1 | public values are exactly 288 bytes and canonically encoded | `InvalidPublicValuesLength`, ABI revert |
| 2 | `chainId == block.chainid` | `WrongChain` |
| 3 | `escrow == address(this)` | `WrongEscrow` |
| 4 | `requestId` matches | `WrongRequest` |
| 5 | `targetCodeHash` equals the pact's | `WrongTargetCodeHash` |
| 6 | `setupHash`, `invariantsHash` equal the pact's; `invariantId` is registered | `WrongSetupHash`, `WrongInvariantsHash`, `UnknownInvariant` |
| 7 | `claimant` equals the request's claimant | `WrongClaimant` |
| 8 | `VERIFIER.verifyProof(PROGRAM_VKEY, publicValues, proof)` | verifier's revert |
| 9 | the leaf `(exploitCommitment, invariantId)` is in `findingsRoot` | `NotInFindingsTree` |
| 11 | commitment not used before; invariant not claimed before | `CommitmentAlreadyUsed`, `InvariantAlreadyClaimed` |
| 12 | tier read from the pact's tier byte for `invariantId` | |
| 13 | finding stored as `Pending` with `challengeEnd = now + challengeWindow` | |

The sender is irrelevant: there is no recipient parameter, and the stored claimant is the one
inside the verified public values. Relaying somebody else's proof pays the original claimant.

## Challenge, finalization, registry

- `adjudicate(id, key, newTier, reject)`: arbiter, only until `challengeEnd`. Rejects a finding
  (for example the same root cause proven against two invariants) or lowers its tier. Never raises.
- `finalizeFinding(id, key)`: anyone, after `challengeEnd`. Fixes `nominal`.
- `revealReport(id, summaryHash, technicalHash, salt)`: anyone with the preimage, once, after
  `disclosureAt`. The reveal carries no location: the report is identified by `summaryHash`, so
  whoever sends the transaction first cannot attach a link of their choosing.
- `publishReportURI(id, uri)`: operator only, after the reveal. A hint for where to fetch the
  report; readers check the content against `summaryHash`.
- Registry views: `findingsOfRequest(id)`, `findingsOf(target)`, `getFinding(id, key)`,
  `findingCount(id)`. They can only return submitted findings, which exist only after disclosure.

`key` is the finding's `exploitCommitment`.

## Settlement and payouts

`settle(id)`:

- anyone, once `block.timestamp >= lockDeadline`;
- the operator earlier, but only from `disclosureAt + challengeWindow`, so a finding always has a
  full window to be submitted before a settlement can close the request;
- reverts while any finding is still `Pending` (after the lock no new finding can be submitted,
  and anyone can finalize, so this always clears);
- if nothing was ever delivered, the request becomes `Failed` instead and everybody is refunded;
- moves no money. Every payout, the base fee included, is pulled separately.

All payouts are pulled, one account per call, by anyone on the account's behalf:

| Function | Pays |
|---|---|
| `releaseBaseFee(id)` | the treasury |
| `withdrawReward(id, key)` | the finding's claimant |
| `claimRefund(id, account)` | `account`: full contribution if `Failed`, pro-rata leftover if `Settled` |
| `claimLeftover(id)` | the controller, under the `FixBounty` policy |
| `withdrawUnusedMatch(id)` | the matching sponsor |

Every function that transfers funds is `nonReentrant`; ERC-20 transfers use `SafeERC20`; there is
no loop over contributors in any state-changing function.

## Without the backend

After `commitReport`, nothing needs the operator, the controller or the treasury: the ack window
lapses on its own without a transaction, findings can be submitted and finalized by anyone, the
report can be revealed by anyone holding it, and settlement opens to everyone at `lockDeadline`.
A recipient that cannot be paid (treasury, claimant, sponsor, controller, a contributor) blocks
only its own payout. Before delivery, a silent operator means
`markFailed` (never started) or `settle` at the lock (never delivered), and full refunds.

## Known limits

- One matching sponsor per request (named by the requester or the operator), and the per-address
  cap does not stop one person using many addresses.
- The operator is trusted for what it attests off-chain: who the controller is, and, when the
  target is not a contract on this chain, that the pact's setup and bytecode are the project's.
  The controller can register the pact after donations have arrived; donors see the terms and the
  tier percentages up front, not the invariant list.
- The operator can settle one challenge window after the disclosure date. A finding it did not
  submit by then is not paid; that only affects its own reward.
- The mock-verifier check in the constructor is a heuristic: it catches `LocalMockVerifier` and
  mocks that accept an empty proof, not an arbitrary always-true contract. The verifier address
  of a deployment has to be checked like any other constructor argument.
- No dispute path for the delivery itself: the controller can stay silent but cannot block the
  base fee. Findings can be challenged, the report cannot.
- Operator, treasury and arbiter are fixed per deployment; rotating a key means a new escrow.
- The arbiter is a single address here (a multisig in practice).
- Rejecting a finding does not free its invariant slot for another finding.
