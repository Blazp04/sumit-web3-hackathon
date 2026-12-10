# Contract firewall

A firewall for smart contracts that decides **before money moves**. It is built from the design in
`reports/Smart contract firewall feasibility.md`: five layers, each of which works when the ones
above it are switched off.

This page is the overview: what the firewall is, what a withdrawal goes through, how to run it and
see it work, what was measured and what it does not do. Two reference pages go deeper:

- [firewall-contracts.md](firewall-contracts.md): the guard contract, its configuration, the cap
  model, attestations, holds, the extensions, gas, the review and the known limits.
- [firewall-services.md](firewall-services.md): the screener, the verdict service, the guardian, the
  audit-to-guard pipeline, the HTTP API, the CLI and the environment.

Everything here runs on a local Anvil chain with purpose-built demonstration contracts. Nothing in
it talks to a public network, and no part of it says a contract is free of defects: it shows which
exploit attempts were turned into a named revert.

## The idea in one paragraph

Monitoring tells you about a drain after it happened. A pause button only helps if somebody presses
it in time, and it stops honest users too. The firewall puts the decision inside the protected
contract: every call that moves assets is measured by the contract itself, small ordinary traffic
passes untouched, a large call needs a short-lived signed permission that a screener gives after
simulating that exact call, and a very large exit waits in the contract for a while so that
somebody can look at it. Every BreachZero role can **block or delay**. None can move funds or
change who is paid, and none can freeze an exit for good.

## The five layers

| # | Layer | Where it runs | What it does | If it is offline |
|---|---|---|---|---|
| 1 | Audit to guard spec | the audit pipeline | Turns an audit run into the guard's configuration and invariants, and replays the audit's own exploit tests against the guarded contract | Nothing at runtime depends on it |
| 2 | On-chain guard | inside the protected contract | Reentrancy lock, outflow caps per transaction, block and window, same-block round trip ban, the protocol's own invariants | It cannot be offline: it is the contract |
| 3 | Attestation | screener (off-chain) signs, contract verifies | A call that moves the attestation threshold or more, and every administrative call, needs an EIP-712 attestation for that exact call | Fails closed. Small traffic and the hold path keep working |
| 4 | Hold and verdict | contract holds, verdict service rules | An exit at or above the hold threshold waits as a hold. A verdict approves it early or cancels it once. After the delay anyone can pay it out | The delay runs its course and anyone finalizes the hold |
| 5 | Monitor and scoped pause | guardian (off-chain) | Sees what one transaction cannot show (an attack contract deployed, a drain split over many withdrawals) and pauses one scope for a bounded time | No pauses. Layers 2 to 4 are unaffected |

## What a withdrawal goes through

With the demo configuration (attestation from 5 ETH, hold from 25 ETH, on a 200 ETH vault):

```
  alice: withdraw(1 ETH)        ─▶ guard measures 1 ETH out, under every limit        ─▶ paid
  whale: withdraw(6 ETH)        ─▶ reverts AttestationRequired
     whale asks the screener    ─▶ screener forks the chain, runs the call, signs
     whale: attestedCall(...)   ─▶ guard verifies the signature, runs the call        ─▶ paid
  whale: withdraw(30 ETH)       ─▶ reverts HoldRequired
     whale: requestWithdraw(30) ─▶ 30 ETH is debited and held inside the vault
     verdict service            ─▶ simulates the release, checks the request
        approve                 ─▶ finalizeHold                                       ─▶ paid
        cancel                  ─▶ credited back; the whale's next hold is forced:
                                   longer delay, and no verdict can cancel it         ─▶ paid after the delay
     nobody does anything       ─▶ after the delay anyone calls finalizeHold          ─▶ paid
  attacker: re-enters withdraw  ─▶ reverts GuardReentrancy                            ─▶ nothing leaves
  anyone: 6 ETH in and 1 ETH out in the same block ─▶ reverts SameBlockRoundTrip      ─▶ works one block later
  anyone, with valid attestations, again and again ─▶ reverts WindowOutflowCapExceeded
                                                      once half the vault has left in the hour; the hold path stays open
```

The contract never trusts an argument: it measures the inflow and the outflow of each call from its
own balance. The thresholds compare against everything the transaction has moved so far, so
splitting a large exit into many small calls, or across helper contracts, changes nothing.

## Who can do what

| Role | Can | Cannot |
|---|---|---|
| Attesters (the screener) | let one account make one exact call within about two minutes | move anything; an attestation is useless to anyone but that account, for that call |
| Verdict signer | approve a hold early; cancel a hold once | cancel the same account's next hold; redirect a payout; stop `finalizeHold` after the delay |
| Guardian | pause one scope for a bounded time | pause again before the cooldown has passed; pause for more than half of the time |
| Governance (the protocol's own) | change limits and roles through a timelock; switch the guard off through the same timelock | do any of that instantly |
| Anyone | finalize a hold after its delay; apply a scheduled configuration after its delay; stage an attestation | |
| The account itself | take its own pending hold back at any time | |

The worst case for an honest exit is bounded and tested: with the verdict signer and the guardian
both working against the account, it is paid after at most
`holdDelay + forcedHoldDelay + 3 * maxPauseDuration`, which is 10 hours with the demo numbers.

## Running it

Prerequisites: Foundry (`forge`, `anvil`), the Python environment (`uv pip install -e ".[dev]"`)
and the contracts built once:

```bash
cd contracts && forge build && cd ..
```

### 1. The drill: all five layers in one command

```bash
.venv/bin/breachzero firewall drill
```

Starts a throwaway chain, deploys an unprotected vault and lender and their guarded twins, and
plays every scenario against both: the exploits, ordinary traffic, attestations, holds and
verdicts, the monitor's pause. Each step states what should happen, sends real transactions and
passes only if the chain did that. Exit code 2 if any step did not. `-v` also prints the balance
changes of every transaction.

The drill has six acts and 40 steps:

| Act | Layer | What it shows |
|---|---|---|
| 1. The bug is still there, the guard stops it | 2 | Four exploits against the open twin and then the guarded twin: reentrancy drain, rebate drain, flash-loan price manipulation, a large withdrawal split into small calls |
| 2. Legitimate traffic is untouched | 2 | Deposits and withdrawals, directly and through a router, with no signature and no service involved |
| 3. Large and privileged calls need an attestation | 3 | A 6 ETH withdrawal with and without an attestation, the attack contract asking for one, a stranger and then the owner changing the fee recipient |
| 4. Too large to leave at once: hold and verdict | 4 | A 30 ETH exit held and approved; BreachZero offline and a third party finalizing after the delay; a suspicious hold cancelled, the next one forced and still paid; an account taking its own hold back; a verdict with another hold's digest refused |
| 5. What one transaction cannot show | 5 | An attack contract deployed, a drain split over three withdrawals, the pause of one scope, its end, and a second pause refused |
| 6. Speed limits that need nobody | 2 | With every service off and a valid attestation on every call, withdrawals stop at the window cap; money in and out in the same block is refused from 5 ETH of inflow, and passes below it |

### 2. The later-phase pieces

```bash
.venv/bin/breachzero firewall extras
```

EIP-3668 lookup, the on-chain audit record, verdicts delivered as reports, the proxy retrofit, a
quorum of attester nodes, the history replay and the Phylax export, one act each. Its summary lists
what was a mock or a test helper.

### 3. In the web app

The drill needs no setup: start the API and the web app, open **Protection** in the sidebar and pick
**Run a drill → Firewall drill**. The page replays it step by step, with the open twin and the guarded twin side
by side.

For the guarded contracts (what the three services decided, each guard's caps in use, scopes and
pending holds, and the service switches) the app has to be attached to a chain:

```bash
.venv/bin/breachzero firewall dev-chain            # private chain on :8556, writes a manifest,
                                                   # prints the next command
BREACHZERO_FIREWALL_DEPLOYMENT=runs/firewall/dev/firewall-31337.json .venv/bin/breachzero serve
npm --prefix web run dev
```

Then use the CLI against the same chain while the page is open:

```bash
.venv/bin/breachzero firewall status
.venv/bin/breachzero firewall attest --guard GuardedVault --from <address> --data <calldata>
.venv/bin/breachzero firewall holds
```

Every audit run also gets a **Firewall guard** tab: the guard spec generated from that run, the
limits and how each was chosen, the invariants, and the replay of the run's exploit tests.

### 4. The tests

```bash
cd contracts && FOUNDRY_PROFILE=firewall forge test && cd ..     # the contracts
.venv/bin/pytest tests/test_firewall_*.py -q                     # the services, the drill, the API
```

## What was measured

Everything below was run on 2026-11-29 on one development machine. These are single runs on a
local chain with demonstration contracts: they show what happened in those runs, not what would
happen to a real protocol.

**The drill** (`breachzero firewall drill`): 40 of 40 steps behaved as stated.

| Exploit attempt | Open twin | Guarded twin | Stopped by | Layer |
|---|---|---|---|---|
| Reentrancy drain | lost 200 ETH | reverted, lost 0 | `GuardReentrancy` | 2 |
| Loyalty rebate drain | lost 20 ETH | reverted, lost 0 | `InvariantViolated(solvency)` | 2 |
| Flash-loan price manipulation | lost 48.865 ETH | reverted, lost 0 | `OracleDeviation` | 2 |
| Large withdrawal split into small calls | 12 ETH out with no check on the total (the sender's own deposit) | reverted | `AttestationRequired` | 3 |

- Legitimate calls on the guarded twin: 20 of 20 were mined.
- Screener: 5 requests, 2 approved, 3 declined, 208 to 277 ms per answer on a local fork.
- Window cap (act 6): the vault held 182.3 ETH when the window opened, so the cap was 91.15 ETH.
  Four attested withdrawals of 20 ETH were mined; the fifth reverted with
  `WindowOutflowCapExceeded(attempted = 100 ETH, cap = 91.15 ETH)`. A hold for the same amount was
  still accepted.
- Same block (act 6): 6 ETH in and 1 ETH out in one block reverted with `SameBlockRoundTrip` and was
  mined one block later; 1 ETH in and 1 ETH out in one block was mined.
- Holds: seven were opened. One approved and paid, one paid after its delay by a third party with
  BreachZero offline, one cancelled and credited back, the forced one after it paid after the
  longer delay, two taken back by their own account, one approved after a verdict carrying another
  hold's digest was refused.

**The later-phase pieces** (`breachzero firewall extras`): 24 of 24 steps. The history replay in
that run: 2 of 14 transactions that had succeeded on the open vault were blocked on the guarded
twin (a reentrancy drain and a same-block round trip), 1 needed an attestation, 1 needed a hold.
That history is a handful of transactions the run sent itself, so the number is not a
false-positive rate for real traffic.

**Audit to guard spec**, on the `CommunityVault` sample in scripted mode: "3 of 4 exploit tests are
blocked by the on-chain guard alone; 5 of 5 intended-behaviour tests still pass." Blocked by
`InvariantViolated(admin.feeRecipient)`, `InvariantViolated(admin.owner)` and `GuardReentrancy`. The
fourth finding is a denial of service, which no layer can cover. Calibration needed one relaxation
(the cap floor, from 1 wei to 1 ETH).

**Tests**

| Suite | Result |
|---|---|
| `FOUNDRY_PROFILE=firewall forge test` | 409 passed |
| `forge test` (the rest of the project) | 137 passed, 4 skipped |
| `.venv/bin/pytest -q` (whole Python suite) | 386 passed, 6 skipped |
| `npx tsc --noEmit` in `web/` | no errors |

**In the browser** (the web app on a spare port against a private chain): the Firewall page and its
live panel, a drill started from the page and followed to its results (40 of 40), an attested
6 ETH withdrawal and a 30 ETH hold approved and paid by the running services, and the Firewall
guard tab of a fresh scripted audit.

## What it does not do

The honest list. The contract-level limits are in
[firewall-contracts.md](firewall-contracts.md#known-limits).

- **It is a demonstration on a local chain.** Demo contracts, development keys, one machine. No
  external audit of the guard has been done; the adversarial review described in the contracts page
  was internal.
- **A firewall blocks or delays. It cannot make a failing call succeed**, so a denial-of-service
  bug is outside what it covers.
- **The screener simulates the guarded call, not the transaction around it.** A contract account
  can do other things before it uses an attestation. That is why the on-chain checks all run again
  at execution, and why a newly deployed contract moving a large amount is sent to the hold path.
- **The screener's HTTP endpoint has no authentication of its own**, only a rate limit.
- **Off the local sandbox the verdict service and the guardian only propose.** They print the exact
  call for the protocol's own operators to sign. That is the project's guardrail, not a missing
  feature, but it means nothing here has run against a public chain.
- **Mocks.** The Chainlink forwarder is a test helper that checks no signature. The EIP-3668
  gateway has only been reached on loopback over plain http. The Phylax export was not compiled
  against Phylax's library. The quorum nodes share one process.
- **The proxy retrofit is weaker than inheriting the guard**: no hold path, and the guard's
  governance role is the proxy's upgrade power, with no delay.
- **Cost.** The guard adds about 19 KB of runtime code and gas to every guarded call (about 24k
  for an ordinary withdrawal, about 69k for an attested one). The numbers are in the contracts
  page.
