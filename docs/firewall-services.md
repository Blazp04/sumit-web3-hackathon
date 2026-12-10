# Contract firewall: the off-chain services, the API and the CLI

Python package `src/breachzero/firewall/`, routes in `src/breachzero/server/firewall.py`, commands
under `breachzero firewall`. Read [firewall.md](firewall.md) first for the overall picture and
[firewall-contracts.md](firewall-contracts.md) for what the contract enforces.

## The one rule about keys

The project's guardrail (`breachzero/policy.py`) says a state-changing action on a chain that is
not the local sandbox needs an authorization file and a confirmation typed by a person. The
firewall services respect it:

| | Local sandbox (loopback, chain 31337) | Any other chain |
|---|---|---|
| Screener | signs attestations with the development key | signs with `BREACHZERO_FIREWALL_ATTESTER_KEY` (a signature is not a transaction) |
| Verdict service | sends `approveHold` / `cancelHold` / `finalizeHold` itself | **proposes only**: the decision carries the exact call, nothing is sent |
| Guardian | sends `guardianPause` itself | **proposes only** |

Development keys are the indices of Anvil's public mnemonic (`firewall/keys.py`): governance 0,
attester 1, verdict signer 2, guardian 3, alice 4, bob 5, whale 6, attacker 7, router operator 8,
spare 9. They are never used off the sandbox.

Chain time, not wall-clock time, is what deadlines and delays are compared against.

## Module map

| Module | What it does |
|---|---|
| `abi.py` | reads `contracts/out`; `decode_error` turns revert data into `{name, signature, args}` |
| `keys.py` | development roles on the sandbox, environment keys elsewhere |
| `deploy.py` | deploys and seeds the demo set; `FirewallDeployment` manifest; `DEMO_CONFIG` |
| `fork.py` | `Fork`: a throwaway Anvil fork to run one transaction on, with the monitor's detectors |
| `attestation.py` | the EIP-712 attestation: build, sign, combine signatures, encode `attestedCall` |
| `screener.py` | layer 3 |
| `verdicts.py` | layer 4 |
| `guardian.py` | layer 5 |
| `spec.py`, `instrument.py`, `generate.py` | layer 1: guard spec, generated guarded contract, exploit replay |
| `drill.py` | the scripted demonstration of all five layers |
| `history.py` | replay a contract's real history against its guarded twin |
| `quorum.py` | attestations co-signed by independent nodes |
| `ccip.py` | EIP-3668 gateway and client |
| `cre.py` | verdicts delivered as CRE reports |
| `audit_record.py` | ERC-7512 style audit records |
| `retrofit.py` | the proxy retrofit, driven from Python |
| `export_phylax.py` | guard spec invariants as Phylax Credible Layer assertions |
| `extras.py` | the scripted demonstration of the later-phase pieces |

## Layer 1: from an audit to a guard spec

Every audit run (`breachzero audit`, all three modes) ends with a `guard` phase. It runs without a
model and without a chain.

1. **The spec.** Functions are classified from the compiler's AST (does it send value, take value,
   check the caller, write a role or a configuration variable). Candidate invariants come from two
   fixed heuristics, from the category of each confirmed finding and from rules the audit agent
   proposed through its `propose_guard_rule` tool. Limits start strict and are calibrated against
   the intended-behaviour tests, the only transaction history that exists before deployment. A
   candidate is kept only if those tests still pass with it compiled in.
2. **The generated contract.** `Guarded<Name>.sol`: the original source with the guard inherited
   and the modifiers placed. It is a proposal to read, never deployed by the tool.
3. **The replay.** The original, still-vulnerable source is instrumented with the guard and the
   audit's own exploit tests are run against it, next to a control run of the unguarded original.
   The replay measures the **on-chain layer alone** (attestation and hold thresholds off), because
   that is what still protects users when BreachZero is offline. The numbers are reported as
   measured.

What the replay can and cannot say about the caps: a test usually opens the guard's first outflow
window on an empty contract, so inside a test every cap is the floor, not a percentage. The floor
starts at 1 wei and is raised only as far as an intended-behaviour test needs (the largest amount
an account takes out beyond what it put in during the window). A blocked exploit whose error is a
cap error says whether the cap in force was the floor or a percentage. With the thresholds off the
same-block round trip ban cannot arm, so it takes no part in the replay and the spec says so.
A contract that reads its sender from the end of the call data (ERC-2771) is refused: a generated
twin without the sender hooks would let a forwarded caller act as anyone.

Output per run: `runs/<id>/guard/guard-spec.json`, `guard/Guarded<Name>.sol`, `guard/replay.json`,
and `report.guard` in the run's `report.json` (so `GET /api/runs/{id}` returns it). `guard.status`
is `generated`, `refused` or `failed`. The web app shows it in the run's "Firewall guard" tab.

This is not a general invariant miner, and the spec says so in its own notes.

## Layer 3: the screener

`Screener.screen(guard, sender, data, value=0)` answers one question: may this account make this
exact call?

1. Rate limit (30 requests a minute per account; five declines in a row start a 60 s cool-down).
2. Sign an attestation for the call (valid for 120 s and 20 blocks). It is signed before the
   decision because the simulation needs a valid one; it is only ever returned with an approval.
3. Fork the chain (`Fork`, about 0.1 s), run the call from the real sender with the attestation
   staged, read the receipt, the call trace and the revert reason, and run the monitor's detectors
   over that block.
4. Decide.

It judges the outcome of the call, never the identity of the caller. There is no address list. The
one place an address matters is a privileged function, which only the contract's own admins may get
an attestation for.

Blocking reason codes: `simulation_reverted`, `hold_required` (route `hold`),
`privileged_untrusted_caller`, `reentrancy_pattern`, `correlated_sequence`, `privileged_call`,
`state_change`, `attack_contract_deployed`, `fresh_contract_caller` (route `hold`), `call_rejected`,
and the service's own limits `rate_limited`, `quorum_unavailable`, `simulation_unavailable`.
Notes that never decline: `flash_loan_observed`, `outflow_observed`, `attestation_not_required`.

The decision JSON: `{id, t, guard, guard_name, account, selector, function, decision, route,
reasons: [{code, detail, detector, severity}], attestation, signatures, attested_calldata,
simulation: {ok, revert, gas_used, outflow_wei, block, alerts}, latency_ms}`. Send
`attested_calldata` to the guard from `account` with the attestation's `value`.

It fails closed: if it cannot simulate, it declines. Small traffic needs no attestation and the
hold path needs no screener, so the protected contract keeps working while this service is off.

A call through `DemoRouter` is asked with `sender` = the router and
`data = router.withdrawCallData(user, amount)` (the call followed by the user's address as one
word; `attestation.routed_call_data` builds it, and the API and the CLI take a `user` for it), so
the attestation is for that user only. The router then calls `withdrawAttested(amount, attestation,
signatures)`. The screener cannot tell that a bare `withdraw(amount)` asked for in the router's name
matches no call the router will ever make: it would approve it, and the attestation would simply
never be usable.

## Layer 4: the verdict service

`VerdictService.poll()` reads `HoldRequested` events and rules on each new hold once:

1. Run the detectors over the transaction that opened the hold.
2. Simulate `finalizeHold(id)` on a fork moved to the hold's release time.
3. Decide (`verdicts.decide`, a pure function):
   - **cancel** when the release would break one of the contract's invariants, or a blocking alert
     was raised for the request (some only above the large-amount line, by default the guard's own
     hold threshold);
   - **leave** when the hold is forced, its delay has already passed, its scope is paused, or it
     could not be inspected or simulated;
   - **approve** otherwise: the simulated release succeeds and nothing blocking was found.
4. Act: `approveHold(id, digest)` followed by the permissionless `finalizeHold(id)`, or
   `cancelHold(id, reason, digest)`. The digest is of the hold as it was judged, so a verdict
   cannot land on another hold that took the same id. When the guard answers `HoldMismatch` the
   verdict is recorded with the reason `hold_mismatch` and not executed, and the service judges
   the hold that is under the id now. Every verdict carries `hold_digest`.

`finalize_due()` pays every hold whose delay has passed. Anyone can do that on-chain, so it is a
convenience, not a power: it also works while the service is switched off.

## Layer 5: the guardian

`Guardian.poll()` runs the monitor over new blocks and turns alerts into a pause of **one scope**
for `min(maxPauseDuration, 15 minutes)`.

A pause is a power strangers can try to borrow, so the policy pauses only on signals that are hard
to fake cheaply or that confirm one another: a successful reentrancy with value out, a correlated
sequence, an attack contract with a flash-loan callback, any high alert naming a watched address,
and an outflow burst that is a real accumulation. A medium-severity deployment or a reverted attack
only puts the party on a watch list. When it cannot pause (already paused, cooling down, not on the
sandbox) the decision says so and nothing is sent.

Two detectors were added to the monitor for this (`monitor/detectors.py`):
`attack_contract_deployed` and `outflow_burst`.

## Later-phase pieces

Each of these is shown once by `breachzero firewall extras`, on its own throwaway chain, and the
summary of that run lists what was a mock.

| Piece | Module | What is real, what is not |
|---|---|---|
| Attestation through one `eth_call` (EIP-3668) | `ccip.py`, `AttestationLookup` | The gateway is a real HTTP server asking the same screener. Only tried on loopback over plain http; web3.py's own client refuses a loopback gateway, so its host check is lifted for that one call on the sandbox. No browser wallet was used |
| Audit record (ERC-7512 style) | `audit_record.py`, `AuditRegistry` | Real signature and registry. The record covers the guard configuration, not the contract's code |
| Verdicts as CRE reports | `cre.py`, `CREVerdictReceiver` | The receiver is real. The forwarder is `MockKeystoneForwarder`, a test helper that checks no signature: nothing here has met a Chainlink forwarder, DON or workflow. The verdict service runs in its propose-only mode and a runner delivers each decision as a report, so the service's own log says "proposed" and the delivery is recorded by the runner |
| Proxy retrofit | `retrofit.py`, `BreachZeroProxyFirewall` | Real OpenZeppelin ERC-1967 proxy; the vault behind it is a test helper with deliberate defects |
| Quorum of attester nodes | `quorum.py` | Each node holds one key and runs its own simulation; the coordinator holds none. The nodes share one process and one RPC endpoint (no HTTP transport yet) |
| History replay | `history.py` | Replays real transactions of the open twin against the guarded twin on a private fork, in the same blocks and at the same times |
| Phylax export | `export_phylax.py` | A text export written against credible-std as read on 2026-11-29. Not compiled against the library, not run on Phylax's network. Invariants that depend on `msg.sender` are listed as not exported |

## HTTP API

All under `/api/firewall`. Amounts are wei as decimal strings. Errors are `{"detail": text}`.

| Route | What it returns |
|---|---|
| `GET status` | whether the artifacts are built, Anvil is installed, a deployment is attached; the five layers; drill availability |
| `POST drill` | starts a drill, returns `{id}`. 409 while one runs |
| `GET sessions`, `GET sessions/{id}`, `GET sessions/{id}/events`, `GET sessions/{id}/stream`, `POST sessions/{id}/stop` | drill sessions: list, result, recorded events, live server-sent events, stop |
| `GET live` | the attached deployment: block, chain time, every guard's config, caps in use, scopes and pauses, the services |
| `POST live/services` | switch the screener, the verdict service or the guardian on or off |
| `POST live/attach` | re-read the manifest and attach again |
| `POST attest` | body `{guard, from, data, value?, user?}` (`guard` is an address; `user` for a call through a router), returns the screener's decision. 503 with `route: "hold"` when the screener is off |
| `GET decisions`, `GET holds`, `GET pauses` | the services' logs and the pending holds |
| `GET guards/{address}` | one guard's state |
| `GET ccip/{sender}/{data}.json`, `POST ccip` | the EIP-3668 gateway. 403 for a decline (a client stops), 503 for "cannot decide now" (a client tries the next URL) |
| `POST replay-history` | replays the deployment's `OpenVault` history against `GuardedVault`. Sandbox only |
| `GET /api/runs/{id}/guard/phylax` | the run's guard spec exported as Phylax assertions |

Drill sessions need no configuration: every drill starts its own throwaway chain. The live routes
answer 503 "not attached" until `BREACHZERO_FIREWALL_DEPLOYMENT` names a manifest whose chain
answers. A manifest lying in the default location is deliberately not picked up: the verdict service
and the guardian send transactions on a sandbox chain, and no start of the app should begin signing
on a chain nobody named. A deployment whose guards do not report `guardVersion()` "2" is refused:
an older guard's configuration has the same number of words and would be read with its fields
shifted, without an error.

With `BREACHZERO_REQUIRE_AUTH`, `POST attest` and the `ccip` gateway stay open (a user's wallet has
to reach them); everything else needs an operator session. **The screener endpoint has no
authentication of its own.** Its protection is the rate limit and the fact that an attestation
moves nothing. Put it behind your own gateway before exposing it.

## CLI

```
breachzero firewall drill            six acts, all five layers, on a throwaway chain; exit 2 if a step misbehaved
breachzero firewall extras           the later-phase pieces on a throwaway chain
breachzero firewall dev-chain        a private chain on :8556 with the demo set deployed and seeded;
                                     writes a manifest and prints the command that starts the app on it
breachzero firewall status           manifest, chain, guards, signers, artifacts
breachzero firewall attest           ask the screener (--user for a routed call); sends nothing; exit 2 on a decline
breachzero firewall holds            pending holds (read-only)
breachzero firewall finalize         finalize holds whose delay has passed
breachzero firewall pause            pause one scope with the guardian key
breachzero firewall replay-history   the history replay, as a report
breachzero firewall export-phylax    RUN_ID_OR_DIR -> Phylax assertions
breachzero firewall audit-record     register | status
breachzero firewall ccip             deploy-lookup | read
breachzero firewall cre              setup | deliver   (MOCK forwarder)
```

Commands that send transactions do so only on the sandbox. Elsewhere they print the call.

## Environment

| Variable | Meaning |
|---|---|
| `BREACHZERO_FIREWALL_DEPLOYMENT` | manifest of the deployment the live services attach to |
| `BREACHZERO_FIREWALL_ATTESTER_KEY`, `_VERDICT_KEY`, `_GUARDIAN_KEY` | service keys off the sandbox |
| `BREACHZERO_FIREWALL_AUDITOR_KEY` | signs audit records off the sandbox |
| `BREACHZERO_FIREWALL_DRAIN_PCT` | the live guardian's drain alert threshold |
| `BREACHZERO_FIREWALL_CCIP_SENDERS` | lookup contracts the EIP-3668 gateway answers |
| `BREACHZERO_FIREWALL_QUORUM_NODES` | sandbox only: answer `attest` from this many in-process attester nodes |

## Events

A drill and the live services report through the same event log as the rest of the app (database
plus `runs/<id>/events.jsonl`, streamed over SSE). The authoritative list of drill event types and
their payloads is the module docstring of `firewall/drill.py`. The service events are
`firewall.decision`, `firewall.hold`, `firewall.verdict`, `firewall.release`, `firewall.pause`,
`firewall.watch`, and, in the extras run, `firewall.cre`.

## Tests

```bash
.venv/bin/pytest tests/test_firewall_*.py tests/test_monitor_detectors.py tests/test_pipeline_scripted.py -q
```

The firewall tests run against real contracts on a throwaway Anvil node per test (fixture `fw` in
`tests/conftest.py`: deployed and seeded in about half a second). They skip when Foundry is not
installed or the contracts are not built (`forge build` in `contracts/`).
