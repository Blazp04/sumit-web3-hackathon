# The community funding flow

This document follows a community-funded audit request through the application layer, from the
draft a requester creates to settlement: creating and opening a request, verifying the project
controller (methods and policy), agreeing the scope pact, funding, and paying out. It states for
every step whether the user's wallet or the operator backend sends the transaction, and where each
money figure shown to a user comes from, which is always the escrow. The contract itself is
documented in [audit-escrow.md](audit-escrow.md); the code here is
`src/breachzero/marketplace/service.py`, `controller.py`, `pact.py` and `chain.py`.

## Who sends which transaction

The backend never asks for a user's key and never sends a transaction on a user's behalf. Users
act on the escrow with their own wallets; the backend sends only the calls the contract reserves
for the operator, plus calls anyone may send.

| # | Step | API call | Transaction | Sent by |
|---|---|---|---|---|
| 1 | Create a draft | `POST /api/market/requests` | none | |
| 2 | Open the request | | `createRequest(terms, metadataURI)` | requester's wallet |
| 3 | Link draft and chain | `POST /api/market/requests/{rid}/confirm` | none | |
| 4 | Verify the controller | `POST /api/market/controller/{rid}/challenge`, `.../verify` | `setController(id, controller)` | operator backend |
| 5 | Agree the scope | `POST .../controller/{rid}/pact`, `.../pact/sign`, `.../pact/confirm` | `registerPact(id, setupHash, targetCodeHash, specs)` | controller's wallet |
| 6 | Fund | | `approve` (ERC-20), `donate`, `sponsor`, `openMatching` | donors' and sponsors' wallets |
| 7 | Start the audit | `POST .../requests/{rid}/start-audit`, or automatic | `startAudit(id, claimant)` | operator backend |
| 8 | Deliver | (the audit job) | `commitReport(id, commitment, root, runHash)` | operator backend |
| 9 | Acknowledge | | `acknowledge(id)` | controller's wallet |
| 10 | Review fixes, approve disclosure | `POST .../findings/{rid}/{fid}/...` | none | |
| 11 | Disclose | `POST .../requests/{rid}/disclose` | `submitFinding`, `revealReport`, and `publishReportURI` when `BREACHZERO_PUBLIC_URL` is set | operator backend |
| 12 | Finalize findings | `POST .../requests/{rid}/finalize` | `finalizeFinding(id, key)` | operator backend, on anyone's request |
| 13 | Settle | `POST .../requests/{rid}/settle` | `settle(id)` | operator backend |
| 14 | Pay out | `POST .../requests/{rid}/withdraw-rewards` | `withdrawReward(id, key)` per finding, `releaseBaseFee(id)` | operator backend, on anyone's request |
| 15 | Refund | | `claimRefund(id, account)` | the contributor's wallet |

Other escrow calls are wallet-only from the application's point of view: `markFailed`,
`designateSponsor`, `openMatching`, `withdrawUnusedMatch`, `claimLeftover`, and the arbiter's
`adjudicate`.

A request page lists what the current viewer can do now, and each entry says who acts:

```json
"actions": [ { "id": "start_audit", "label": "Start the audit", "by": "backend" },
             { "id": "open_controller", "label": "Open the controller dashboard", "by": "link" } ]
```

`by` is `wallet` (`donate`, `sponsor`, `register_pact`, `acknowledge`, `mark_failed`,
`claim_refund`), `backend` (`verify_controller`, `start_audit`, `disclose`, `settle`) or `link`.
The list is advisory; every action is authorized again when it is attempted.

## Creating a request

Any signed-in address can create a draft. Nothing is on-chain yet, and a draft exists only for its
creator: it is not in the public request list, and every route that takes its id answers `404`
to anyone else until it has been opened on the escrow.

```bash
curl -s -b cookies.txt -H 'content-type: application/json' \
  -d '{"title": "Sample draft", "repo": "fixture:demo-vault", "goal": "500", "token": "usdc"}' \
  http://127.0.0.1:8787/api/market/requests
```

```json
{ "id": "e3ac880ebf84", "escrow": "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9", "chain_id": 31337,
  "metadata_uri": "breachzero:request:e3ac880ebf84",
  "terms": { "repoCommit": "0x99222d9145dde532b4df7300067b6ebcfd724124e3b3e23a408d8d3d3f841300",
             "target": "0x0000000000000000000000000000000000000000", "targetChainId": 31337,
             "token": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
             "goal": "500000000", "minDonation": "1000000",
             "fundingDeadline": 1767830412, "lockDeadline": 1775088012,
             "startWindow": 1209600, "ackWindow": 604800, "disclosureDelay": 2592000,
             "challengeWindow": 259200, "baseFeeBps": 3000, "tierBps": [0, 100, 500, 1500, 4000],
             "leftover": 0 },
  "token": { "address": "0x5FbDB2315678afecb367f032d93F642f64180aa3", "symbol": "mUSDC",
             "decimals": 6, "native": false } }
```

| Field | Default | Meaning |
|---|---|---|
| `title`, `description` | required, `""` | shown on the public page |
| `repo`, `commit` | required, `""` | `fixture:<id>`, a repository URL or a local path; the commit under audit |
| `target`, `target_chain_id` | zero address, the escrow's chain | the deployed contract, if there is one |
| `setup_contract`, `target_contract` | from the fixture | contract names for the pact |
| `token` | `usdc` | `usdc` (the deployment's test token), `native`, or an ERC-20 address |
| `goal`, `min_donation` | required, `1` | whole token units |
| `funding_days`, `start_window_days`, `ack_window_days`, `disclosure_delay_days`, `challenge_window_days` | 7, 14, 7, 30, 3 | the escrow's windows |
| `base_fee_bps`, `tier_bps` | 3000, `[0, 100, 500, 1500, 4000]` | fee on the collected amount; reward per tier as a share of the goal |
| `leftover` | `refund_pro_rata` | or `fix_bounty` |
| `require_fix_before_disclosure`, `publish_technical_report` | true, false | disclosure options ([disclosure-policy.md](disclosure-policy.md)) |

The backend turns this into the escrow's `Terms`: amounts converted to the token's base units,
deadlines counted from the chain's block time, `lockDeadline` set to the funding deadline plus
all four windows plus 30 days of margin for remediation, and `repoCommit` as
`keccak256("<repo>@<commit>")`. It rejects a goal or minimum that is not positive, tiers that
decrease or exceed 100%, and an unknown fixture. The escrow repeats its own checks at creation
([audit-escrow.md](audit-escrow.md#terms)).

The requester's wallet then sends `createRequest(terms, metadata_uri)` to the returned escrow.
The metadata URI ties the on-chain request to the draft. `POST .../confirm` with
`{"tx": "0x..."}` reads the receipt and links the two when it finds a `RequestCreated` event from
that escrow with this URI and this requester. The event watcher makes the same link on its own.
Until then the draft owner's view carries `pending_create` with the URI and the terms.

A request opened directly on the escrow, without a draft (for example by
`scripts/local/seed.sh`), is imported when its event is indexed and marked `"external": true`.

## Controller verification

Anyone can open a request for a public repository. The private report must go only to someone who
has shown that they control the project. `controller.py` collects that evidence and keeps it.

The candidate asks for a challenge. Its nonce ties the evidence to this request, so evidence
from another request cannot be replayed.

```bash
curl -s -X POST -b cookies.txt http://127.0.0.1:8787/api/market/controller/803ea7607a37/challenge
```

```json
{ "id": "v-8dea7784046d", "address": "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc",
  "status": "pending", "nonce": "9643059255ea25d2f0a5cb3f555a9365", "methods": [],
  "config_file": ".breachzero.json",
  "config_content": { "breachzero": { "request": "803ea7607a37",
                                      "nonce": "9643059255ea25d2f0a5cb3f555a9365",
                                      "controller": "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc" } },
  "message": "BreachZero controller verification\nRequest: 803ea7607a37\nRepository: fixture:demo-vault@demo-vault\nController: 0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc\nNonce: 9643059255ea25d2f0a5cb3f555a9365",
  "typed_data": { "primaryType": "ControllerClaim", "domain": { "name": "BreachZero Controller Verification", "version": "1", "chainId": 31337 }, "...": "..." },
  "policy": "repository file (or operator attestation) and a signature from the controller" }
```

Evidence is submitted one piece at a time with
`POST /api/market/controller/{rid}/verify` `{"method": "...", "signature": "0x..."}`.

| Method | Evidence | Counts as |
|---|---|---|
| `repo_file` | the repository contains `.breachzero.json` with the `config_content` above | repository evidence |
| `signed_message` | the address signed `message` (EIP-191 `personal_sign`) | signature |
| `eip712` | the address signed `typed_data` | signature |
| `eip1271` | the contract wallet at the address accepts the signature over `message` | signature |
| `sourcify` | the target contract is verified on Sourcify (needs `BREACHZERO_SOURCIFY=true`) | supporting evidence only |
| `operator_attested` | an operator attests the address after a manual check, with a note | stands in for repository evidence |

**Policy** (`controller.decide`): a controller is verified when there is

```
( repo_file  OR  operator_attested )   AND   ( signed_message  OR  eip712  OR  eip1271 )
```

A signature alone proves control of a key, not of a project. A file alone does not prove that
the address agreed. Sourcify never suffices. An operator attestation still needs the controller's
own signature, and only an operator can submit it: a candidate who tries gets `403`.

`repo_file` is read from `raw.githubusercontent.com` for a GitHub URL, only with
`BREACHZERO_ALLOW_GIT=true`, and from the head of the repository's default branch: the owner and
repository name come from the URL pattern and the ref is the constant `HEAD`, so nothing a
requester typed (a commit, a branch) is spliced into the address the backend fetches. For a local
repository under an allowed root it is read from the repository's directory, and it must be a
regular file inside it, not a link. A built-in fixture has no repository to place a file in, so
the operator route is the only one for it.

Every attempt is stored with its method, outcome, detail and evidence. Once the policy passes,
and only then, the operator backend sends `setController(id, address)`. Access is granted by that
on-chain value, not by the database record:

```json
{ "record": { "status": "verified", "address": "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc",
    "methods": [
      { "method": "signed_message", "ok": true, "detail": "signed by the controller" },
      { "method": "repo_file", "ok": false,
        "detail": "a built-in fixture has no repository to place a file in; an operator must attest the controller" },
      { "method": "operator_attested", "ok": true,
        "detail": "attested by a BreachZero operator after manual review",
        "evidence": { "operator": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "note": "maintainer identity checked" } } ],
    "onchain_tx": "0x4d69c882fa6f66aa0dabc97083c1c8765caf97bd6630b29e8e12d0d535752e86" },
  "controller": "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc", "verified": true }
```

## The scope pact

The pact fixes, before the audit starts, what exactly is under audit and which invariants count:
the setup contract (and through it the whole starting state), the execution environment, and the
ordered list of invariants with the reward tier of each. Severity is therefore decided before any
audit work exists, by the project, not by an auditor or a model.

**Prepare.** `POST /api/market/controller/{rid}/pact` (controller or operator) builds a draft.
Nothing is approved by this call.

| Body field | Default | Meaning |
|---|---|---|
| `invariants` | the fixture's documented list | `[{"name": "inv_solvent", "tier": 4}, ...]` in pact order |
| `setup_initcode`, `setup_abi`, `target_abi` | unset: the backend compiles the repository snapshot | a compiled setup artifact, for repositories the backend should not build |
| `setup_value`, `attacker_budget` | 10 ETH, 2 ETH | value sent to the setup; funds of the scenario account |
| `block_environment`, `limits` | chain id 31337, block 1, timestamp 1767225600, gas limit 30,000,000; 1,000,000 gas per transaction, 8 transactions | the isolated EVM's environment |

The backend prepares a pact but does not decide its content. Invariants are the argument-less
`inv_*` view functions returning `bool` that the project wrote into its setup contract; every
listed name must be one of them, once, with a tier from 0 (informational) to 4 (critical). The
order is part of the pact, because a proof names an invariant by its index. `bzprove pact` then
inspects the setup: its hashes must equal the backend's own computation, and every invariant
must hold right after setup, since nothing can be proven from an invariant that starts false.

```json
{ "pact": { "status": "draft", "setup_contract": "DemoVaultSetup", "target_contract": "DemoCommunityVault",
            "setup_hash": "0x84e4bbc5e00b0b4d93dbeed13fb34b4a911d180f596e42a2b01b3da2b0f8e220",
            "invariants_hash": "0x0b7e1bcd7abf0f6ed603ad7b684920229ef337cb7e9598168d2a0eedd4712235",
            "target_code_hash": "0x2ced47df114a06bf4891e5a39158ca64ff026054c730772e3fb49779bcf529c1",
            "invariants": [
              { "id": 0, "name": "inv_solvent", "selector": "0x0c6e5d5a", "tier": 4, "tier_name": "critical",
                "doc": "Invariant 0 (accounting): the vault always holds at least what it owes members." },
              { "id": 1, "name": "inv_feeRecipientUnchanged", "selector": "0x81588368", "tier": 3, "tier_name": "high", "doc": "…" },
              { "id": 2, "name": "inv_feeWithinBounds", "selector": "0x59e5d9f7", "tier": 2, "tier_name": "medium", "doc": "…" } ] },
  "onchain_matches": false,
  "typed_data": { "primaryType": "ScopePact",
                  "domain": { "name": "BreachZero Scope Pact", "version": "1", "chainId": 31337,
                              "verifyingContract": "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9" },
                  "message": { "requestId": 1, "repoCommit": "0x9922…1300", "setupHash": "0x84e4…e220",
                               "targetCodeHash": "0x2ced…29c1", "invariantsHash": "0x0b7e…2235", "invariantCount": 3 } },
  "register_args": { "id": 1, "setupHash": "0x84e4…e220", "targetCodeHash": "0x2ced…29c1",
                     "specs": [ { "selector": "0x0c6e5d5a", "tier": 4 }, { "selector": "0x81588368", "tier": 3 },
                                { "selector": "0x59e5d9f7", "tier": 2 } ] } }
```

**Approve, twice.**

1. The controller signs `typed_data` (EIP-712) and posts it to `.../pact/sign`. The signature is
   kept as evidence; the pact becomes `signed`.
2. The controller's wallet sends `registerPact` with `register_args`. Every later proof is
   checked by the contract against these hashes.

`POST .../pact/confirm` then compares the escrow's stored hashes and tiers with the pact on record
and marks it `registered`. A registered pact can no longer change (`409`). `GET .../pact` returns
the same view. An approved pact (signed or registered) is public, as its content is; a draft that
the controller has not approved yet is returned to the controller and operators only.

Nothing in the agent can add an invariant or change a tier: both are read from the pact, and a
proof that does not match the registered hashes is rejected by the escrow.

## Funding

Donations and sponsorship go from the contributors' wallets straight to the escrow
([audit-escrow.md](audit-escrow.md#funding)). The backend only reads: it indexes the `Donated`,
`Sponsored`, `MatchingOpened` and `Refunded` events and asks the contract for the totals.

```json
"funding": { "collected": "1000000000", "goal": "1000000000", "bps": 10000, "remaining": "0" },
"phase": "FUNDED", "phase_label": "Funded, audit not started",
"donations": [
  { "from": "0x14dC79964da2C08b23698B3D3cc7Ca32193d9955", "amount": "400000000", "matched": "0",
    "at": 1767225618, "tx": "0x53cb7eb1b4ac94f76d453e694d19c72777dca884e22e1de396f41df1edea0ece" },
  { "from": "0x976EA74026E726554dB657fA54763abd0C3a0aa9", "amount": "600000000", "matched": "0",
    "at": 1767225616, "tx": "0xe9a7a16a71cca683bcee4fb4f06375a92f469cd380783866cc11fcc3631b381e" } ]
```

When the goal is reached the escrow moves to `Funded`. With a verified controller and a
registered pact in place, the audit starts ([audit-workflow.md](audit-workflow.md)).

## Where money figures come from

The backend never computes money and never mirrors it in the database. Every figure shown to a
user is read from the escrow when the page is requested.

| Figure | Source |
|---|---|
| `funding.collected`, `goal`, `bps` | `fundingProgress(id)` |
| `terms` | `getTerms(id)` |
| `viewer.contribution` | `contributionOf`, `matchedOf`, `refundOf`, `refundClaimed` |
| `donations`, `sponsors`, `matching`, `refunds` | the escrow's events |
| `settlement.collected`, `base_fee`, `base_fee_paid`, `reward_budget`, `leftover`, `paid_out`, `pending_findings` | `getRequest(id)` |
| per finding: `tier`, `nominal`, `reward`, `status`, `challenge_end`, `claimant`, `paid` | `findingsOfRequest(id)`, `rewardOf(id, key)` |

The only arithmetic the backend does on amounts is presentational: converting the form's whole
token units into base units for the draft terms, and `remaining` as goal minus collected. Amounts
travel as decimal strings because they exceed what a JavaScript number holds. How the escrow
arrives at fees, budgets, rewards and refunds is in [audit-escrow.md](audit-escrow.md#money).

## Finalization, settlement and payouts

After disclosure ([disclosure-policy.md](disclosure-policy.md)) each submitted finding is
`pending` for the challenge window.

| Call | Who | Effect |
|---|---|---|
| `POST .../requests/{rid}/finalize` | any signed-in address | finalizes every finding whose window is over; returns the ones still `waiting` |
| `POST .../requests/{rid}/settle` | operator | `settle(id)`; `409` with the contract's reason while findings are pending or it is too early |
| `POST .../requests/{rid}/withdraw-rewards` | any signed-in address | pays every finalized, unpaid reward, and releases the base fee to the treasury if it is still unpaid and the report is acknowledged. The money goes to the claimant committed in each proof and to the escrow's treasury, whoever calls. The answer has `paid`, `base_fee` and `settlement` |
| `claimRefund(id, account)` | the contributor's wallet | the pro-rata share of what is left, or everything if the request failed |

```json
"settlement": { "phase": "SETTLED", "collected": "1000000000", "base_fee": "300000000",
                "base_fee_paid": false, "reward_budget": "550000000", "leftover": "150000000",
                "paid_out": "640000000", "pending_findings": 0,
                "findings": [
                  { "key": "0xf604756b…643d", "status": "finalized", "tier": 4, "paid": true,
                    "claimant": "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720",
                    "nominal": "400000000", "reward": "400000000" },
                  { "key": "0x0ce0531c…bd13", "status": "finalized", "tier": 3, "paid": true,
                    "claimant": "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720",
                    "nominal": "150000000", "reward": "150000000" } ] }
```

This is the demo request after settlement: 1,000 mUSDC collected, a 30% base fee, one critical
(40% of the goal) and one high (15%) finding, 150 left over, of which the donor who gave 600
claimed 90. All of it is the contract's arithmetic. `base_fee_paid` was still false when this was
captured; `withdraw-rewards` now also sends `releaseBaseFee` when the fee has not been released,
so after that call the treasury is paid as well.

On the local chain an operator can move the clock past the embargo and the challenge window with
`POST /api/market/dev/time-travel` `{"seconds": 2678400}`. The route refuses on any other chain.

## Limitations

- The flow is tested on the local chain 31337 with the mock-verifier escrow and mUSDC
  (`tests/test_market_e2e.py`; controller evidence and the operator-key path in
  `tests/test_controller.py`). Requests in the native token, the `fix_bounty` policy and sponsor
  matching are supported by the escrow and accepted by the API but not part of those tests.
- `repo_file` evidence works for GitHub URLs and local directories. For anything else, GitLab
  URLs included, the operator attestation is the available route.
- The operator is trusted for what it attests: who the controller is, and that an attested
  finding is real.
- The backend has no route for `markFailed`, `designateSponsor`, `openMatching`,
  `withdrawUnusedMatch` or `claimLeftover`. They are sent from a wallet.
- The EIP-712 pact signature is stored as evidence but is not a precondition for confirming an
  on-chain registration.
- For a GitHub repository the file is checked at the head of the default branch, not at the
  audited commit. It shows who controls the repository at the time of verification.
