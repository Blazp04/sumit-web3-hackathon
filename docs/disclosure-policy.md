# Disclosure policy

This document covers what the public may see about an audit, and when: the phases of a request,
the constant-shape public view and the reason for it, what stays private and until when, the
requirements a finding must meet before it is published, how findings without a ZK proof are
published as attested, how the report commitment is opened, how anyone can check a published
finding, the attestation adapter (local by default, real EAS only when configured), and the known
limits. The code is `src/breachzero/marketplace/disclosure.py`, `reports.py`, `attest.py` and the
disclosure methods of `service.py`.

## Why disclosure is phased

A public statement such as "this contract has a critical bug" is itself a risk while the contract
is unpatched. So nothing about the result of an audit becomes public at delivery. The report is
committed as hashes, the project gets it privately, and each finding is published only after an
embargo, with the controller's approval, and (where a deployed target exists) after its fix.

## Phases

```
FUNDING ─▶ FUNDED ─▶ AUDIT_IN_PROGRESS ─▶ REPORT_COMMITTED ─▶ ACKNOWLEDGED
        ─▶ REMEDIATION ─▶ DISCLOSURE_READY ─▶ DISCLOSED ─▶ SETTLED          (or FAILED)
```

| Phase | Escrow phase | Label | Public |
|---|---|---|---|
| `FUNDING` | `Open` | Collecting funds | yes |
| `FUNDED` | `Funded` | Funded, audit not started | yes |
| `AUDIT_IN_PROGRESS` | `Auditing` | Audit in progress | yes |
| `REPORT_COMMITTED` | `Delivered` | Report delivered | yes |
| `ACKNOWLEDGED` | `Acknowledged` | Report acknowledged, under embargo | yes |
| `REMEDIATION` | `Acknowledged` | Remediation | **private only** |
| `DISCLOSURE_READY` | `Acknowledged` | Ready for disclosure | **private only** |
| `DISCLOSED` | `Disclosed` | Disclosed | yes |
| `SETTLED` | `Settled` | Settled | yes |
| `FAILED` | `Failed` | Failed, refunds available | yes |

The public phase is a function of the escrow's phase alone (`public_phase`). `REMEDIATION` and
`DISCLOSURE_READY` describe what is happening to findings, so they exist only in the private view
(`private_phase`): to the public both look like `ACKNOWLEDGED`. In the private view an
acknowledged request with findings is in `REMEDIATION`, and becomes `DISCLOSURE_READY` once the
disclosure date has passed and no undisclosed finding has a fix that is still in progress.

## The constant-shape public view

Until disclosure, the public view of a request has the same fields in the same form whether the
audit found nothing or ten issues. It carries the neutral phase and the on-chain commitments, and
nothing derived from the findings: no count, no title, no severity, no "remediation in progress".

```json
"phase": "REPORT_COMMITTED", "phase_label": "Report delivered", "chain_phase": "DELIVERED",
"commitments": { "delivered": true,
                 "report_commitment": "0xed95ae92c30cfc1f8b240324a9372594bf4b69da1c6ab48a2b0b9630b91a2a40",
                 "findings_root": "0xd3deb9f30b004455eeaab9ada793d111d10c031c32e6626ad77118a88bcabbce",
                 "run_hash": "0x30aa85a070eaedd061e783bd66c7c3dfa3d1eb5e5938a5295c4de00274c170e8",
                 "findings_tree_size": 32, "report_revealed": false },
"disclosed": null, "settlement": null
```

How the shape is kept constant:

| Part of the public view | Built from |
|---|---|
| phase, funding, terms, timeline, donors | the escrow and its event log |
| `commitments` | the three hashes of `commitReport`; the tree is always padded to 32 leaves, and the run record behind `run_hash` carries a random nonce, so the hash of a clean audit cannot be recomputed from public values |
| `pact` | the registered scope, public by nature |
| `disclosed` | `null` for every request until the escrow is `Disclosed` or the report is revealed |
| `settlement` | `null` until `Disclosed`, `Settled` or `Failed` |

Delivery itself runs the same procedure for a clean audit: the same tree size, the same three
commitments, the same transaction. The public methods of `Marketplace` never open the encrypted
part of a record ([backend-architecture.md](backend-architecture.md#what-is-stored-readable-and-what-is-sealed)), and
job streams are served to the controller and operators only. `tests/test_market_e2e.py` runs a
request with three findings next to one with none and asserts that their public views have the
same keys and the same structure, and that no public endpoint mentions a finding.

A draft is not public either: until its creator has opened it on-chain it is left out of the
request list, and its page, contributions, findings and pact routes answer `404` to everyone
else. A scope pact that the controller has not yet signed or registered is shown to the
controller and operators only.

## What is private, and until when

| Material | Who can read it before disclosure | Becomes public |
|---|---|---|
| That a finding exists, how many, their tiers | controller of the request, operators | per finding, when it is disclosed |
| Title, category, affected locations, tier, invariant name, verification and fix status | controller, operators | when that finding is disclosed (its `public_summary`) |
| Proof artifact (public values, proof bytes) and Merkle path | operators' vault | at disclosure: it is submitted to the escrow |
| Report summary | controller, operators | when the commitment is revealed, after every finding is disclosed |
| Technical report: root causes, analysis, patches, diffs | controller, operators | only if the request was created with `publish_technical_report`, then with the reveal |
| Scenario plan, regression test, full agent state | controller, operators | never published by the backend |
| Witness: salt, encoded calldata; prover metrics and diagnostics; the full findings tree | nobody through the API; they stay in the vault | never |
| Job event streams | controller, operators (sealed in the database) | never |

The controller sees the plan and the results of a scenario, not the proof inputs: even the
private finding view leaves out the salt and the calldata.

## Requirements for publishing a finding

`disclosure.requirements` lists everything that must hold before one finding may be published.
It is the only place this is decided, and the publishing code calls nothing else.

| Requirement | Met when | Applies to |
|---|---|---|
| `report_acknowledged` | the escrow phase is `Acknowledged`, `Disclosed` or `Settled` | every finding |
| `embargo_elapsed` | the escrow's `disclosureAt` is set and the chain's time has reached it | every finding |
| `verified` | the status is `PROOF_VERIFIED` or `MOCK_VERIFIED` | ZK track |
| `in_committed_tree` | the finding is a leaf of the tree committed at delivery | ZK track |
| `attested` | an operator attested the finding | attested track |
| `fix_deployed` | the fix is `deployed` or `verified_across_deployments`, or the controller recorded that it will not be fixed (`fix_waived`), or the lock deadline has passed | findings of a request with a deployed target and `require_fix_before_disclosure` (the default) |
| `controller_approved` | the controller approved disclosure of this finding, or the lock deadline has passed | every finding |

The controller approves each finding separately with
`POST /api/market/findings/{rid}/{fid}/approve-disclosure` `{"approve": true}`; adding
`"waive_fix": true` records their decision to publish it without a deployed fix, as an accepted
risk. That decision is never assumed. Time is the chain's block time, not the server's clock.

The controller's dashboard shows the list per finding
(`GET /api/market/controller/{rid}/disclosure`):

```json
{ "phase": "REPORT_COMMITTED", "now": 1767225620, "disclosure_at": null, "report_revealed": false,
  "findings": [ { "id": "f-342e8f42104a", "disclosed": false, "requirements": [
      { "name": "report_acknowledged", "met": false,
        "detail": "the controller acknowledged the private report (or the acknowledgement window lapsed)" },
      { "name": "embargo_elapsed", "met": false, "detail": "the on-chain disclosure date (not set) has passed" },
      { "name": "verified", "met": true, "detail": "verification status is MOCK_VERIFIED" },
      { "name": "in_committed_tree", "met": true, "detail": "the finding is a leaf of the committed findings tree" } ] } ] }
```

(Two more requirements of this finding, `fix_deployed` and `controller_approved`, are left out.)

## Publishing

`POST /api/market/requests/{rid}/disclose` (operator, or the request's controller) goes through
the undisclosed findings. For each one whose requirements are all met:

1. **ZK track:** the operator backend sends `submitFinding(publicValues, proof, merkleProof)`. The
   escrow verifies the proof against the registered pact and stores the finding as pending
   ([audit-escrow.md](audit-escrow.md#submitting-a-finding)). A mock artifact is never submitted
   to an escrow other than the mock-verifier one.
2. An attestation is created (see [below](#the-attestation-adapter)).
3. The finding's approved `public_summary`, the proof reference and the attestation are copied
   into its readable part and it is marked disclosed. Until this moment nothing about the finding
   is stored in clear.

Then the report reveal is attempted. The answer lists `published` (id, transaction, registry
key), `skipped` (id and the unmet requirement names, or the escrow's error) and `report`
(`revealed`, with the transaction or the reason it did not happen). Calling it early is harmless:
before the embargo ends it publishes nothing. It can be called repeatedly as findings become
publishable.

A disclosed finding as the public registry shows it
(`GET /api/market/registry/{target}`, trimmed):

```json
{ "id": "f-0173f98fa39d", "title": "setFeeRecipient has no access control", "category": "access-control",
  "affected": ["DemoCommunityVault.setFeeRecipient"], "track": "zk", "tier": 3, "tier_name": "high",
  "invariant": "inv_feeRecipientUnchanged", "verification_status": "MOCK_VERIFIED",
  "verification_label": "Demonstration only: mock artifact, not a cryptographic proof",
  "demonstration": true, "cryptographic": false, "fix_status": "deployed",
  "proof": { "artifact": { "mode": "mock", "cryptographic": false, "publicValues": "0x0000…", "proof": "0xc26f238aaf3bbcc4…" },
             "merkle_proof": ["0xc030250e…", "…"], "tx": "0x241ce1a6…6b0b", "exploit_commitment": "0x0ce0531c…bd13" },
  "onchain": { "status": "pending", "tier": 3, "paid": false, "challenge_end": 1770163231,
               "claimant": "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720" },
  "request": "f884c5b2c690", "disclosed_at": "2026-11-28T15:42:43+00:00" }
```

It is built from the approved summary and the chain, never from the private package. A mock
artifact is a demonstration wherever it is shown: `demonstration: true`, `cryptographic: false`,
and a label that says so.

## Attested findings

A finding that no registered invariant can demonstrate has no ZK statement. It can still be
published, as what it is: a statement an operator vouched for.

- `POST /api/market/findings/{rid}/{fid}/attest` `{"note": "..."}` (operator only) records who
  vouched, when and why. A finding already proven through the ZK workflow is refused with `409`.
- The controller still approves its disclosure, and usually waives the fix when the finding is an
  accepted design decision.
- Attesting clears whatever the ZK workflow had attached to the finding: its tier, invariant,
  commitment and place in the tree. A tier is the pact's value for an invariant that a proof
  showed to be violated; without a proof there is none, whatever a model suggested along the way.
- It is published with `"track": "attested"`, `"tier": null`, `"proof": null` and the label
  "Attested by an operator (no ZK proof)". It has no on-chain record in the escrow and earns no
  reward. Asking to verify it answers with its attestations and
  `{"verified": false, "track": "attested", "note": "This finding was attested by an operator. It has no ZK proof to verify."}`.

It is labelled "attested", never "proven".

## Report commitment and reveal

At delivery only this goes on-chain ([audit-workflow.md](audit-workflow.md#delivery)):

```
reportCommitment = keccak256(abi.encode(summaryHash, technicalHash, salt))
```

Two hashes, so the summary can be revealed without the technical part, and anyone can check a
revealed summary against the commitment. A clean audit commits the same shape.

The summary names every finding and gives totals by tier, so it is revealed only when nothing in
it is still under embargo: every finding of the request is disclosed, and the disclosure date has
been reached. Then the operator backend sends `revealReport(id, summaryHash, technicalHash,
salt)` and copies the summary and the salt into the readable part of the report. Until then the
public view shows the commitment only; the summary hash, the technical hash and the salt are
`null`. In the test flow the first `disclose` publishes one finding and leaves the report closed;
the report opens with the call that publishes the last one.

| Variable | Default | Meaning |
|---|---|---|
| `BREACHZERO_PUBLIC_URL` | unset | public base URL of this deployment. When set, the operator also sends `publishReportURI` with `<url>/api/market/reports/<rid>/summary` after the reveal |

The address comes from the operator's configuration and not from the request that triggered
disclosure, because it is written on-chain by the operator: a URL taken from the request would
let whoever calls `disclose` choose where the escrow points readers. The URI is a hint; readers
check the content against the revealed summary hash.

```bash
curl -s http://127.0.0.1:8787/api/market/reports/f884c5b2c690/summary
```

```json
{ "summary": { "schema": "breachzero.report.summary/1", "findings_total": 3, "findings_attested": 1,
               "findings_by_tier": { "informational": 0, "low": 0, "medium": 0, "high": 1, "critical": 1 },
               "findings": ["…"],
               "limitations": [ "An audit shows the presence of the issues it found, not the absence of others.",
                                "A mock proof artifact is a demonstration for local integration and is not a cryptographic proof.",
                                "…" ] },
  "technical": null,
  "summary_hash": "0xa762c6e03fbe898d13fd756b31041fb40abaa74703ff94fa913946ec1a19f09f",
  "technical_hash": "0x268f4cf2119b1af1dcd4e290639367d047721bc13b6a3e76a58a5a1a4e9bd098",
  "salt": "0xcd0d0a915c50c43af79506f07c453ecd3cb03dd1ac18728cc3e1ce7e35375c65",
  "commitment": "0x054a2aa488c3c81084216bf68b23add29409c033aa3a69f87e46abb240173a73",
  "verification": { "summary_hash": "0xa762c6e0…f09f", "matches_commitment": true } }
```

`verification` is the backend recomputing the summary hash (keccak over the canonical JSON: sorted
keys, compact separators) and the commitment. A reader can do the same and compare `commitment`
with the escrow's `reportCommitment`. Before the reveal the route answers `404`. `technical` is
`null` unless the request chose to publish it.

## Checking a published finding

Anyone, signed in or not, can have a published finding verified again. Nothing private is used:
only the artifact against its public values, the request's on-chain identifiers, the committed
tree root and the escrow's own verifier.

```bash
curl -s http://127.0.0.1:8787/api/market/findings/f884c5b2c690/f-334cc5640e6e/verify
```

```json
{ "verified": true, "cryptographic": false, "mode": "mock", "status": "MOCK_VERIFIED", "demonstration": true,
  "meaning": "A mock artifact: an integrity check for local demonstrations. It proves nothing and anyone can produce one.",
  "public": { "chain_id": 31337, "escrow": "0xcf7ed3acca5a467e9e704c703e8d87f634fb0fc9", "request_id": 1, "invariant_id": 0,
              "exploit_commitment": "0xf604756b6193a7b247ba8fafa3a6a72785e3a08672526a80e5e7a054f9d2643d",
              "finding_leaf": "0x96e3035950cb87afb43d0b2aff1a11ff00bf9cd5c7d1392f34130eacf1c98c92" },
  "checks": [ { "name": "public_values_decode", "passed": true, "detail": "" },
              { "name": "expected_request_id", "passed": true, "detail": "1" },
              { "name": "expected_escrow", "passed": true, "detail": "0xcf7ed3acca5a467e9e704c703e8d87f634fb0fc9" },
              { "name": "expected_chain_id", "passed": true, "detail": "31337" } ],
  "merkle": true, "onchain_verifier": { "accepted": true, "detail": "accepted by the escrow's verifier" },
  "artifact": { "mode": "mock", "proof": "0xc26f238a569d4906…", "publicValues": "0x0000…" } }
```

(Four more checks are left out: that a mock artifact names the local chain, the program
verification key, the shape of the proof bytes, and the separate `bzprove verify` run.) Anyone
can compute a mock seal for any public values, so a mock artifact that names another chain than
31337 fails. `merkle` says whether the finding's leaf and path reproduce
the committed findings root. `onchain_verifier` is a read-only call to the verifier contract the
escrow uses, the same check `submitFinding` ran. For a mock artifact the result is a verified
*demonstration*: `verified` is true, `cryptographic` is false.

`POST /api/market/zk/verify` takes an artifact as its JSON body and runs the artifact checks
alone, for someone who has a `proof.json` and no request to look up. A tampered artifact answers
`"verified": false`. Each check starts a prover process, so the two verification routes together
run at most two at once; a caller who waits longer than ten seconds gets `429`. A body over 20,000
characters is refused with `413`.

## The attestation adapter

Published findings can additionally be written to the Ethereum Attestation Service as a public
index. The escrow's events remain the source of truth; an attestation only makes a finding
discoverable. An attestation is created only for a finding that has passed the requirements
above, and a failure to attest is logged and does not block disclosure.

Schema: `uint256 chainId,address escrow,uint256 requestId,bytes32 findingKey,uint8 tier,uint8
verification,bytes32 reportSummaryHash`. `findingKey` is the exploit commitment of a proven
finding, or a hash of the request and finding ids for an attested one. `verification` is 0 for
attested, 1 for a mock artifact, 2 for a verified Groth16 proof. The recipient is the audited
target.

| Backend | When | What it does |
|---|---|---|
| `local` (default) | `BREACHZERO_EAS_ENABLED` is not `true` | builds an attestation shaped like an EAS one, with a UID derived from the schema, attester, recipient, time and data, and stores it with the finding. `"onchain": false`, note "Local development attestation. Not written to any chain." |
| `eas` | `BREACHZERO_EAS_ENABLED=true` and the variables below | sends `EAS.attest` from the configured key and records the UID from the `Attested` event |

| Variable | Default | Meaning |
|---|---|---|
| `BREACHZERO_EAS_ENABLED` | `false` | switch for the real backend |
| `BREACHZERO_EAS_RPC_URL` | none, required | RPC of the chain EAS is on |
| `BREACHZERO_EAS_SCHEMA_UID` | none, required | UID of the schema above, registered beforehand |
| `BREACHZERO_EAS_KEY` | none, required | key that signs the attestation transaction |
| `BREACHZERO_EAS_CHAIN_ID` | `84532` (Base Sepolia) | the adapter refuses to send if the RPC is on another chain |
| `BREACHZERO_EAS_CONTRACT` | `0x4200000000000000000000000000000000000021` | the EAS predeploy of OP-stack chains |

With the switch on and a required variable missing, building the backend fails; that failure is
caught like any other attestation failure, so findings are still published, without an
attestation.

## Known limits

- **Demonstrations.** Everything published from the mock-verifier escrow is a demonstration and
  is labelled as one. No finding has been published with a real Groth16 proof: none could be
  produced on the development machine ([audit-workflow.md](audit-workflow.md#limitations)).
- **Real EAS is untested.** The `eas` backend has not been exercised against Base Sepolia or any
  other network. Nothing in the code registers the schema; that has to be done beforehand.
- **Timing is visible.** The `AuditStarted` and `ReportCommitted` events are public with their
  times, and an audit with findings takes longer than one without.
- **A silent controller.** The escrow counts a report as acknowledged once the acknowledgement
  window has lapsed, but it records that only when a transaction touches the request. The
  backend reads the stored phase, so `report_acknowledged` and `embargo_elapsed` stay unmet until
  someone sends such a transaction. `releaseBaseFee` from any wallet is one; the backend's own
  payout route does not help here, because it sends that call only once the stored phase is
  already `Acknowledged`.
- **The lock-deadline fallback does not reach ZK findings.** `fix_deployed` and
  `controller_approved` count as met after the lock deadline, but the escrow stops accepting
  `submitFinding` at that same moment. In effect the fallback applies to attested findings and to
  the report reveal.
- **All or nothing for the summary.** One finding that is never approved keeps the report summary
  closed, even when every other finding is public.
