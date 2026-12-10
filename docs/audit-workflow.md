# Audit workflow

This document follows an audit from the moment a funded request starts to the moment its report
is committed on-chain: how the audit job starts, where findings come from, how each one is
analysed and mapped to a registered invariant, how a verification scenario is built and
validated, how `bzprove` is invoked, what the proof statuses mean (in particular `MOCK_VERIFIED`
against `PROOF_VERIFIED`), which checks the backend makes on its own, and what delivery puts on
the chain. The code is `src/breachzero/marketplace/service.py`, `scenario.py`, `zkprove.py`,
`prooftypes.py` and `reports.py`. What happens before (funding, controller, pact) is in
[marketplace.md](marketplace.md); what happens after (embargo, disclosure) is in
[disclosure-policy.md](disclosure-policy.md).

```
request Funded, controller verified, pact registered
        │  POST /api/market/requests/{rid}/start-audit   (operator, or automatically)
        ▼
startAudit on-chain (fixes the claimant)  ──▶  job  audit:<rid>
   1. snapshot the repository at the pinned commit
   2. collect findings      pipeline · fixture seed · already added by an operator
   3. for each finding      the finding agent, ten stages          (ai-agent.md)
   4. deliver               findings tree + report + commitReport on-chain
```

## Starting the audit

`Marketplace.start_audit` requires the operator role when called through the API. It refuses to
start unless the request is on-chain and the pact on record equals what the escrow holds (setup
hash, invariants hash, target code hash and tiers).

| Escrow phase | Effect |
|---|---|
| `FUNDED` | the operator sends `startAudit(id, claimant)`, then the job is submitted |
| `AUDITING` | no transaction; the job is submitted again (for example after a restart) |
| anything else | `409` |

The claimant is the address rewards are paid to. It is taken from the request if one was already
fixed, else `BREACHZERO_CLAIMANT`, else the `claimant` role of the deployment manifest, else the
operator. It is committed inside every proof.

With `BREACHZERO_AUTO_START` (default `true`) the event watcher starts the audit by itself when
the escrow reports `Funded`, or `PactRegistered` / `ControllerVerified` on a request that is
already funded, provided the controller is set, the pact is registered and the backend can sign.

```bash
curl -s -X POST -b cookies.txt http://127.0.0.1:8787/api/market/requests/803ea7607a37/start-audit
```

```json
{ "job": "job-b3df43ec4cd3", "started": true }
```

The job's key is `audit:<request id>`, so a second call while it runs returns the same job with
`"started": false` ([backend-architecture.md](backend-architecture.md#jobs)).

## How findings enter

The job collects findings from three places. A finding does not have to be rediscovered: each
enters as a `FindingInput` (`id`, `title`, `severity`, `category`, `affected[]`, `description`,
`impact`, `exploit_scenario`, `recommendation`, `evidence[]`, `source`, optional
`recorded_steps`) and the agent starts at analysis.

| Source | When | `source` value |
|---|---|---|
| The pre-existing audit pipeline | `BREACHZERO_MARKET_PIPELINE` is `tools` (default) or `ai` | `pipeline:<run id>`, `pipeline:<run id>:tool` |
| A fixture's seed file | the request's repository is `fixture:<id>` and the fixture ships findings | `fixture:<id>` |
| An operator | `POST /api/market/findings/{rid}` with a `FindingInput` | `operator`, or what the operator states |

**Pipeline.** The snapshot's sources are copied to `runs/market/audit-src/<rid>/` and
`AuditPipeline` runs on them with a shortened budget (one iteration, 10 s of fuzzing, 30 s of
Mythril) in `runs/market/audits/`, a directory the public run list never scans. Its confirmed and
suspected findings become inputs, and so does every High-severity tool result that was not
triaged as a false positive and is not already linked to a finding. The pipeline's own run folder
(report, transcripts, tests) is deleted as soon as the findings are imported, because it would
hold them in clear on disk; what matters goes into the vault. A pipeline failure is logged as
`audit.pipeline_failed` and does not stop the audit. Any other value of the variable (for example
`none`) turns the pipeline off.

The pipeline is the same one behind `breachzero audit`. It deploys the audited code to its own
throwaway loopback Anvil sandbox. In `ai` mode it runs its own Anthropic agent with
`ANTHROPIC_API_KEY`, not the provider configured in [llm-providers.md](llm-providers.md). That
agent reads the source, so the data policy applies to it as to any hosted model: without
`AI_SEND_SOURCE_CONTEXT=true` and the controller's `source` consent the job emits
`audit.pipeline_downgraded` and runs the pipeline with tools only.

**Fixture seed.** `examples/market/demo-vault.findings.json` holds three documented findings for
the DemoCommunityVault fixture: F-001 (unbooked loyalty rebate, with recorded steps), F-002
(`setFeeRecipient` without access control, with recorded steps) and F-003 (fee changes without a
delay, a design note). A seed finding is skipped when a pipeline finding already names one of
its `affected` locations.

**Operator.** An added finding is stored and then run with
`POST /api/market/findings/{rid}/{fid}/run`, which submits a job with the key `agent:<finding>`.

Findings are de-duplicated by `source:id`. Each is stored as a `market_docs` row whose encrypted
part holds the input, the agent state and the private bundle.

## Analysis and invariant mapping

For every finding whose agent run is not finished, the job runs the finding agent. Stages 2 and 3
decide the track:

| Mapping | Track | What follows |
|---|---|---|
| `registered_invariant` with an id inside the pact | `zk` | scenario, execution, proof; tier read from the pact |
| `needs_new_invariant` | `attested` | the missing property is recorded for the project; nothing is registered |
| `not_representable` | `attested` | a normal outcome for findings that are not state properties |
| `human_review`, a provider error, or an id outside the pact | `attested` | `REQUIRES_HUMAN_REVIEW` |

A finding is never forced into the ZK track, and a tier never comes from a model: `tier` and
`tier_name` are copied from the pact entry of the mapped invariant. The audit's own severity
label (`audit_severity`) is kept next to it and has no effect on rewards. The division of work
between model and code is in [ai-agent.md](ai-agent.md#what-a-model-does-and-what-code-decides).

## Scenario preparation

A scenario is the private witness of a finding: an ordered list of ordinary transactions sent by
one account inside the isolated EVM that `bzprove` boots from the pact's setup contract.

1. **Plan.** A function-level `ScenarioPlan`, from the model or from the finding's recorded steps
   ([agent-tools.md](agent-tools.md#scenario)).
2. **Encode.** `scenario.build` turns each step into an ABI-encoded transaction to the pact's
   target or setup address. A function that is not in the registered ABI cannot be encoded, so a
   plan cannot carry raw calldata or an arbitrary address. A fresh 32-byte salt is drawn from the
   operating system.
3. **Request.** `scenario.request_for` combines the pact's public statement (setup initcode and
   value, invariant specs, scenario budget, block environment, limits) with the binding (escrow
   request id, chain id, escrow address, claimant), the invariant id and the scenario into a
   `ProofRequest`, the JSON document `bzprove` reads
   ([zk-proof-generation.md](zk-proof-generation.md#request-schema-requestjson)).

Nothing in `scenario.py` can reach a network. There is no code path that sends a scenario to a
chain.

## Scenario validation

`scenario.validate` checks the request against the approved pact before anything is executed.
Every error has a code; one error makes the request invalid.

| Group | Codes | Rule |
|---|---|---|
| Approval | `pact_not_approved` | the pact is signed or registered by the controller |
| Where | `chain_not_allowed`, `unknown_escrow` | the chain is in `BREACHZERO_CHAINS`; the escrow is in the deployment manifest |
| Pact hashes | `setup_hash`, `invariants_hash`, `invariant_specs` | recomputed in Python from the request, equal to the pact; selectors and tiers unchanged |
| Fresh setup run | `target_code_hash`, `invariants_initial` | a new `bzprove pact` run deploys the same target bytecode and every invariant holds after setup (workflow call only) |
| Escrow | `onchain_setup_hash`, `onchain_invariants_hash`, `onchain_target_code_hash`, `request_id`, `claimant` | equal to what the escrow registered, when a chain is connected |
| Invariant | `invariant_id` | the id is registered |
| Environment | `attacker_budget`, `limits`, `block_environment`, `gas_limit` | identical to the pact; per-transaction gas within the block gas limit |
| Scenario | `no_scenario`, `salt`, `empty`, `too_many_transactions` | a salted, non-empty scenario within the pact's transaction limit |
| Transactions | `forbidden_target`, `out_of_scope_target`, `empty_create`, `initcode_size`, `calldata_size` | calls go to the target, the setup contract or a contract the scenario itself created; never to the Foundry cheatcode or console addresses or the EVM's own deployer, actor and observer accounts; initcode at most 49,152 bytes, calldata at most 131,072 |
| Budget | `budget_exceeded`; warning `budget_reuse` | the first transaction does not send more than the account holds |

A validation failure sets `EXECUTION_REJECTED` and is given to the model as the reason for the
next attempt.

## How `bzprove` is invoked

The backend does not generate or verify proofs in Python. `marketplace/zkprove.py` is the only
door to the proving system, and it is a controlled subprocess wrapper.

| Aspect | What `ZkProver._run` does |
|---|---|
| Binary | `BZPROVE_BIN`, default `zk/target/release/bzprove`. Missing or not executable: `E_PROVER_NOT_BUILT` |
| Arguments | a fixed list per command; no shell |
| Input | the request is written to a new `job-*` directory inside the scratch directory (mode 0700), as a file with mode 0600 because it may hold the witness |
| Environment | the parent's, minus every variable starting with `AI_`, `ANTHROPIC`, `OPENROUTER`, `OPENAI`, `DEEPSEEK`, `BREACHZERO_`, `DATABASE_URL`, `PRIVATE_KEY`, `MNEMONIC`, `ETH_RPC`, `RPC_`, `ETHERSCAN`, `AWS_`, `GITHUB_TOKEN`, `ALCHEMY`, `INFURA`, `NETWORK_PRIVATE_KEY` |
| Limits | no core dumps; files up to 512 MiB; a CPU ceiling for the short commands; `BZPROVE_MAX_MEMORY_MB` as an address-space limit when set; stdin closed |
| Timeout | `BZPROVE_TIMEOUT` (default 180 s); `BZPROVE_PROVE_TIMEOUT` (default 7200 s) for a Groth16 proof. Exceeded: `E_TIMEOUT` |
| Output | the single JSON document on stdout. Not JSON: `E_BAD_OUTPUT`. A non-zero exit or `success: false` raises `ZkError` with the CLI's own code |
| Error kind | by exit code: 1 `rejected` (the claim does not hold), 2 `input`, 3 `environment` |
| Clean-up | the `job-*` directory is removed whether the command succeeded or not |
| Concurrency | one `prove` at a time; it wants all the memory |

The server uses `runs/market/zk-scratch/` as its scratch directory. `BZPROVE_SCRATCH` applies
where a prover is built without an explicit one, as the `breachzero market` commands do.

| Backend call | Command |
|---|---|
| `vkey()` | `bzprove vkey`, cached until the binary changes |
| `environment()` | `bzprove env` |
| `pact(request)` | `bzprove pact --input request.json` (the scenario is left out) |
| `execute(request, engine)` | `bzprove execute --input request.json --engine sp1\|native` |
| `prove(request, mode)` | `bzprove prove --mode mock\|groth16 --input request.json --output proof.json --witness-out witness.json --metrics-out metrics.json` |
| `verify(artifact, allow_mock)` | `bzprove verify --input proof.json --output verification.json [--allow-mock]`, always in its own process |
| `findings_tree(findings)` | `bzprove findings-tree --size 32 --output tree.json --finding <commitment>:<invariantId> ...` |

The commands, their JSON and their error codes are documented in
[zk-proof-generation.md](zk-proof-generation.md). The artifact, the witness and the metrics are
read back into memory and stored through the vault; no file survives the call.

### Which proof mode runs

The deployment has two escrows, one wired to the mock verifier and one to the Groth16 verifier
([smart-contracts.md](smart-contracts.md#one-escrow-one-verifier)). A request lives in exactly one
of them, and each escrow accepts one kind of proof. So two things are decided in order.

**Which escrow a new request uses** is decided when the draft is created, from
`BREACHZERO_PROOF_MODE` (`auto` by default):

| `BREACHZERO_PROOF_MODE` | Escrow for new requests |
|---|---|
| `groth16` | the Groth16-verifier escrow |
| `mock` | the mock-verifier escrow |
| `auto`, `execute` | the Groth16-verifier escrow if `bzprove env` reports that this machine can produce a Groth16 proof, otherwise the mock-verifier escrow |

**Which proof is generated** then follows the request's escrow (`Marketplace._proof_mode_for`),
because a proof is bound to the escrow address it names:

| Request's escrow | Mode given to `bzprove prove` | When that mode cannot run |
|---|---|---|
| mock verifier | `mock` | off the local chain 31337 nothing is produced: mocks are local-only |
| Groth16 verifier | `groth16` | nothing is produced; the finding stays `EXECUTION_PASSED` with the prover's blockers recorded for a human |

The operator setting can do one more thing: `BREACHZERO_PROOF_MODE=execute` switches proving off.
Scenarios are still executed and findings stay `EXECUTION_PASSED`.

A mode is never substituted. A request in the Groth16 escrow never gets a mock artifact, and
everything in the mock escrow is a demonstration: the request itself is marked
`"demonstration": true` on every public view. `ZkService.resolve_mode` records with each result
what was requested, what ran and why.

## Proof statuses

The full list of `ZkStatus` values is in [ai-agent.md](ai-agent.md#statuses). Two of them are
terminal successes, and they are different things.

| | `MOCK_VERIFIED` | `PROOF_VERIFIED` |
|---|---|---|
| Artifact | mock seal: 36 bytes that anyone can compute from the vkey and the public values | SP1 Groth16 proof, 260 bytes |
| `bzprove verify` | run with `--allow-mock`; recomputes the seal | full Groth16 verification; record says `verified`, `cryptographic`, `mode: groth16` |
| Backend checks | all must pass | all must pass |
| What it establishes | the scenario was executed by the guest program and the artifact is intact. It proves nothing to a third party | the statement holds, without revealing the scenario |
| `cryptographic` / `demonstration` | false / true | true / false |

`PROOF_VERIFIED` is set in one place, `ZkService.verify`, and only for a Groth16 artifact that
the separate `bzprove verify` process accepted as cryptographic and that passed every check
below. A mock artifact can at best reach `MOCK_VERIFIED`. Every consumer presents that as a
demonstration: the private findings list (`demonstration: true`), the report summary
(`verification_label: "Demonstration only: mock artifact, not a cryptographic proof"`), the public
registry (`demonstration: true`, `cryptographic: false`), the attestation (verification code 1
instead of 2), the report's limitations, and the model-written summary, which is replaced when it
does not say so.

`PROOF_GENERATED` means an artifact exists and nothing has been verified. `PROOF_FAILED` means a
check failed; the artifact must not be used.

## Independent verification

`bzprove` is not taken on trust. `prooftypes.py` is a second implementation, in Python, of the
statement's hashes and commitments (the same ones as `contracts/src/libraries/ProofTypes.sol` and
`zk/lib/src/hashing.rs`), pinned to the ZK workspace's fixtures by `tests/test_zk.py`. After every
execution and every proof the backend re-derives the public values from the registered pact and
the stored scenario and compares:

| Check | Passes when |
|---|---|
| `public_values_decode` | the public values are exactly 288 bytes in canonical ABI encoding |
| `binding` | chain id, escrow, request id and claimant are the request's |
| `setup_hash` | equals the hash recomputed from the setup initcode and the execution environment |
| `invariants_hash` | equals the hash recomputed from the selectors, tiers and their order |
| `invariant_id` | is the requested, registered invariant |
| `target_code_hash` | equals the pact's |
| `exploit_commitment` | equals `keccak256(abi.encode(salt, transactions))` of the stored scenario |
| `program_vkey` | the artifact names the guest program this `bzprove` binary embeds |
| `escrow_program_vkey` | and that is the escrow's immutable `PROGRAM_VKEY` |
| `mock_seal` or `groth16_shape` | the proof bytes have the shape their mode claims: a mock seal and a Groth16 proof must never be confused |
| `cli_verification` | the separate `bzprove verify` process accepted the artifact in that mode |

An execution passes only when `bzprove` reports that the statement holds **and** the first seven
checks pass; otherwise the status is `REQUIRES_HUMAN_REVIEW`. A proof is verified only when all
of them pass. The checks are stored with the finding and shown to the controller:

```json
"verification": {
  "status": "MOCK_VERIFIED", "label": "Demonstration only: mock artifact, not a cryptographic proof",
  "mode": "mock", "cryptographic": false, "demonstration": true,
  "note": "mock artifact requested (demonstration only, not a proof)",
  "checks": [
    { "name": "public_values_decode", "passed": true, "detail": "288 bytes, canonical ABI encoding" },
    { "name": "binding", "passed": true,
      "detail": "chain 31337, escrow 0xcf7ed3acca5a467e9e704c703e8d87f634fb0fc9, request 1, claimant 0xa0ee7a142d267c1f36714e4a8f75612f20a79720" },
    { "name": "setup_hash", "passed": true, "detail": "0x84e4bbc5e00b0b4d93dbeed13fb34b4a911d180f596e42a2b01b3da2b0f8e220" }
  ],
  "public": { "exploit_commitment": "0x54ceb8ab…88ff", "finding_leaf": "0x0871c602…b852", "invariant_id": 1,
              "program_vkey": "0x00c831c5…6cf2", "proof_system": "mock" }
}
```

After disclosure anyone can repeat the verification of a published artifact; see
[disclosure-policy.md](disclosure-policy.md#checking-a-published-finding).

## Delivery

When every finding has been through the agent, `Marketplace._deliver` builds three things and
commits them in one transaction. The procedure is identical for an audit that found nothing.

**Findings tree.** The exploit commitments of the findings whose status is `PROOF_VERIFIED` or
`MOCK_VERIFIED` go to `bzprove findings-tree`, which pads the tree with random leaves to a fixed
size of 32. The returned document lists every leaf and is stored in the vault, because it shows
which leaves are real. Each proven finding gets `in_tree: true` and its Merkle path.

**Report.** `reports.build` assembles two parts from the agents' finding packages:

| Part | Contents | For |
|---|---|---|
| Summary (`breachzero.report.summary/1`) | request and target identifiers, totals, findings by tier, and per finding: title, category, affected locations, track, tier, invariant name, verification status and label, fix status; the standing limitations | publication at disclosure |
| Technical (`breachzero.report.technical/1`) | per finding: analysis, mapping, verification with checks, remediation report with diff, human-review notes, summary paragraph; the run record | the controller only |

Each part is hashed over a canonical JSON encoding (sorted keys, compact separators). With a
fresh 32-byte salt:

```
reportCommitment = keccak256(abi.encode(summaryHash, technicalHash, salt))
runHash          = keccak256(canonical(run record))     run record: request, per-finding run ids,
                                                        model usage and status, prover vkey, nonce
```

The run record carries a random 32-byte nonce. Without it, the record of an audit with no
findings would consist of public values only (the request id and the prover build), and anyone
could recompute its hash and compare it with the on-chain `runHash` to learn that an audit was
clean. The nonce is kept in the technical report, so the hash can still be opened.

**Commit.** The operator sends `commitReport(id, reportCommitment, findingsRoot, runHash)`. The
hashes are stored in the report row; the summary, the technical part, the salt and the tree go
to the vault.

```json
{ "kind": "audit", "key": "audit:803ea7607a37", "status": "finished", "attempt": 1,
  "started_at": "2026-11-28T15:41:58+00:00", "finished_at": "2026-11-28T15:42:10+00:00",
  "result": { "findings": 3, "delivered": {
      "tx": "0xc1ba8d08d5b230ca9d8fba6f19d4a871f60a9586c57e27980c7bcacfb6fe7fd5",
      "commitment": "0xed95ae92c30cfc1f8b240324a9372594bf4b69da1c6ab48a2b0b9630b91a2a40",
      "findings_root": "0xd3deb9f30b004455eeaab9ada793d111d10c031c32e6626ad77118a88bcabbce" } } }
```

From here the escrow phase is `DELIVERED` and the public phase is `REPORT_COMMITTED`. The
controller reads the result through three private routes:

| Route | Returns |
|---|---|
| `GET /api/market/controller/{rid}/findings` | one row per finding: title, track, statuses, tier, `needs_review`, disclosure requirements, summary |
| `GET /api/market/findings/{rid}/{fid}/private` | the full agent state, the scenario plan, the patch and the regression test; not the salt or the encoded calldata |
| `GET /api/market/reports/{rid}/private` | both parts of the report with their hashes |

```json
{ "id": "f-390d72c55c1f",
  "title": "Loyalty rebate is paid out of the shared pool without reducing any liability",
  "audit_severity": "critical", "category": "economic-logic",
  "affected": ["DemoCommunityVault.claimLoyaltyRebate"], "source": "fixture:demo-vault",
  "track": "zk", "zk_status": "MOCK_VERIFIED", "fix_status": "locally_tested",
  "tier": 4, "tier_name": "critical", "agent_status": "finished", "stage": "report",
  "needs_review": 0, "demonstration": true, "disclosure_approved": false, "disclosed": false,
  "in_tree": true }
```

## Limitations

- **What was verified.** The whole path in this document runs in `tests/test_market_e2e.py` and
  in the live run the examples were captured from, with the real `bzprove` and `forge`, on the
  mock path. On the development machine Groth16 proving was not feasible: `bzprove env` reported
  that Docker was limited to 7.8 GiB against about 14 GiB needed for the Groth16 wrap, that the
  circuit artifacts were not installed with too little free disk to unpack them, and that 16 GiB
  of memory is only the documented minimum. No real Groth16 proof was produced, so the
  `PROOF_VERIFIED` branch and the Groth16 escrow are implemented but have not been exercised end
  to end by this backend. See [zk-proof-generation.md](zk-proof-generation.md#hardware).
- The end-to-end test and the captured run had the pipeline switched off; their findings came
  from the fixture seed. The pipeline as a source of marketplace findings is not covered by a
  test.
- A report is delivered once per request. A finding added after delivery is not a leaf of the
  committed tree and can only be published as attested.
- Running the agent again on a finding whose run had finished starts a new run with a new salt.
  After delivery the new commitment is not in the committed tree, so the escrow would reject that
  finding's proof. Do not re-run a delivered ZK finding. (Read from the code; no test covers it.)
- The tree holds at most 32 findings, and the escrow pays one finding per invariant per request
  ([audit-escrow.md](audit-escrow.md#money)): a second finding mapped to the same invariant is
  refused when it is submitted.
- Proving is serialised, and a Groth16 proof may run for up to `BZPROVE_PROVE_TIMEOUT` inside the
  audit job.
