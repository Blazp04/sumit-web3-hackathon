# Backend architecture

This document maps the application layer of the community-audit marketplace: the three packages
under `src/breachzero/` (`llm`, `aiagent`, `marketplace`), the data model with its split between
readable and encrypted parts, how long-running work is run as jobs, how the backend sees the
escrow through the chain service and its event index, how all of it is mounted into the FastAPI
app that already existed, and where the security boundaries are. Cross-cutting limitations are
collected at the end.

```
web (React) ──/api──▶ FastAPI app                      server/app.py  create_app()
                        ├─ /api/runs, /api/monitor, /api/system        the operator console (pre-existing)
                        └─ /api/auth/*, /api/market/*                  marketplace/api.py  mount()
                                     │
                              Marketplace                              marketplace/service.py
      ┌──────────┬──────────────┬────┴───────┬────────────┬───────────────┐
   auth.py   permissions.py  controller.py  chain.py     jobs.py      db.py + crypto.py
   SIWE      roles           evidence       escrow RPC,  worker       market_* tables,
   sessions                                 event index  threads      vault
                                     │
              aiagent/  finding agent ──▶ llm/  provider ──▶ hosted or local model
                                     │
              zkprove.py ──▶ bzprove (subprocess)          sources.py, remediation.py ──▶ forge
              pact.py · scenario.py · prooftypes.py        (private working copies)
```

## Module map

| Package | File | Responsibility |
|---|---|---|
| `llm/` | `config.py` | `LLMSettings` from the `AI_*` variables |
| | `base.py`, `types.py`, `errors.py` | `LLMProvider` interface, retries, structured output, usage ledger; request and response types; typed errors |
| | `openai_compat.py`, `anthropic_adapter.py`, `scripted.py` | the three adapters |
| | `factory.py`, `pricing.py` | `build_provider`, `register_adapter`; cost estimates |
| `aiagent/` | `workflow.py`, `loop.py` | the ten-stage `FindingAgent`; how a model runs inside one stage |
| | `tools.py`, `prompts.py` | tool registry and `RunContext`; one system prompt per stage |
| | `policy.py` | what may be sent to a hosted model; `scrub` |
| | `models.py`, `report.py` | schemas, `AgentState`, `PrivateBundle`; the finding package and summary check |
| | `sources.py`, `remediation.py` | repository snapshots, working copies; the fix checker |
| | `scripted.py` | the playbook behind `AI_PROVIDER=scripted` |
| `marketplace/` | `service.py`, `api.py` | `Marketplace` (all application logic); the HTTP routes |
| | `models.py` | statuses, roles, and the `bzprove` wire models |
| | `db.py`, `crypto.py` | `MarketStore` over the shared database; the vault |
| | `auth.py`, `permissions.py`, `controller.py` | SIWE sessions; roles; controller verification |
| | `chain.py`, `devchain.py` | escrow reads, operator transactions, event index; a throwaway local chain |
| | `pact.py`, `scenario.py` | the scope pact; scenario encoding and validation |
| | `zkprove.py`, `prooftypes.py` | the `bzprove` wrapper and statuses; the Python mirror of the statement hashes |
| | `disclosure.py`, `reports.py`, `attest.py` | phases and publishing requirements; report parts and commitment; attestations |
| | `jobs.py` | `JobManager` |

Dependencies point one way: `marketplace/service.py` drives the agent; `aiagent` uses `llm` and
the pure parts of `marketplace` (`models`, `pact`, `scenario`, `zkprove`). Nothing in `aiagent`
or `llm` imports `chain.py`, so no model-driven code path can sign or send a transaction.

## How it plugs into the existing app

`create_app()` in `server/app.py` builds one `Marketplace` on the same `Store` as the audit runs
and the monitor, keeps it at `app.state.market`, and calls `mount(app, market)`.

`Marketplace.__init__` wires the pieces: the state directory `runs/market/`, `MarketStore` with
the vault, the chain service (or `None`), the prover, `AuthService`, `Permissions`,
`ControllerService` and `JobManager`. A missing or broken deployment manifest logs a warning and
leaves the chain off; it does not stop the app. Without a chain the public pages still answer
(`/api/market/config` has `"chain": null`, the request list is empty) and anything that needs the
escrow returns `503`.

When a chain is configured, a watcher thread calls `Marketplace.sync()` every three seconds and
is stopped with the app. The marketplace reuses the app's event machinery: `events.emit` inside a
job is captured into an `EventLog`, stored in the shared `events` table and served over the same
SSE helper as audit runs.

| Routes | Purpose | Caller |
|---|---|---|
| `/api/auth/*` | wallet sign-in ([authentication.md](authentication.md)) | anyone |
| `GET /api/market/config`, `/requests`, `/requests/{rid}`, `/contributions/{rid}`, `/registry/{target}`, `/reports/{rid}/summary`, `/findings/{rid}`, `/findings/{rid}/{fid}/verify`, `/zk/status`, `POST /zk/verify` | public state | anyone |
| `POST /api/market/requests`, `/requests/{rid}/...` | create, confirm, start, disclose, finalize, settle, withdraw | signed in |
| `/api/market/controller/{rid}/...` | verification, pact, consent, private dashboard | signed in |
| `/api/market/findings/{rid}/...`, `/reports/{rid}/private` | private findings, fix review, disclosure approvals | signed in |
| `/api/market/jobs/{id}`, `/events`, `/stream` | job progress | controller of the job's request, operators |
| `POST /api/market/dev/time-travel` | move the local chain's clock | operators, local chain only |

A route without a session dependency is public and returns only what the service's public
methods return. Every other route resolves the caller from the cookie and leaves the role check
to the service method. State-changing routes also require a same-origin request. Errors become
`{"detail": "..."}` with the status the service chose; a chain error is `503` when the node is
unreachable and `409` when the escrow rejected a call.

## Data model

The marketplace tables live in the application's database: PostgreSQL when `DATABASE_URL` is set,
otherwise SQLite at `runs/breachzero.db`.

| Table | Holds |
|---|---|
| `market_docs` | every marketplace record: `kind`, `id`, `request_id`, `status`, timestamps, `doc`, `secret` |
| `market_users` | wallet addresses that signed in, with a login count |
| `market_nonces` | SIWE nonces, single use |
| `market_sessions` | SHA-256 of each session token, address, expiry, revoked flag |
| `market_chain_events` | index of the escrow's event log |
| `market_cursors` | last indexed block per escrow |

### What is stored readable and what is sealed

Each `market_docs` row has a `doc` and a `secret`. `secret` holds the sensitive body of a record,
encrypted by the vault. `MarketStore.get` and `list` never return it; `MarketStore.secret`
decrypts it, and its callers must have checked the caller's role first. The split is in the
schema so that a query feeding a public page cannot return private material by accident.
`Marketplace` keeps the same line in code: public methods are built from the chain, the pact and
what a finding carries after disclosure; private methods take a session, check the role, and
only then open `secret`.

`doc` is not all plaintext either. A finding's tier or status, a job's result ("3 findings"), a
request's reported fix deployments: each tells a reader of the database something about an
unpatched contract. For those kinds, `db.py` stores only an allowlist of fields in clear and
seals the rest of the document with the same vault key into a `_sealed` field. `get` and `list`
put the two back together, so the application sees one document and someone reading the table
sees ciphertext.

| Kind | In clear in `doc` | Sealed inside `doc` | `secret` (vault) |
|---|---|---|---|
| `request` | title, repository, commit, target, escrow, on-chain id, draft terms, disclosure options, model consent | reported deployments | |
| `pact` | the whole pact: setup initcode, ABIs, invariants and tiers, hashes, approval state | | |
| `verification` | controller address, challenge nonce, each piece of evidence and its outcome | | |
| `finding` | only what is set at disclosure and public from then on: `disclosed`, `disclosed_at`, `public`, `proof_ref`, `attestations`, `registry_key` | everything else: source key, track, statuses, tier, invariant id, exploit commitment, Merkle path, review and approval records | the finding input (title, description, steps), the agent state, the private bundle (scenario, salt, witness, metrics, artifact, patch) |
| `report` | commitment, findings root, run hash, transactions; after the reveal the summary and salt | summary hash and technical hash | summary, technical part, salt, the full findings tree |
| `job` | `kind`, `key`, `started_at`, `finished_at`, `attempt` | meta, result, error | |

A pact is public by nature: its hashes are registered on-chain. A report's two part hashes stay
sealed because the summary of a clean audit is nearly guessable, and its hash would give that
away. The row's own columns (`kind`, `id`, `request_id`, `status`, timestamps) are in clear; for a
finding `status` is the state of the agent run, not of the finding.

### The vault

`crypto.py` encrypts with Fernet (AES-128-CBC with HMAC-SHA256) through `MultiFernet`.

| Variable | Default | Meaning |
|---|---|---|
| `BREACHZERO_VAULT_KEY` | none | one or more comma-separated Fernet keys, newest first. New data is written with the first; all of them can decrypt |
| `BREACHZERO_ENV` | unset | `production` or `prod` makes the vault key mandatory and the session cookie `Secure` |

```bash
.venv/bin/breachzero market vault-key     # prints a new key
```

On a development machine without the variable, a key file is created at `runs/market/.vault.key`
(mode 0600) on first use, with a warning. In production the app refuses to start without the
variable, because private reports would otherwise be stored under a key nobody chose.

Money is not mirrored in the database. Balances, phases, fees, rewards and refunds are read from
the escrow on every request ([marketplace.md](marketplace.md#where-money-figures-come-from)).

## Jobs

Audits and agent runs take from seconds to hours, so they run as jobs (`jobs.py`).

| Property | Behaviour |
|---|---|
| Persistence | a `job` row is written before the worker thread starts and again when it ends, with `result` or `error`; jobs are never deleted |
| Keys | `audit:<request id>`, `agent:<finding id>` |
| Duplicates | submitting a key that is already running returns the running job and `started: false` |
| History | `attempt` counts how many times the key has been run |
| Failure | an exception ends the job as `failed` with the error text; nothing is retried automatically |
| Restart | at start-up, jobs a previous process left running are marked `interrupted`. They are not re-run silently. The work keeps its own state: an agent run resumes after its last completed stage when the job is submitted again ([ai-agent.md](ai-agent.md#resume)) |
| Progress | events go to the `events` table under the job id, each sealed with the vault key before it is written (type and payload alike), because an agent's progress names findings, invariants and tiers. `GET .../events` returns the history and `GET .../stream?after=<seq>` tails it over SSE, opened for an authorized reader |
| Access | the stream and the job record are private: verified controller of the job's request, and operators |

```json
{ "events": [
    { "seq": 0, "type": "job.started", "id": "job-b3df43ec4cd3", "kind": "audit", "attempt": 1 },
    { "seq": 1, "type": "audit.started", "request": "803ea7607a37", "repo": "fixture:demo-vault" },
    { "seq": 2, "type": "audit.findings", "request": "803ea7607a37", "count": 3, "added": 3 },
    { "seq": 3, "type": "agent.started", "finding": "f-27d26d41e182", "provider": "scripted",
      "model": "scripted-playbook",
      "data_policy": { "provider_external": false, "source_context": true, "exploit_context": true,
                       "witness": false, "notes": [] } }
  ], "closed": true }
```

(The first four of 227 events of one audit job; each also carries a timestamp `t`.)

## Chain service and event index

`chain.py` is the backend's view of the `AuditEscrow` contracts.

| Variable | Default | Meaning |
|---|---|---|
| `BREACHZERO_DEPLOYMENT` | `contracts/deployments/31337.json` | deployment manifest ([local-blockchain.md](local-blockchain.md#deployment-manifest-contractsdeployments31337json)) |
| `BREACHZERO_RPC_URL` | the manifest's `rpcUrl` | overrides the RPC endpoint |
| `BREACHZERO_CHAINS` | `31337` | comma-separated chain ids the backend may talk to; a manifest for another chain is refused |
| `BREACHZERO_OPERATOR_KEY` | none | private key for operator transactions. Read when a transaction is sent; never stored or logged |

The ABI comes from the Foundry artifact `contracts/out/AuditEscrow.sol/AuditEscrow.json`. Struct
field names are read from the ABI rather than repeated in Python, so a field added to the
contract cannot silently shift the values after it.

**Reads.** `request()` returns a request's terms, live state, funding progress, invariant tiers
and the block time. Contributions, refunds, findings and rewards are separate view calls. The
module contains no accounting.

**Transactions.** The backend sends only operator-side calls and payouts anyone may trigger:
`setController`, `startAudit`, `commitReport`, `submitFinding`, `revealReport`,
`publishReportURI`, `finalizeFinding`, `settle`, `withdrawReward`, `releaseBaseFee`. Each is simulated first, sent, and awaited; a revert surfaces the contract's
custom error name. On the local development chain (loopback RPC and chain id 31337) the node's
unlocked operator account signs, so no key is needed. Anywhere else `BREACHZERO_OPERATOR_KEY` is
required. The users' own transactions are never sent by the backend
([marketplace.md](marketplace.md#who-sends-which-transaction)).

**Event index.** `sync_events` pulls new escrow logs into `market_chain_events`. The cursor per
escrow is persisted, inserts are idempotent on `(chain_id, tx, log_index)`, and on a non-local
chain the last six blocks are re-read each time so a short reorganisation cannot leave a hole.

The index belongs to one chain history. Next to the cursor the backend keeps a tag of the last
indexed block's hash. If that block is gone or has another hash (a restarted local node, or a
reorganisation deeper than the window), indexing stops with a `chain_reset` error, because the
stored requests no longer describe the chain. `/api/market/config` then reports
`"chain": null` with the reason in `chain_problem`, and the request list is empty, instead of
serving stale requests.

`Marketplace.sync()` handles each new event exactly once:

| Event | Reaction |
|---|---|
| `RequestCreated` | link the draft whose metadata URI and requester match, or import the request as external |
| `PactRegistered` | mark the stored pact registered when the escrow holds the same hashes and tiers |
| `Funded`, `PactRegistered`, `ControllerVerified` | start the audit if everything is in place and auto-start is on |

The index also answers donor lists, sponsors, refunds and the public timeline. Sync runs from the
watcher and before the public reads that depend on it.

## Security boundaries

| Boundary | How it is held |
|---|---|
| Public and private data | sealed storage; role checks before any `secret` read; public views built from the chain and disclosed data only; a draft is visible to its creator alone ([disclosure-policy.md](disclosure-policy.md)) |
| Identity and roles | the session says who is calling; roles are derived server-side from the escrow and verification records on every request ([authentication.md](authentication.md)) |
| Cross-site requests | `SameSite=Lax`, HttpOnly cookie; state-changing routes compare `Origin` with `Host` |
| The model | acts only through the tool registry; cannot set statuses, prove, verify or reach the chain ([agent-tools.md](agent-tools.md#what-a-model-cannot-do)); a hosted model gets the minimum by default and never the witness |
| The prover | `bzprove` runs as a subprocess with a fixed argument list, a stripped environment, limits and a private scratch directory; its results are re-derived independently |
| Solidity that is compiled and run | only in private working copies that are deleted after the run; path rules, a protected setup contract, `ffi = false`, and a cheatcode scan for agent-written code and for the repository's own tests alike. `forge` and `bzprove` get an environment without keys, RPC URLs or any `BREACHZERO_*` / `AI_*` variable |
| Networks | only chains in `BREACHZERO_CHAINS`; mock artifacts only on chain 31337; time travel only on the local chain; repository fetches, Sourcify and real EAS are off until switched on |
| Money | the escrow holds and computes it; the operator role cannot redirect funds ([audit-escrow.md](audit-escrow.md#roles)) |
| The operator console | loopback by default; `BREACHZERO_REQUIRE_AUTH=true` puts `/api/runs`, `/api/monitor` and `/api/system` behind an operator session |

## Limitations

- **Verified path.** The backend is tested end to end on the mock proof path, on a local chain,
  with the scripted provider (`tests/test_market_e2e.py`, with `test_agent.py`, `test_zk.py`,
  `test_auth.py`, `test_controller.py` and `test_llm.py` for the parts). No real Groth16 proof
  was produced on the development machine ([audit-workflow.md](audit-workflow.md#limitations)).
  No chain other than 31337 has been used, and neither model adapter has been run against a live
  provider.
- **One process.** Jobs are threads of the API process and "interrupted" is decided per process.
  The job manager and the event watcher assume a single backend process.
- **What stays readable on the server.** Requests, pacts and controller verification records
  are stored in clear, as are the status columns and the index of chain events. The directories
  `runs/market/audit-src/`, `pact-builds/` and `repos/` hold copies of repository sources (not
  findings). Working copies and the pipeline's run folder are deleted when their run ends.
- **Operators are trusted.** They can read private findings and reports, attest controllers and
  findings, and hold the key that commits reports.
- **Keys.** There is no command to re-encrypt stored data under a new vault key; old keys must
  stay in `BREACHZERO_VAULT_KEY` for as long as old rows exist. A lost key means lost reports.
- **Little rate limiting.** The two public verification routes share a limit of two checks at
  once and answer `429` to a caller who waits more than ten seconds, and the prover status is
  cached for a minute. Nothing else is throttled: not nonce issuance, not sign-in attempts.
- **`markFailed` has no backend route.** It is wrapped in `chain.py` but nothing calls it; a
  request that missed its deadline is failed from a wallet, which anyone may do.
