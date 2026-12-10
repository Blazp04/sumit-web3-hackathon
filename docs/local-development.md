# Local development

This document covers running the application layer on one machine: what to install, the two ways
to get a local chain with the contracts on it, the environment for a run without a model (the
scripted provider) and with a real one, starting the API and the web app, running the tests, a
walkthrough of the demo flow from an empty chain to a settled request, the reference table of
backend environment variables, and troubleshooting. The ZK toolchain and the contracts have their
own guide in [development-setup.md](development-setup.md).

## Prerequisites

| Tool | Needed for |
|---|---|
| Python 3.11 or newer, `uv` | the backend (`pyproject.toml`) |
| Node.js and npm | the web app in `web/` |
| Foundry (`forge`, `anvil`, `cast`) | the local chain, building contracts, the agent's working copies |
| `bzprove`, built | every proof-related step; see [development-setup.md](development-setup.md#first-build) |
| Compiled contracts in `contracts/out/` | the escrow ABI and the dev chain's deployment (`cd contracts && forge build`) |
| `jq`, `curl` | the shell examples in these documents |
| Slither, Mythril, Echidna, Medusa | only when the audit pipeline feeds findings (`BREACHZERO_MARKET_PIPELINE=tools`) |

No model credentials are needed for the demo: the scripted provider stands in for the model.

## Install

```bash
uv venv --python 3.12 && uv pip install -e ".[dev]"
npm --prefix web install
cd contracts && forge build && cd ..
cd zk && cargo build --release -p bzprove && cd ..      # 10 to 20 minutes the first time
.venv/bin/breachzero market status
```

`market status` prints what the marketplace will use: the deployment manifest and whether its
node answers, both escrow addresses, whether the operator can sign, whether `bzprove` is built
and whether this machine can produce a Groth16 proof, and the model provider.

## A local chain, two ways

The backend needs an EVM chain with the escrow deployed and a manifest that says where. Both
options are Anvil with chain id 31337, the same contract set and the same ten development
accounts ([local-blockchain.md](local-blockchain.md#accounts)).

| | `scripts/local/` | `breachzero market dev-chain` |
|---|---|---|
| Port | 8545 | 8546 (`--port`) |
| Deployed by | `contracts/script/Deploy.s.sol` | the same compiled artifacts from `contracts/out`, sent from Python |
| Manifest | `contracts/deployments/31337.json`, the backend's default | `runs/market/dev/31337.json` (`--manifest`); point the server at it with `BREACHZERO_DEPLOYMENT` |
| Database | the default `runs/breachzero.db` | its own `runs/market/dev/breachzero.db`, emptied at every start |
| Lifetime | background process; save, restore, warp and reset commands | foreground; gone with Ctrl+C |
| Use it for | work on contracts and proofs, the shell demo | running the app and its demo without touching the other chain |

**Option 1: the scripts.** Documented in [local-blockchain.md](local-blockchain.md).

```bash
scripts/local/chain.sh start      # anvil on 127.0.0.1:8545
scripts/local/deploy.sh           # deploys, writes contracts/deployments/31337.json
```

**Option 2: the private dev chain.**

```bash
.venv/bin/breachzero market dev-chain
```

It starts Anvil, deploys the contracts with the verification key of the `bzprove` you built,
writes the manifest, and prints the command to start the app against it. It leaves port 8545 and
the other manifest alone.

A database belongs to one chain history, because it holds the index of that chain's events. Every
`dev-chain` start is a new chain, which is why it gets a fresh database. If the node behind a
database is restarted without it, the backend notices that the block it last indexed is gone or
different and reports that instead of serving stale requests (see
[troubleshooting](#troubleshooting)).

Everything on these chains is local: the accounts come from Anvil's public mnemonic, the token is
a test token, and the operator signs with the node's own unlocked account, so no key is
configured.

## Environment

The server reads its configuration from environment variables. `.env.example` at the project
root lists most of them with comments; the server does not load a `.env` file itself, so export
the variables in the shell (or the process manager) that starts it. JSON-valued variables need single
quotes in a shell.

**Without a model: the scripted provider.**

```bash
export AI_PROVIDER=scripted
export BREACHZERO_MARKET_PIPELINE=none     # findings come from the fixture's seed file
```

The scripted provider is a canned playbook for the DemoCommunityVault fixture. Scenarios are
still executed by `bzprove` and fixes still built and tested by `forge`; only the model's
decisions are canned, and runs made with it are labelled `scripted`
([llm-providers.md](llm-providers.md#the-scripted-provider)).

**With a real provider.** Any OpenAI-compatible endpoint; the example is OpenRouter.

```bash
export AI_PROVIDER=openai-compatible
export AI_BASE_URL=https://openrouter.ai/api/v1
export AI_API_KEY=sk-or-...
export AI_MODEL=deepseek/deepseek-v4.1-flash
# Optional. Each also needs the controller's consent on the request; without them a hosted
# model gets finding metadata only and proposes no fix.
export AI_SEND_SOURCE_CONTEXT=true
export AI_SEND_EXPLOIT_CONTEXT=true
```

Other providers, self-hosted endpoints and every `AI_*` variable are in
[llm-providers.md](llm-providers.md). The provider can be changed between runs without touching
anything else.

## Start the API and the web app

Against the dev chain (the command `dev-chain` prints, with absolute paths):

```bash
BREACHZERO_DEPLOYMENT=runs/market/dev/31337.json BREACHZERO_DB=runs/market/dev/breachzero.db \
  AI_PROVIDER=scripted BREACHZERO_MARKET_PIPELINE=none .venv/bin/breachzero serve --port 8788
```

Against the `scripts/local` chain nothing has to be set for the chain, because its manifest and
the default database are the defaults:

```bash
AI_PROVIDER=scripted BREACHZERO_MARKET_PIPELINE=none .venv/bin/breachzero serve      # port 8787
```

`breachzero serve` binds `127.0.0.1` and serves the API under `/api`, plus the built web app from
`web/dist` when it exists (`npm --prefix web run build`). For front-end work run the Vite dev
server, which proxies `/api` to the API:

```bash
npm --prefix web run dev                                        # http://127.0.0.1:5174 -> API on :8787
BREACHZERO_API=http://127.0.0.1:8788 npm --prefix web run dev   # ... -> the dev-chain server
```

Check that the pieces see each other:

```bash
curl -s http://127.0.0.1:8788/api/market/config | jq '{chain: .chain | {chain_id, escrow, escrow_kind, can_sign, program_vkey_matches}, prover: .prover.available, llm: .llm.model}'
```

```json
{ "chain": { "chain_id": 31337, "escrow": "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9",
             "escrow_kind": "mock", "can_sign": true, "program_vkey_matches": true },
  "prover": true, "llm": "scripted-playbook" }
```

## Run the tests

```bash
.venv/bin/pytest
```

| File | Covers | Needs |
|---|---|---|
| `tests/test_llm.py` | settings, both adapters, fallbacks, errors, retries, usage | nothing (mock transport) |
| `tests/test_auth.py` | SIWE, nonces, cookie, roles, the console guard, the vault | nothing |
| `tests/test_controller.py` | controller evidence and policy; operator key signing; chain-reset detection | `anvil`, `bzprove`, `contracts/out` for the chain tests |
| `tests/test_zk.py` | the Python hash mirror, the `bzprove` wrapper and statuses, pact, scenario validation | `bzprove`, `zk/fixtures`, `contracts/out` |
| `tests/test_agent.py` | data minimisation, tool authorization, statuses from tools, fallback, resume | `bzprove`, `forge`, `contracts/out` |
| `tests/test_market_e2e.py` | the whole flow through the HTTP API, two requests side by side | `anvil`, `forge`, `bzprove`, `contracts/out` |

Tests that need a missing tool are skipped, not failed. The end-to-end test starts its own Anvil
on a free port with a temporary database, so it does not touch either local chain. With every
tool installed the suite reported 112 passed and 6 skipped in just under four minutes when this
was written; the six are the PostgreSQL variants of the store tests, which run only with
`BREACHZERO_TEST_DATABASE_URL` set. The remaining
files (`test_pipeline_scripted.py`, `test_policy.py`, `test_server.py`, `test_store.py`,
`test_monitor_detectors.py`) belong to the pre-existing audit and monitoring features. The
contract and prover suites are separate ([testing.md](testing.md)).

## The demo flow

`examples/market/seed_demo.py` walks the whole flow through the HTTP API of a running server and
plays every actor. Wallets sign in with Sign-In with Ethereum, "wallet" transactions are sent
through the node's unlocked accounts, and the operator steps go through the API. It refuses any
chain other than 31337 on a loopback RPC.

```bash
.venv/bin/breachzero market dev-chain                                     # terminal 1
BREACHZERO_DEPLOYMENT=runs/market/dev/31337.json BREACHZERO_DB=runs/market/dev/breachzero.db \
  AI_PROVIDER=scripted BREACHZERO_MARKET_PIPELINE=none \
  .venv/bin/breachzero serve --port 8788                                  # terminal 2
.venv/bin/python examples/market/seed_demo.py --api http://127.0.0.1:8788 # terminal 3
```

It leaves three requests in different phases (`--only-first` stops after the first).

**Request 1, the complete flow, ends settled.**

| # | Actor | Step | See |
|---|---|---|---|
| 1 | requester | signs in, creates a draft for `fixture:demo-vault` (goal 1,000 mUSDC), sends `createRequest`, confirms | [marketplace.md](marketplace.md#creating-a-request) |
| 2 | controller, operator | controller signs the challenge; the operator attests (a fixture has no repository to hold a file); the backend sends `setController` | [marketplace.md](marketplace.md#controller-verification) |
| 3 | controller | prepares the pact, signs it, sends `registerPact`, confirms: `inv_solvent` (critical), `inv_feeRecipientUnchanged` (high), `inv_feeWithinBounds` (medium) | [marketplace.md](marketplace.md#the-scope-pact) |
| 4 | donors A and B | approve and donate 600 and 400 mUSDC; the request is funded | [marketplace.md](marketplace.md#funding) |
| 5 | operator | starts the audit and waits for the job. Three findings: two on the ZK track, `MOCK_VERIFIED` with fixes `locally_tested`; one attested. The public view shows the phase and the commitments only | [audit-workflow.md](audit-workflow.md) |
| 6 | controller | acknowledges on-chain; approves each fix, reports it deployed, approves disclosure. The operator attests the design finding and the controller waives its fix | [remediation-workflow.md](remediation-workflow.md#the-status-ladder) |
| 7 | operator | calls `disclose` before the embargo ends (nothing is published), moves the clock 31 days, calls it again: findings published, summary revealed, one finding verified independently | [disclosure-policy.md](disclosure-policy.md#publishing) |
| 8 | operator, donors | moves the clock 4 days, finalizes, settles, triggers the payouts (rewards and the base fee); donors claim refunds. The escrow reports base fee 300, rewards 550, 150 returned | [marketplace.md](marketplace.md#finalization-settlement-and-payouts) |

In step 6 the script reports a placeholder address as the deployment. That is enough for the
`deployed` status the disclosure rule asks for; it would not pass `verify-deployments`.

**Request 2** runs steps 1 to 5 (funded with 1,000 mUSDC from one account) and stops with the
report delivered, waiting for the controller. **Request 3** is opened, has a verified controller
and is 60% funded, with no scope registered yet.

Look at the result:

```bash
API=http://127.0.0.1:8788
curl -s $API/api/market/requests | jq '.[] | {id, title, phase, demonstration, bps: .funding.bps}'
curl -s $API/api/market/registry/$(curl -s $API/api/market/config | jq -r .chain.demo_target) \
  | jq '.findings[] | {title, tier_name, track, verification_label, fix_status}'
```

The script prints the page addresses of each request (`/fund/<id>`, `/fund/<id>/controller`,
`/registry/<target>`); [frontend.md](frontend.md) says which of them the web app serves. To act
as one of the actors by hand, sign in from a shell as shown in
[authentication.md](authentication.md#signing-in-from-a-shell) or pick a local development
account in the web app's wallet dialog.

The chain's clock only moves forward. After the script, request 1 has pushed it 35 days ahead; to
start over, stop and restart `dev-chain`.

## Backend environment variables

The `AI_*` variables are in [llm-providers.md](llm-providers.md#environment-variables). The rest:

| Variable | Default | Purpose | Details |
|---|---|---|---|
| `BREACHZERO_DEPLOYMENT` | `contracts/deployments/31337.json` | deployment manifest | [backend-architecture.md](backend-architecture.md#chain-service-and-event-index) |
| `BREACHZERO_RPC_URL` | the manifest's `rpcUrl` | RPC endpoint override | same |
| `BREACHZERO_CHAINS` | `31337` | chain ids the backend may serve | same |
| `BREACHZERO_OPERATOR_KEY` | none; the node's unlocked account on the local chain | signs operator transactions elsewhere | same |
| `BREACHZERO_OPERATORS` | empty | extra operator addresses, comma-separated | [authentication.md](authentication.md#roles) |
| `BREACHZERO_ARBITERS` | empty | extra arbiter addresses | same |
| `BREACHZERO_CLAIMANT` | the manifest's `claimant` role, else the operator | reward recipient fixed at audit start | [audit-workflow.md](audit-workflow.md#starting-the-audit) |
| `BREACHZERO_VAULT_KEY` | none; a key file at `runs/market/.vault.key` outside production | Fernet keys for private data, newest first | [backend-architecture.md](backend-architecture.md#the-vault) |
| `BREACHZERO_ENV` | unset | `production`: vault key mandatory, `Secure` cookie | same |
| `BREACHZERO_COOKIE_SECURE` | `false` | force the `Secure` cookie flag | [authentication.md](authentication.md#session-and-cookie) |
| `BREACHZERO_SESSION_TTL` | `604800` | session lifetime in seconds | same |
| `BREACHZERO_SIWE_DOMAINS` | unset: only a loopback host is accepted | domains a sign-in message may name; required for a public deployment | [authentication.md](authentication.md#domain-and-origin-checks) |
| `BREACHZERO_ALLOWED_ORIGINS` | empty | extra origins for state-changing requests | same |
| `BREACHZERO_REQUIRE_AUTH` | `false` | operator session for the console routes | [authentication.md](authentication.md#the-operator-console-breachzero_require_auth) |
| `BREACHZERO_PROOF_MODE` | `auto` | `auto`, `groth16`, `mock`, `execute` | [audit-workflow.md](audit-workflow.md#which-proof-mode-runs) |
| `BREACHZERO_AUTO_START` | `true` | start the audit when a request is funded, verified and scoped | [audit-workflow.md](audit-workflow.md#starting-the-audit) |
| `BREACHZERO_MARKET_PIPELINE` | `tools` | `tools`, `ai` or anything else for off | [audit-workflow.md](audit-workflow.md#how-findings-enter) |
| `BREACHZERO_REPO_ROOTS` | `examples/` and `runs/market/repos/` | directories a local repository may be under | [remediation-workflow.md](remediation-workflow.md#isolated-working-copies) |
| `BREACHZERO_ALLOW_GIT` | `false` | allow fetching public repositories and their `.breachzero.json` | same, [marketplace.md](marketplace.md#controller-verification) |
| `BREACHZERO_SOURCIFY` | `false` | allow Sourcify lookups as supporting evidence | [marketplace.md](marketplace.md#controller-verification) |
| `BREACHZERO_PUBLIC_URL` | unset | public base URL; when set, the report's address is published on-chain after the reveal | [disclosure-policy.md](disclosure-policy.md#report-commitment-and-reveal) |
| `BREACHZERO_EAS_ENABLED` | `false` | use real EAS instead of the local adapter | [disclosure-policy.md](disclosure-policy.md#the-attestation-adapter) |
| `BREACHZERO_EAS_RPC_URL`, `BREACHZERO_EAS_SCHEMA_UID`, `BREACHZERO_EAS_KEY` | none | required with EAS enabled | same |
| `BREACHZERO_EAS_CHAIN_ID` | `84532` | chain EAS is on | same |
| `BREACHZERO_EAS_CONTRACT` | `0x4200000000000000000000000000000000000021` | EAS contract address | same |
| `BZPROVE_BIN` | `zk/target/release/bzprove` | prover binary | [audit-workflow.md](audit-workflow.md#how-bzprove-is-invoked) |
| `BZPROVE_SCRATCH` | `runs/market/zk-scratch` | scratch directory for the `breachzero market` commands; the server always uses that path | same |
| `BZPROVE_TIMEOUT` | `180` | seconds for every command except a Groth16 proof | same |
| `BZPROVE_PROVE_TIMEOUT` | `7200` | seconds for a Groth16 proof | same |
| `BZPROVE_MAX_MEMORY_MB` | unset | address-space limit for the prover process | same |

From the pre-existing app: `DATABASE_URL` (PostgreSQL instead of SQLite), `BREACHZERO_DB`
(SQLite path, default `runs/breachzero.db`), `BREACHZERO_API` and `PORT` for the Vite dev server.
The web app reads one optional build-time variable, `VITE_WALLETCONNECT_PROJECT_ID`
([frontend.md](frontend.md#wallet-stack)).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `/api/market/config` has `"chain": null`; pages say the chain is not available | no manifest, the node is not running, or its chain id is not in `BREACHZERO_CHAINS`. `breachzero market status` says which |
| `"chain_problem": "the chain at ... is not the one this database indexed ..."` and an empty request list | the local node was restarted, so the database describes a chain that no longer exists. Start with a fresh database (`BREACHZERO_DB`), or restore the chain state it belongs to (`scripts/local/chain.sh restore`) |
| `bzprove was not found ... (E_PROVER_NOT_BUILT)` | build it (`cargo build --release -p bzprove` in `zk/`) or set `BZPROVE_BIN` |
| `"program_vkey_matches": false` | the escrow was deployed for another build of the guest. Redeploy; both deploy paths take the key from the current `bzprove` |
| Sign-in fails with "this message was issued for X, not for this site" | the message's domain is not the host the request went to. `127.0.0.1` and `localhost` are different names; use one consistently |
| Sign-in fails with `503` "sign-in is not configured for this address" | the app is opened under a name that is not a loopback host (a LAN address, a tunnel, a domain). Set `BREACHZERO_SIWE_DOMAINS` to that name |
| `403 cross-site request refused` | `Origin` and `Host` differ (a proxy rewrote one). Set `BREACHZERO_ALLOWED_ORIGINS` |
| The audit does not start by itself | it needs a verified controller, a registered pact and a funded request, `can_sign: true`, and `BREACHZERO_AUTO_START` not switched off. `POST .../start-audit` as an operator says what is missing |
| Findings end as `REQUIRES_HUMAN_REVIEW` with a `configuration` or `authentication` error on the analysis stage | the provider settings; `breachzero market status` shows "not configured", a wrong key shows at the first request |
| The audit job takes minutes and adds tool findings | the audit pipeline is on. Use `BREACHZERO_MARKET_PIPELINE=none` for the demo |
| A job is `interrupted` | the server stopped while it ran. Start it again; an agent run continues after its last completed stage |
| `stored data could not be decrypted with the configured vault key` | the vault key changed. Keep the old key in the `BREACHZERO_VAULT_KEY` list, or go back to the original `runs/market/.vault.key` |
| `the escrow ABI has no struct-returning getRequest()` or a missing artifact | `contracts/out` is stale or absent: `cd contracts && forge build` |
| Port already in use | `breachzero serve --port`, `breachzero market dev-chain --port`, `PORT=... npm --prefix web run dev` |

Chain and prover problems below this layer are in [troubleshooting.md](troubleshooting.md).

## Limitations

- **Mock proofs only.** On the development machine Groth16 proving was not feasible (not enough
  memory for Docker and not enough free disk for the SP1 Groth16 wrap), so the tested end-to-end
  path, the demo script and every example in these documents use the mock path. No real Groth16
  proof was produced. Mock artifacts are labelled as demonstrations everywhere.
- **No live model.** Neither adapter has been exercised against a live provider: there was no API
  key in the test environment. The OpenAI-compatible and Anthropic adapters are tested against a
  mock transport and a stand-in client; the agent is tested with scripted stand-ins.
- **Local chain only.** Everything here runs on chain 31337. Other chains need
  `BREACHZERO_CHAINS`, a manifest and `BREACHZERO_OPERATOR_KEY`, and have not been exercised. The
  real EAS backend has not been exercised either.
- **One process.** Run a single API process; jobs and the event watcher live in it
  ([backend-architecture.md](backend-architecture.md#limitations)).
