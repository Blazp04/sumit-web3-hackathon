<p align="center"><img src="web/public/logo-animated.svg" width="120" alt="BreachZero"></p>

# BreachZero

**Get your smart contract attacked before someone else does.** AI agents attack the contract in an
isolated sandbox, every finding comes with a test that proves it, a remediation agent fixes it, and
the fixed version is attacked again until the acceptance criteria pass. BreachZero never claims a
contract is secure: every report lists what was tested, what was found and what remains.

## What it does

- **Audit:** Slither, Mythril, Echidna, Medusa and Foundry plus an AI audit agent, on a local Anvil
  sandbox. Findings must come with a regression test the harness re-runs itself.
- **Request an audit (`/launch`):** a public GitHub repo, the exact branch, folder and commit, and
  who pays: the team, or the community through a public campaign page.
- **Community funding (`/fund`, `/c/:id`):** donations held in an on-chain escrow (`AuditEscrow`),
  paid out when the report is out; findings can be proven with a ZK proof.
- **Protection:** a read-only monitor for deployed contracts, and a firewall: the contract inherits
  `BreachZeroGuard` and marks a function `guarded(...)`, so large or suspicious calls are screened,
  held or paused before money moves.

## AI tools we used

| Tool | What for |
|---|---|
| **Claude Code** (Anthropic) | Building the project: code, contracts, tests, web app, docs and the demo video |
| **T3 Code** | AI coding sessions during development |
| **Claude API** (Anthropic, `claude-opus-5-5`) | Inside the product: the audit agent, the remediation agent, report summaries and alert triage |

The product's agents can also run on any OpenAI-compatible endpoint (OpenRouter, DeepSeek, OpenAI,
self-hosted), or with no model at all in the scripted and tools-only modes
([docs/llm-providers.md](docs/llm-providers.md)).

## Run it

Needs Python 3.11+ with [uv](https://docs.astral.sh/uv/), Node.js 20.19+, and Foundry with the
analysis tools.

```bash
brew install foundry echidna medusa solc-select
uv tool install slither-analyzer --python 3.12
uv tool install mythril --python 3.11 --with "setuptools<70"
uv venv --python 3.12 && uv pip install -e ".[dev]"
npm --prefix web install && npm --prefix web run build
.venv/bin/breachzero serve                       # http://127.0.0.1:8787
```

For the funding marketplace, start the local chain and deploy the contracts first
(`scripts/local/chain.sh start`, then `scripts/local/deploy.sh`). AI agents need
`ANTHROPIC_API_KEY` in `.env`; without it the app runs in the scripted and tools-only modes. A
`GITHUB_TOKEN` in `.env` lifts GitHub's rate limit for the repo lookups.

## Layout

`src/breachzero/` back end and CLI · `contracts/` escrow, firewall and demo contracts ·
`web/` React app · `zk/` proof programs · `docs/` everything in detail

Start with [docs/README.md](docs/README.md); the firewall is in [docs/firewall.md](docs/firewall.md)
and the marketplace in [docs/marketplace.md](docs/marketplace.md).
