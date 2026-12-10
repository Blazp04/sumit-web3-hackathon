# BreachZero: ZK proof infrastructure, local blockchain and community escrow

This folder documents the proving pipeline (`zk/`), the Foundry project (`contracts/`) and the
local environment scripts (`scripts/local/`). Everything here runs against a local Anvil chain
(chain id 31337) and purpose-built demonstration contracts. Nothing in it talks to a public
network.

| Document | What it covers |
|---|---|
| [development-setup.md](development-setup.md) | Tools to install, first build, one-command demo |
| [local-blockchain.md](local-blockchain.md) | Anvil configuration, accounts, deploy, seed, reset, save and restore |
| [smart-contracts.md](smart-contracts.md) | Contract map, verifiers, demo fixture, deployment manifest |
| [audit-escrow.md](audit-escrow.md) | Request lifecycle, funding, rewards, disclosure, settlement |
| [zk-architecture.md](zk-architecture.md) | The proven statement, the isolated EVM, guest and host layout |
| [proof-public-values.md](proof-public-values.md) | Public values, hashes and commitments, what stays private |
| [zk-proof-generation.md](zk-proof-generation.md) | `bzprove` commands, JSON schemas, error codes, hardware |
| [backend-integration.md](backend-integration.md) | How the Python backend drives `bzprove` and the escrow |
| [testing.md](testing.md) | Test suites, what each one proves, mock versus real |
| [troubleshooting.md](troubleshooting.md) | Common failures and their fixes |
| [firewall.md](firewall.md) | The contract firewall: the five layers, what a withdrawal goes through, how to run it, what it does not do |
| [firewall-contracts.md](firewall-contracts.md) | The on-chain guard, its configuration, caps, attestations, holds, extensions, gas, the review, known limits |
| [firewall-services.md](firewall-services.md) | Screener, verdict service, guardian, audit-to-guard pipeline, HTTP API, CLI, environment |

## Status in one paragraph

The local chain, the contracts, the guest, the `bzprove` CLI and the end-to-end demo all work, and
the SP1 guest executes the demo scenarios (about 0.5 million cycles each). The mock proof path is
complete and used by the integration tests and the demo. The real Groth16 path is implemented
end to end (proving, off-chain verification, the vendored on-chain verifier, a second escrow
wired to it, and a fixture-driven Foundry test), but **no real Groth16 proof has been generated
yet**: the development machine does not meet SP1's requirements. See
[zk-proof-generation.md](zk-proof-generation.md#hardware) for the exact numbers and the one
command that closes the gap on suitable hardware.
