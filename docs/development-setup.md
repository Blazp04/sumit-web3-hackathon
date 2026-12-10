# Development setup

## Tools

| Tool | Version used | Needed for | Install |
|---|---|---|---|
| Foundry (`forge`, `anvil`, `cast`) | 1.10.0 | contracts, local chain, scripts | `brew install foundry` or `foundryup` |
| solc | 0.8.39 | pinned in `contracts/foundry.toml`, fetched by forge | automatic |
| Rust (stable) | 1.100.1 (SP1 SDK 6.10.0 needs 1.91.1 or newer) | `bzprove`, tests | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |
| SP1 toolchain (`cargo prove`, `succinct` rustc) | 6.10.0 | building the guest | `curl -L https://sp1up.succinct.xyz \| bash`, then `sp1up --version 6.10.0` |
| `protoc` | 36.2 | build dependency of `sp1-sdk` | `brew install protobuf`, or set `PROTOC` |
| `jq`, `openssl` | any | the scripts in `scripts/local/` | preinstalled on macOS |
| Docker | 29 | only for real Groth16 proving (gnark wrap) | Docker Desktop |

`scripts/local/env.sh` adds `~/.cargo/bin` and `~/.sp1/bin` to `PATH` for the scripts. For your
own shell add them once:

```bash
export PATH="$HOME/.cargo/bin:$HOME/.sp1/bin:$PATH"
```

If `protoc` is not on `PATH`, put a release binary at `zk/.tools/protoc/bin/protoc` (the scripts
pick it up) or export `PROTOC=/path/to/protoc`.

## First build

```bash
cd contracts && forge build && cd ..
cd zk && cargo build --release -p bzprove && cd ..
```

The Rust build compiles the SP1 SDK and then the guest (`zk/program`) for the
`riscv64im-succinct-zkvm-elf` target through `zk/script/build.rs`. Expect 10 to 20 minutes the
first time and about 3 GB in `zk/target`. Later builds take seconds.

The vendored libraries (`vendor/forge-std`, `vendor/openzeppelin-contracts` 5.4.0) are already in
the repository; `contracts/foundry.toml` points at them, so there is no `forge install` step.

## Run everything

```bash
scripts/local/run-all.sh
```

This resets the local chain, deploys, seeds two demo requests, saves the funded state as
`demo-funded`, and runs the whole flow to final payouts with mock proofs. It takes under a minute
once `bzprove` is built. Step by step:

```bash
scripts/local/chain.sh start      # anvil on 127.0.0.1:8545, chain id 31337
scripts/local/deploy.sh           # forge script script/Deploy.s.sol --broadcast
scripts/local/seed.sh             # pact + two funded requests, audit started
scripts/local/demo.sh             # execute, prove (mock), submit, settle, withdraw
scripts/local/chain.sh stop
```

## Run the tests

```bash
(cd contracts && forge test)                       # 137 pass, 4 skipped without a real proof
(cd zk && cargo test --release)                    # 41 pass
```

See [testing.md](testing.md) for what each suite covers.

## Layout

```
contracts/                Foundry project
  src/AuditEscrow.sol       community escrow
  src/MockUSDC.sol          6-decimal test token (chain 31337 only)
  src/demo/                 DemoCommunityVault + DemoVaultSetup (test fixture and its pact)
  src/interfaces/           ISP1Verifier (official)
  src/libraries/            ProofTypes, FindingsTree
  src/verifiers/            LocalMockVerifier, sp1-v6.1.0/ (official Groth16 verifier)
  script/                   Deploy.s.sol, SeedDemo.s.sol, DemoConfig.sol
  test/                     unit, fuzz, invariant, cross-language and real-verifier tests
  deployments/31337.json    written by Deploy.s.sol
zk/                       Rust workspace (pins: SP1 6.10.0, revm 38.0.0)
  lib/                      statement: types, hashing, revm executor, JSON request
  program/                  SP1 guest
  script/                   bzprove CLI
  fixtures/                 request files, mock artifacts and reference vectors for the tests
scripts/local/            chain lifecycle, deploy, seed, demo, fixtures
docs/                     this folder
```
