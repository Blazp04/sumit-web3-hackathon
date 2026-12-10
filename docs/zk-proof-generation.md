# Proof generation: `bzprove`

`zk/target/release/bzprove`, built with `cargo build --release -p bzprove` in `zk/`.

## Calling convention

- **stdout** carries exactly one JSON document, on success and on failure. Add `--pretty` to
  indent it.
- **stderr** carries diagnostics (one line on failure, SP1 logs while proving).
- **Exit code**: `0` success, `1` the statement or a proof was rejected, `2` bad input, `3` the
  environment cannot do what was asked. Command-line syntax errors are reported by the argument
  parser as plain text on stderr with exit code 2.
- 256-bit integers are decimal strings; addresses, hashes and byte strings are `0x` hex; small
  integers are JSON numbers. Field names are camelCase.

On failure:

```json
{ "success": false, "command": "prove",
  "error": { "code": "E_INVARIANT_NOT_VIOLATED", "message": "…", "details": { } } }
```

## Commands

| Command | Does |
|---|---|
| `execute --input request.json [--engine sp1\|sp1-only\|native]` | Runs the scenario. No proof. |
| `prove --mode mock\|groth16 --input request.json [--output proof.json] [--witness-out w.json] [--metrics-out m.json] [--force]` | Produces a proof artifact. `--mode` is required. |
| `verify --input proof.json [--allow-mock] [--output record.json]` | Verifies an artifact and persists the result. |
| `vkey` | Prints the program verification key and the verifier selectors. |
| `pact --input request.json` | Setup-only run: hashes for the pact and every invariant's initial value. |
| `findings-tree [--finding <commitment>:<invariantId>]… [--size 32] [--output tree.json]` | Builds the padded findings tree. |
| `demo-request --escrow A --claimant A [--scenario solvency\|fee-recipient\|none] …` | Writes the request for the demo fixture. |
| `env` | Reports whether this machine can produce a real Groth16 proof. |
| `dev-stark-check --input request.json [--kind core\|compressed]` | Development only: proves with SP1's STARK prover, verifies, discards. Not zero-knowledge. |

### `execute`

1. Native run of the shared executor. If the statement does not hold you get the precise reason
   and both invariant values, and nothing else runs.
2. The guest ELF runs in the SP1 executor (RISC-V emulation).
3. Both public values must be equal (`E_ENGINE_MISMATCH` otherwise).

`--engine native` stops after step 1 (milliseconds, no cycle count). `--engine sp1-only` skips
step 1, which shows the guest's own rejection (`E_GUEST_REJECTED`).

```json
{
  "success": true, "command": "execute", "mode": "execute", "engine": "sp1",
  "cryptographic": false, "proof": null,
  "statementHolds": true, "invariantBefore": "holds", "invariantAfter": "violated",
  "requestId": "1", "chainId": 31337, "escrow": "0x…", "claimant": "0x…", "invariantId": 0,
  "targetCodeHash": "0x…", "setupHash": "0x…", "invariantsHash": "0x…",
  "exploitCommitment": "0x…", "findingLeaf": "0x…",
  "programVKey": "0x…", "publicValues": "0x…", "saltGenerated": false,
  "diagnostics": { "visibility": "PRIVATE: describes the shape of the scenario. …",
                   "cycles": 553682, "proverGas": 755828, "syscalls": 72, "durationMs": 3101,
                   "setupAddress": "0x…", "targetAddress": "0x…", "setupGasUsed": 673650,
                   "transactions": [ { "success": true, "gasUsed": 50098 } ] }
}
```

`diagnostics` is for the operator. It describes the shape of the scenario; do not publish it.
Every block of output like this carries a `visibility` marker that starts with `PRIVATE`.

### `prove`

Always starts with the native check, so a statement that does not hold never reaches a prover.

**`--mode mock`**: runs the guest ELF in the SP1 executor, takes its public values and attaches
a mock seal. Use it for integration tests and the local demo. It is not a proof.

**`--mode groth16`**: checks the environment first. If the machine does not meet the
requirements the command stops with `E_PROVER_UNAVAILABLE` (exit 3) and the full environment
report in `error.details`; `--force` skips that check. Then: SP1 setup, Groth16 proving on the
local CPU, verification with the SDK, a second verification with the stand-alone `sp1-verifier`
(the same check the Solidity contract performs), and only then the artifact.

Guarantees:

- the mode is never substituted: `groth16` either returns a real proof or fails;
- a failed run writes no artifact;
- a mock artifact is always `"mode": "mock", "cryptographic": false, "proofSystem": "mock"`, and
  its proof starts with `0xc26f238a`; a real one is `"mode": "groth16", "cryptographic": true,
  "proofSystem": "sp1-groth16"` and starts with `0x4388a21c`.

Files written:

| Flag | File | Contents | Mode |
|---|---|---|---|
| `--output` | proof artifact | see below | 0644 |
| `--witness-out` | witness | salt and transactions; opens `exploitCommitment` | 0600 |
| `--metrics-out` (default `<output>.metrics.json`) | metrics | duration, cycles, peak memory, CPU time, environment | 0600 |

If the request has no `scenario.salt`, a fresh one is drawn from the OS and `--witness-out`
becomes mandatory (`E_WITNESS_OUT_REQUIRED`).

The private files are created owner-only (an existing file is tightened before anything is
written to it), and they are written **before** the public artifact: if saving the witness fails
after a long proving run, no artifact exists for a commitment whose salt was lost. The three
paths must differ (`E_INVALID_INPUT` otherwise).

### `verify`

1. The artifact's descriptive fields must match its encoded public values
   (`E_ARTIFACT_INCONSISTENT`).
2. `programVKey` must be the vkey of the guest embedded in this binary (`E_VKEY_MISMATCH`).
3. `groth16`: full Groth16 verification with `sp1-verifier` (`E_INVALID_PROOF`).
   `mock`: refused with `E_MOCK_NOT_ACCEPTED` unless `--allow-mock`; with it, the seal is
   recomputed and compared. A mock is never reported as cryptographic.

The result is always persisted, also on failure, to `<input>.verification.json`:

```json
{ "schemaVersion": 1, "verified": true, "cryptographic": false, "mode": "mock",
  "programVKey": "0x…", "publicValuesSha256": "0x…", "proofSha256": "0x…",
  "artifact": "proof.json", "checkedAt": 1795872832,
  "verifier": "mock seal (integrity only, no cryptographic guarantee)" }
```

### `pact`

```json
{ "success": true, "command": "pact",
  "setupHash": "0x…", "invariantsHash": "0x…", "targetCodeHash": "0x…",
  "setupAddress": "0x…", "targetAddress": "0x…", "allInvariantsHold": true,
  "invariants": [ { "id": 0, "selector": "0x0c6e5d5a", "tier": 4, "name": "inv_solvent", "value": "holds" } ] }
```

Exits 1 with `E_INVARIANT_NOT_INITIALLY_TRUE` if any invariant does not hold after setup: such a
pact could never produce a proof for that invariant. The request needs no `scenario` here.

### `findings-tree`

```json
{ "success": true, "command": "findings-tree", "root": "0x…", "size": 32,
  "findings": [ { "exploitCommitment": "0x…", "invariantId": 0, "leaf": "0x…", "index": 17,
                  "proof": ["0x…", "0x…", "0x…", "0x…", "0x…"] } ] }
```

`root` goes into `commitReport`, each `proof` into `submitFinding`. With no `--finding` the tree
is all random leaves (clean audit). `--output` also stores every leaf (private until disclosure).
`root` and `size` are public. The `findings` list is not: it shows how many findings there are,
against which invariants and in which slots, and the output marks it with `findingsVisibility`.

### `vkey`

```json
{ "success": true, "command": "vkey", "programVKey": "0x…", "elfSha256": "0x…",
  "sp1Version": "6.10.0", "circuitVersion": "v6.1.0",
  "groth16VerifierSelector": "0x4388a21c", "mockProofPrefix": "0xc26f238a" }
```

`programVKey` is the escrow's constructor argument. It changes whenever the guest changes.

## Request schema (`request.json`)

```json
{
  "schemaVersion": 1,
  "requestId": "1",
  "chainId": 31337,
  "escrow": "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9",
  "claimant": "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720",
  "setup": { "initcode": "0x60a0…", "value": "10000000000000000000" },
  "invariant": {
    "specs": [ { "selector": "0x0c6e5d5a", "tier": 4, "name": "inv_solvent" },
               { "selector": "0x81588368", "tier": 3, "name": "inv_feeRecipientUnchanged" },
               { "selector": "0x59e5d9f7", "tier": 2, "name": "inv_feeWithinBounds" } ],
    "id": 0
  },
  "attackerBudget": "2000000000000000000",
  "blockEnvironment": { "evmChainId": 31337, "number": 1, "timestamp": 1767225600,
                        "gasLimit": 30000000, "coinbase": "0x0000…0000", "prevrandao": "0xb648…c72c" },
  "limits": { "txGasLimit": 1000000, "maxTransactions": 8 },
  "scenario": {
    "transactions": [ { "to": "0x4320…8dc0", "value": "1000000000000000000", "data": "0xd0e30db0" },
                      { "to": "0x4320…8dc0", "value": "0", "data": "0xcb6da70c" } ],
    "salt": "0x…"
  }
}
```

| Field | Type | Notes |
|---|---|---|
| `schemaVersion` | number | must be 1 |
| `requestId` | uint256 | escrow request id |
| `chainId` | uint64 | chain of the escrow |
| `escrow`, `claimant` | address | bound into the proof |
| `setup.initcode` | bytes | creation code of the setup contract, constructor arguments appended |
| `setup.value` | uint256 | wei sent with the deployment |
| `invariant.specs[]` | list | the pact's invariant list, in order; `name` is a label and is not hashed |
| `invariant.id` | uint32 | index of the invariant this request targets |
| `attackerBudget` | uint256 | wei available to the scenario account |
| `blockEnvironment.*` | | `CHAINID`, `NUMBER`, `TIMESTAMP`, `GASLIMIT`, `COINBASE`, `PREVRANDAO` inside the isolated EVM |
| `limits.txGasLimit` | uint64 | gas limit of each scenario transaction (21000 to the block gas limit) |
| `limits.maxTransactions` | uint32 | at most 64, and `maxTransactions * txGasLimit` must not exceed the block gas limit |
| `scenario.transactions[]` | list | **private**. `to: null` creates a contract. `value` and `data` default to 0 and empty |
| `scenario.salt` | bytes32 | **private**. Optional; drawn fresh when absent |

Unknown fields are rejected. Everything except `scenario` is public and belongs to the pact.

## Proof artifact schema (`proof.json`)

```json
{
  "schemaVersion": 1,
  "success": true,
  "mode": "groth16",
  "cryptographic": true,
  "proofSystem": "sp1-groth16",
  "requestId": "1",
  "chainId": 31337,
  "escrow": "0x…",
  "claimant": "0x…",
  "invariantId": 0,
  "targetCodeHash": "0x…",
  "setupHash": "0x…",
  "invariantsHash": "0x…",
  "exploitCommitment": "0x…",
  "findingLeaf": "0x…",
  "programVKey": "0x…",
  "publicValues": "0x…",
  "proof": "0x…",
  "verifierSelector": "0x4388a21c",
  "sp1Version": "6.10.0",
  "circuitVersion": "v6.1.0",
  "createdAt": 1795872828
}
```

`publicValues` and `proof` are passed to `submitFinding` unchanged. The other fields are decoded
copies for convenience; `verify` checks that they agree with `publicValues`. The same object is
printed on stdout by `prove`, with `command`, `output` and `saltGenerated` added.

## Error codes

| Code | Exit | Meaning |
|---|---|---|
| `E_IO` | 2 | file cannot be read or written |
| `E_INVALID_JSON` | 2 | not valid JSON, or not the expected schema (unknown fields included) |
| `E_SCHEMA_VERSION` | 2 | unsupported `schemaVersion` |
| `E_MISSING_SCENARIO` | 2 | the command needs `scenario` |
| `E_WITNESS_OUT_REQUIRED` | 2 | salt was drawn, `--witness-out` not given |
| `E_INVALID_INPUT` | 2 | structural limit violated (invariant id, limits, gas, empty initcode, …), or two output paths are the same file |
| `E_INVALID_PUBLIC_VALUES` | 2 | public values are not 288 canonical bytes |
| `E_INVALID_ARTIFACT` | 2 | Foundry artifact without bytecode (`demo-request`) |
| `E_SETUP_FAILED` | 1 | the setup deployment reverted, halted or was rejected |
| `E_TARGET_NOT_DEPLOYED` | 1 | `setup.target()` did not return a contract |
| `E_TX_REJECTED` | 1 | a scenario transaction is invalid (balance, gas, nonce) |
| `E_INVARIANT_NOT_INITIALLY_TRUE` | 1 | invariant not true after setup |
| `E_INVARIANT_NOT_VIOLATED` | 1 | invariant not false after the scenario |
| `E_GUEST_REJECTED` | 1 | the SP1 guest did not exit successfully |
| `E_ARTIFACT_INCONSISTENT` | 1 | artifact fields disagree with its public values |
| `E_VKEY_MISMATCH` | 1 | artifact belongs to another guest program |
| `E_MOCK_NOT_ACCEPTED` | 1 | mock artifact given to `verify` without `--allow-mock` |
| `E_INVALID_PROOF` | 1 | proof (or mock seal) does not verify |
| `E_PROVER_UNAVAILABLE` | 3 | environment check failed; no proving attempted |
| `E_PROVING_FAILED` | 3 | SP1 setup, proving or post-proof verification failed |
| `E_ENGINE_MISMATCH` | 3 | guest and native executor disagree (a bug: report it) |
| `E_SP1_SETUP`, `E_VKEY`, `E_RANDOM` | 3 | SP1 setup failed, malformed vkey, no OS randomness |

## Hardware

### What real proving needs

Local SP1 Groth16 proving runs four STARK stages (core, compress, shrink, wrap) and then a gnark
Groth16 prover over the wrap circuit. From Succinct's hardware page and the published artifacts:

| Resource | Requirement |
|---|---|
| CPU | 16 or more cores recommended for the STARK stages |
| Memory | 16 GB minimum for the STARK stages; the Groth16 wrap alone uses about 14 GB |
| Docker | the wrap runs in `ghcr.io/succinctlabs/sp1-gnark:v6.1.0` by default; the Docker VM needs 16 GB. Alternative: build with `--features native-gnark` (needs Go) |
| Disk | Groth16 circuit artifacts: a **6.2 GB** download (`v6.1.0-groth16.tar.gz`) unpacked into `~/.sp1/circuits/groth16/v6.1.0`; `bzprove` asks for 20 GiB free |
| GPU (optional) | CUDA only, Linux x86_64 only |

Practical recommendation: Linux x86_64, 16+ cores, **32 GB RAM or more**, 30 GB free disk, Docker
with at least 16 GB. Proving must stay local (or on a machine you control): a prover sees the
witness.

`bzprove env` checks all of this and lists every blocker:

```bash
zk/target/release/bzprove --pretty env
```

### What was measured on the development machine

Apple M5, 10 cores, 16 GB RAM, macOS (arm64), Docker Desktop limited to 7.75 GiB, 12 to 14 GiB
of free disk.

| Step | Result |
|---|---|
| Guest execution in the SP1 executor | works: 553,682 cycles (solvency), 499,092 (fee recipient), about 2 s |
| Mock artifact, verification, escrow submission | works end to end |
| **Core STARK proof** (`dev-stark-check --kind core`) | **generated and verified**: 69.7 s wall, 364 s CPU, 4.0 GB peak RSS. System swap filled to 14 of 15 GB and free disk dipped from 14 to 4.9 GiB while it ran. Measured on the previous build of the guest (552,189 cycles); the guest has since gained two input checks |
| Compress, shrink, wrap | not attempted (memory, see above) |
| Groth16 wrap | **not possible here**: Docker has 7.75 GiB against about 14 GB needed, and the 6.2 GB artifact archive does not fit safely on the free disk |
| Real Groth16 proof | **not generated** |

So the real STARK prover handles this guest, and the part that this machine cannot run is the
recursion and the Groth16 wrap. `bzprove prove --mode groth16` reports exactly that
(`E_PROVER_UNAVAILABLE` with three blockers) instead of producing anything.

### Producing the first real proof

On suitable hardware, with the repository built:

```bash
scripts/local/groth16-fixture.sh                       # proves, verifies off-chain, installs the fixture
(cd contracts && forge test --match-contract Groth16FixtureTest -vv)
```

The Foundry test then verifies the proof on the vendored `SP1VerifierGroth16` and runs
`submitFinding` through to the payout on an escrow wired to that verifier. For the full
on-chain demo with real proofs:

```bash
scripts/local/run-all.sh --mode groth16
```

Things to check on that first run, because they could not be checked without a proof: that the
proof starts with `0x4388a21c`, that `bzprove verify` and the Solidity verifier both accept it,
the gas of `submitFinding` (Succinct quotes about 270k for the verifier), and the real proving
time and memory (recorded in `<output>.metrics.json`).

### Reproducible vkey

The vkey is a hash of the guest ELF, and a local build depends on the toolchain and the machine.
Before deploying an escrow anywhere that matters, build the guest reproducibly (SP1's Docker
build: `BuildArgs { docker: true, .. }` in `zk/script/build.rs`, or `cargo prove build --docker`)
and publish the ELF hash (`bzprove vkey` prints `elfSha256`).
