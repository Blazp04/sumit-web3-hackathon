# ZK architecture

## The statement

Public inputs fix a setup, an environment, an invariant list and one invariant `k` from it. The
proof shows that the prover knows a private list of transactions and a salt such that, in an
isolated EVM that starts empty:

1. deploying the public setup contract succeeds;
2. the setup's `target()` is a deployed contract, and `targetCodeHash` is the keccak256 of the
   runtime bytecode found at that address in the resulting state;
3. invariant `k` evaluates to **true**;
4. the private transactions are executed, in order, from one fixed account that owns nothing but
   the public budget;
5. invariant `k` evaluates to **false**;
6. `exploitCommitment = keccak256(abi.encode(salt, transactions))`.

If any step fails the guest panics, the execution ends with a non-zero exit code, and no valid
proof of it exists (the on-chain verifier also rejects a non-zero exit code explicitly).

What the proof does **not** say: how severe the violation is. The tier of invariant `k` is part
of the hashed invariant list and is read from the pact by the escrow. The guest never interprets
it.

## Pipeline

```
 BreachZero backend (Python)
        │  request.json  (public statement + private scenario)
        ▼
 bzprove  (zk/script)  ── native pre-check with the same executor ──┐
        │  ABI-encoded GuestInput on SP1 stdin                      │
        ▼                                                           │
 SP1 guest (zk/program, RISC-V rv64im)                              │
        │  bz_zk_lib::prove_statement_bytes                         │ zk/lib
        ▼                                                           │ (shared code)
 revm 38.0.0, CacheDB<EmptyDB>, Prague  ◀───────────────────────────┘
        │  setup → invariant → scenario → invariant
        ▼
 commit_slice(abi.encode(PublicValues))          288 bytes, nothing else
        │
        ▼
 SP1 prover:  core STARK → compress → shrink → wrap → Groth16 (gnark)
        │  proof bytes (356) + public values (288)
        ▼
 ISP1Verifier.verifyProof(PROGRAM_VKEY, publicValues, proof)     SP1VerifierGroth16 v6.1.0
        │
        ▼
 AuditEscrow.submitFinding  → tier from the pact → reward to the committed claimant
```

## Workspace

| Crate | Path | Contents |
|---|---|---|
| `bz-zk-lib` | `zk/lib` | `types.rs` (ABI types, constants), `hashing.rs` (hashes, commitment, Merkle tree), `executor.rs` (the revm run), `request.rs` (JSON request, host only) |
| `bz-zk-program` | `zk/program` | the guest: read input, call the library, commit or panic (15 lines) |
| `bzprove` | `zk/script` | host CLI; `build.rs` builds the guest and embeds its ELF |

The guest and the host run the **same** `executor.rs`. Natively it is fast enough for unit tests
(microseconds per scenario); in the zkVM it is what gets proven. `bzprove execute` runs both and
fails with `E_ENGINE_MISMATCH` if their public values differ.

### Dependency pins

| Crate | Version | Source of the pin |
|---|---|---|
| `sp1-sdk`, `sp1-zkvm`, `sp1-build`, `sp1-verifier` | `=6.10.0` | newest release; 6.0.0 to 6.8.0 had a verifier soundness bug |
| `revm` | `=38.0.0`, `default-features = false`, features `serde`, `bn` | what `succinctlabs/rsp` (the reference revm-in-SP1 integration) uses with SP1 6.10.0 |
| `alloy-primitives`, `alloy-sol-types` | 1.x (1.7.3 in `Cargo.lock`) | compatible with revm 38 |
| patches | `sha2`, `sha3`, `k256`, `p256`, `substrate-bn` from `sp1-patches`, tags `…-sp1-6.10.0` | copied from RSP's `[patch.crates-io]` |

The research note suggested revm 38.0.0; this was checked against RSP's `Cargo.toml` on `main`
before pinning. revm upstream is at 43.x: do not bump it without bumping SP1 and the patches
together. The feature set avoids every C dependency (`c-kzg`, `blst`, `secp256k1`), which do not
build for the zkVM target.

## The isolated EVM

Everything below is either a program constant (part of the verification key) or a public input
hashed into `setupHash`. Nothing comes from a network: the guest has no RPC, no host calls and no
cheatcodes.

| Setting | Value | Where it is fixed |
|---|---|---|
| Engine | revm 38.0.0, mainnet instructions and precompiles | program |
| Specification | Prague (`SpecId::PRAGUE`) | program; `evmSpec = 1` in `SetupConfig` |
| State | `CacheDB<EmptyDB>`: no accounts, no code, no storage | program |
| Deployer | `0x210697388B212892908C2B86b67dBcf73B652b14`, balance = `setupValue` | program |
| Scenario account | `0x5184B64bC4e51533B3025C21CfF5fB81900E0a30`, balance = `attackerBudget` | program |
| Observer (read-only calls) | `0x258Ca2dE97aF8ecFD2c9b808f4ABf422B98405C5`, balance 0 | program |
| Gas price, base fee | 0 | program |
| `CHAINID` | `blockEnvironment.evmChainId` | `setupHash` |
| Block number, timestamp, gas limit, coinbase, prevrandao | `blockEnvironment.*` | `setupHash` |
| Gas per scenario transaction | `limits.txGasLimit` | `setupHash` |
| Maximum scenario transactions | `limits.maxTransactions` (at most 64) | `setupHash` |
| Scenario gas in total | `maxTransactions * txGasLimit <= blockGasLimit` | program |
| Gas for the setup deployment | the block gas limit | derived |
| Gas for a read-only call | 5,000,000 (or the block gas limit if lower) | program |
| `BLOCKHASH` | `keccak256(decimal(number))`, synthetic | revm `EmptyDB` |

The three addresses are `address(uint160(uint256(keccak256("breachzero.zk.<role>"))))` for
`deployer`, `actor` and `observer`.

Consequences worth knowing:

- **The budget is real.** Gas is free, so the scenario account can only spend `value`, and it has
  exactly `attackerBudget`. A transaction that tries to send more is invalid, which aborts the
  run. Nobody can mint funds: there are no cheatcodes and no pre-funded accounts.
- **Read-only calls do not change state.** `target()` and the invariants are executed with
  `transact`, whose state changes are dropped, from an account with no balance.
- **A reverting scenario transaction is allowed.** It is rolled back, the nonce advances, the run
  continues. An *invalid* transaction (bad nonce, insufficient balance, gas above the block limit)
  aborts.
- **Scenario transactions can create contracts** (`"to": null`). They are ordinary transactions
  from the scenario account.
- **Time does not pass.** All transactions run in one block with the public timestamp, and
  together they must fit under the block gas limit. A scenario that needs several blocks cannot
  be expressed yet.
- **`BLOCKHASH` is synthetic**, and there is no real chain state. The statement is about freshly
  deployed bytecode, not about a live deployment.

### Invariant convention (version 1)

An invariant is a function on the setup contract, called with its 4-byte selector and no
arguments.

| Result of the call | Value |
|---|---|
| success, return data exactly `abi.encode(true)` | holds |
| success, return data exactly `abi.encode(false)` | violated |
| revert, halt, out of gas, any other return data | indeterminate |

A proof needs *holds* before and *violated* after. *Indeterminate* never counts as either, so
making an invariant check run out of gas or revert proves nothing. The convention number is
hashed into `invariantsHash`.

**Rule for writing invariants.** The convention protects against a failure of the invariant call
itself, not against failures the invariant hides. An invariant must not turn an inner failure
into `false`: no `try/catch` that returns `false`, no low-level call whose failed result is
mapped to `false`. With such code a scenario could make the inner call fail (for example by
making it too expensive for the 5,000,000 gas a read-only call gets) and obtain a clean `false`
without breaking the property. Let inner failures revert; a revert is indeterminate. The demo
invariants only read state and compare. `bzprove pact` cannot check this, so it is part of
reviewing a pact.

### Reproducing the execution locally

The environment can be rebuilt in Foundry's EVM: fund the deployer and the scenario account,
deploy the setup from the deployer, replay the transactions from the scenario account.
`contracts/test/DemoVault.t.sol` does exactly this and checks that the setup address, the target
address and the target's code hash are the ones the guest reports, and that each invariant flips
the same way. (That test uses cheatcodes to set up the accounts. The guest does not.)

## How SP1 executes the guest

- `zk/script/build.rs` calls `sp1_build::build_program_with_args("../program", …)`, which compiles
  the guest with the `succinct` Rust toolchain for `riscv64im-succinct-zkvm-elf`. `include_elf!`
  embeds the ELF in `bzprove`.
- The host ABI-encodes one `GuestInput` and writes it with `SP1Stdin::write_vec`. The guest reads
  it with `sp1_zkvm::io::read_vec`, requires it to be the canonical encoding (decode, re-encode,
  compare), runs the statement and calls `sp1_zkvm::io::commit_slice` once.
- The **program verification key** (`bzprove vkey`) is a hash of the ELF. The escrow stores it as
  `PROGRAM_VKEY`. Any change to the guest, the library, a dependency or the toolchain changes it.
- Execution cost of the demo scenarios: 553,682 cycles (solvency, two transactions) and 499,092
  cycles (fee recipient, one transaction). The setup deployment dominates.

## Program limits

| Limit | Value |
|---|---|
| Invariants per pact | 64 |
| Scenario transactions | 64 |
| Tier | 0 to 4 |
| Total scenario gas | the block gas limit |
| Guest cycles (host-side cap) | 2,000,000,000 |

## Zero knowledge

Only the **Groth16** proof is zero-knowledge. SP1's core and compressed STARK proofs are not, and
must never be stored, logged or shared for a real finding. `bzprove` has no command that writes
one: `prove --mode groth16` returns only the final proof, and the development command
`dev-stark-check` verifies a STARK in memory and discards it.

Whoever generates the proof sees the witness. Proving on the Succinct Prover Network would show
the scenario to third-party provers, so `bzprove` only proves locally.
