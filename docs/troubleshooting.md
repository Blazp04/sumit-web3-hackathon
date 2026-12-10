# Troubleshooting

## Building

| Symptom | Cause and fix |
|---|---|
| `Could not find protoc` while building `sp1-prover-types` | Install it (`brew install protobuf`, `apt install protobuf-compiler`) or point `PROTOC` at a binary. The scripts also look in `zk/.tools/protoc/bin/protoc`. |
| `cargo: command not found` in a new shell | `export PATH="$HOME/.cargo/bin:$HOME/.sp1/bin:$PATH"` |
| `toolchain 'succinct' is not installed` | `sp1up --version 6.10.0` (installs `cargo prove` and the `succinct` toolchain). |
| Cascade of trait errors after touching `Cargo.toml` | revm, SP1 and the `sp1-patches` tags move together. Restore the pins (`revm =38.0.0`, SP1 `=6.10.0`, patch tags `…-sp1-6.10.0`) and `Cargo.lock`. |
| `value_parser` / `FromStr` errors in `bzprove` | The host crates need alloy's `std` feature (set in `zk/script/Cargo.toml`); the guest must not enable it. |
| `AuditEscrow` exceeds 24,576 bytes | `via_ir = true` got lost from `foundry.toml`. |
| First `cargo build` takes very long | Normal: the SP1 SDK is large. About 3 GB in `zk/target`. |

## Fixtures and vkey

| Symptom | Cause and fix |
|---|---|
| `E_VKEY_MISMATCH`, or `vkey_matches_the_fixtures…` fails | The guest changed, so its vkey changed. `scripts/local/fixtures.sh`, then redeploy (`chain.sh reset && deploy.sh`), because the escrow's `PROGRAM_VKEY` is immutable. |
| `test_Replay_RequestCarriesTheCurrentSetupBytecode` fails | Demo contracts or compiler settings changed. `scripts/local/fixtures.sh`. |
| `local demo target does not match BZ_TARGET_CODE_HASH` in `seed.sh` | The chain was deployed from an older build than the one `bzprove pact` reads. `forge build`, then reset and redeploy. |
| `MockProofMismatch` on a mock artifact | Seal made for another vkey or other public values; regenerate the artifact against the current deployment. |

## Local chain

| Symptom | Cause and fix |
|---|---|
| `no node at http://127.0.0.1:8545` | `scripts/local/chain.sh start` |
| `something else already answers at …` | Another node uses the port. Stop it, or `export BZ_RPC_URL=http://127.0.0.1:8546` before every script. |
| `chain id is N, expected 31337` | The scripts only talk to a local development chain. This is deliberate. |
| `requests 1 and 2 must be in phase Auditing` in `demo.sh` | The demo already ran on this chain (time only moves forward). `chain.sh restore demo-funded` or `run-all.sh`. |
| `Deploy.s.sol only runs on local chain 31337` | Deliberate. Deploying elsewhere is out of scope and needs a real verifier address. |
| Addresses differ from the documented ones | The chain was not fresh when deploying. `chain.sh reset && deploy.sh`. |
| `NotDesignatedSponsor` from `openMatching` | The requester or the operator has to call `designateSponsor(id, sponsor)` first. |
| `SettlementNotAllowed` for the operator | Before the lock deadline the operator can settle only from `disclosureAt + challengeWindow`. |
| `TargetCodeMismatch` from `registerPact` | The request's `target` is a contract on this chain and the pact names other bytecode. |
| `WrongEscrow` when submitting | The proof was made for the other escrow. A request, its proofs and `--mode` must all use the same one (`AuditEscrow` for mock, `AuditEscrowGroth16` for real). |

## Proving

| Symptom | Cause and fix |
|---|---|
| `E_PROVER_UNAVAILABLE` | The machine does not meet the requirements; `error.details.blockers` lists why. See [zk-proof-generation.md](zk-proof-generation.md#hardware). `--force` skips the check, at your own risk. |
| `Failed to run docker info` | The Groth16 wrap runs in Docker. Start Docker, or build with `--features native-gnark` (needs Go). |
| The wrap is killed inside Docker | Docker's memory limit is below about 14 GB. Raise it to 16 GB or more in Docker Desktop. |
| The disk fills up while proving | Circuit artifacts (6.2 GB download, more unpacked) go to `~/.sp1/circuits`; set `SP1_GROTH16_CIRCUIT_PATH` to move them. On a machine short of RAM, swap also grows by many GB. |
| `E_INVARIANT_NOT_VIOLATED` | The scenario does not break that invariant. `error.details` shows both values. Check `invariant.id` and the transaction order. |
| `E_INVARIANT_NOT_INITIALLY_TRUE` with `indeterminate` | The selector is wrong, or the function does not return a single `bool`. |
| `E_TX_REJECTED` | A scenario transaction needs more than `attackerBudget`, or more gas than `limits.txGasLimit`. |
| `E_TARGET_NOT_DEPLOYED` | The setup contract has no `target()` or it returns an address without code. |
| `E_ENGINE_MISMATCH` | The guest and the native executor disagree. This is a bug in the pipeline, not in your input. |
| `E_WITNESS_OUT_REQUIRED` | The request has no salt. Pass `--witness-out` so the drawn salt is kept. |
| `E_INVALID_INPUT`: `maxTransactions * txGasLimit exceeds blockGasLimit` | The scenario runs in one block. Lower `limits` or raise `blockEnvironment.gasLimit` (this changes `setupHash`, so do it before the pact is registered). |
| `CommitmentAlreadyUsed` for a second invariant | One scenario is paid once. Commit and submit it against the highest tier only. |
| Proof rejected on-chain but `bzprove verify` passes | Escrow deployed with another `PROGRAM_VKEY` (compare `bzprove vkey` with the manifest), or the proof's first four bytes are not `0x4388a21c` (another SP1 circuit version than v6.1.0). |

## Tests

| Symptom | Cause and fix |
|---|---|
| `Groth16FixtureTest`: 4 skipped | Expected without a real proof. See [testing.md](testing.md). |
| `next call did not revert as expected` in a new test | `vm.expectRevert` and `vm.prank` apply to the very next call, and an argument such as `verifier.mockProof(…)` or `escrow.getTerms(id)` is a call. Compute arguments first. |
| `vm.readFile` not allowed | Fixture paths must be covered by `fs_permissions` in `foundry.toml`. |

## Removing the toolchains

```bash
rustup self uninstall          # removes ~/.cargo and ~/.rustup
rm -rf ~/.sp1                  # SP1 CLI, toolchain, circuit artifacts
rm -rf zk/target zk/.tools     # build output and the local protoc
```
