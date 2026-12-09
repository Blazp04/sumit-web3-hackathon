# zkVM tooling for proving an EVM exploit (SP1, RISC Zero, alternatives), state as of 2026-11-28

Scope: practical tooling for BreachZero's statement: "attacker contract + calldata (private), run against target bytecode with hash X after a Setup contract deploys and funds it, makes invariant k go from true to false". The proof is verified on-chain by an escrow on Base Sepolia or local Anvil. Prior-art projects are covered only where they are usable code; a separate note (`zk_proof_of_exploit_prior_work.md`) covers prior work in depth.

Version legend: **[current]** = checked against a primary source dated 2026. **[older]** = the number comes from an earlier version and may have changed. **[estimate]** = my own inference, not a sourced figure.

---

## 1. Which zkVM, and what version is current (SP1 Hypercube / v6)?

### Takeaway
SP1 is now the "Hypercube" proof system, shipped as SP1 **v6.x**. The latest release is **v6.10.0 (2026-10-23)**, and the on-chain gateways verify circuit version **v6.1.0 (Hypercube)**. "SP1 v4/v5" (Turbo) are legacy. Use **SP1 ≥ 6.8.1** (SDK 6.10.0 recommended), because 6.0.0 through 6.8.0 had a soundness bug in the native Rust verifier.

### Cited Findings
- SP1 GitHub releases [current]: v6.10.0 (2026-10-23), v6.9.0 (2026-10-10), v6.8.1 (2026-09-24), v6.8.0 (2026-09-11), v6.7.0, v6.6.0, v6.5.0, v6.4.0 (2026-08-12), v6.3.1 (2026-06-25), v6.3.0 (2026-06-20) — [GitHub API, succinctlabs/sp1 releases](https://github.com/succinctlabs/sp1/releases)
- The `dev` branch workspace version reads 6.8.0, while ecosystem repos (RSP, sp1-contract-call) already pin `sp1-sdk = "=6.10.0"` — [sp1 Cargo.toml (dev)](https://github.com/succinctlabs/sp1/blob/dev/Cargo.toml); [sp1-contract-call Cargo.toml](https://github.com/succinctlabs/sp1-contract-call/blob/main/Cargo.toml)
- Gateway docs: the gateways "officially support SP1 circuit version v6.1.0 (Hypercube)" — [Succinct docs, contract addresses](https://docs.succinct.xyz/docs/sp1/verification/contract-addresses)
- The docs sidebar has a "Migrating from V5 to V6" guide, so v6 is the current major — [Succinct docs, proof types](https://docs.succinct.xyz/docs/sp1/generating-proofs/proof-types)
- Hypercube is "a custom-built proof system … leveraging multilinear polynomials and … the Jagged PCS", with latency and cost "up to 5x better than SP1 Turbo" (up to 5x on compute-heavy workloads, up to 2x on precompile-heavy ones such as Ethereum). Announcement dated 2025-05-20 — [Succinct blog: SP1 Hypercube](https://blog.succinct.xyz/sp1-hypercube/)
- In production: OP-Succinct Lite on Celo mainnet moved to SP1 Hypercube on 2026-05-26 — [Celo forum](https://forum.celo.org/t/op-succinct-sp1-hypercube-upgrade-live-on-celo-mainnet/13349)
- Security model: "SP1 Turbo relies on proximity-gap conjectures, unlike Hypercube, which uses established theorems." Succinct "recommends an approved prover for applications handling significant value" — [SP1 Hypercube Security Model](https://docs.succinct.xyz/docs/sp1/security/security-model)
- Vulnerability GHSA-p7v2-jjv3-8p8f (High): the native Rust verifier in sp1_hypercube, sp1_prover and sp1_sdk 6.0.0 through 6.8.0 could accept invalid proofs. Fixed in 6.8.1 (patch 2026-09-24, advisory 2026-10-11). Groth16/Plonk verification of fixed-shape wrapped proofs is reported as not affected — [KuCoin summary (secondary)](https://www.kucoin.com/blog/succinct-sp1-vulnerability-affected-versions-fix). A separate CVE entry lists sp1_prover 6.0.0 through 6.1.0 — [exploit-intel CVE-2026-40323](https://exploit-intel.com/vuln/CVE-2026-40323)
- Ethproofs lists SP1 (Succinct) as **rv64im, v6.3.1** (active) and "SP1 Turbo" rv32im 5.2.1 as inactive. So v6 moved to a 64-bit RISC-V ISA — [Ethproofs zkVMs](https://ethproofs.org/zkvms)

### Inferences
- Pin `sp1-sdk`/`sp1-zkvm` to `=6.10.0`, the same version the official RSP and sp1-contract-call repos use. That way the precompile patch tags (`sp1-patches/*-sp1-6.10.0`) line up.
- The Base Sepolia deployments JSON lists only `V6_0_0_*` and `V6_1_0_*` verifiers, and nothing for 6.2 through 6.10. So SDK releases after 6.1 most likely still emit proofs for the v6.1.0 circuit (VERIFIER_HASH selector), and the gateway routes them. Check this on the first real proof (see Gaps).

### Gaps
- I did not read the v6.9/v6.10 changelogs. I can't say whether they change the guest API, the public-values handling, or the Groth16 circuit.
- I found no official statement on whether proofs from SDK 6.10.0 carry the v6.1.0 verifier selector. Verify that `proofBytes[:4]` matches a route on the gateway.

---

## 2. Running revm inside SP1: examples, program structure, public values

### Takeaway
No turnkey "run a multi-transaction scenario on an in-memory EVM" example exists. The building blocks do: **RSP** and **sp1-contract-call** (sp1-cc) run **revm 38.0.0** inside SP1 6.10.0 with patched crypto crates. sp1-cc proves **one** call or create against real chain state anchored to a block hash, which is a poor fit for a Setup → Attacker → invariant sequence. The simplest path is a custom guest that uses revm directly with `CacheDB<EmptyDB>`, copying RSP's dependency and patch set.

### Cited Findings
- sp1-contract-call: "generating zero-knowledge proofs of Ethereum smart contract execution off-chain … verified cheaply onchain for ~280k gas". Its crates are `client-executor` and `host-executor`. Examples: `events`, `example-deploy`, `multiplexer`, `uniswap`, `verify-quorum` — [sp1-contract-call repo](https://github.com/succinctlabs/sp1-contract-call); crate and example list from the [GitHub API tree](https://github.com/succinctlabs/sp1-contract-call/tree/main/examples)
- The sp1-cc client API has `ContractInput::new_call(...)` and `ContractInput::new_create(caller, calldata)` (`TxKind::Create`), and `ClientExecutor::execute(call) -> ContractPublicValues`. That is one transaction per `execute`, run against an `EvmSketchInput` (state witness plus block header) — [client-executor/src/lib.rs](https://github.com/succinctlabs/sp1-contract-call/blob/main/crates/client-executor/src/lib.rs)
- The `example-deploy` host deploys ephemeral bytecode via `sketch.create(Address::default(), bytes)` against Sepolia state fetched over RPC (`EvmSketch::builder().at_block(...).with_genesis(Genesis::Sepolia).el_rpc_url(...)`) — [example-deploy/host/src/main.rs](https://github.com/succinctlabs/sp1-contract-call/blob/main/examples/example-deploy/host/src/main.rs)
- Dependency pins in sp1-cc and RSP [current]: `sp1-sdk = "=6.10.0"`, `sp1-zkvm = "=6.10.0"`, `revm = "38.0.0"`, `revm-primitives = "23.0.0"`, `revm-interpreter 35.0.0`, `revm-database 13.0.0`, `alloy-evm 0.34.0`, reth tag `v2.2.0`, RSP tag `reth-2.2.0-sp1-6.10.0-patch.1` — [sp1-contract-call Cargo.toml](https://github.com/succinctlabs/sp1-contract-call/blob/main/Cargo.toml); [RSP Cargo.toml](https://github.com/succinctlabs/rsp/blob/main/Cargo.toml)
- RSP's revm configuration for the zkVM: `revm = { version = "38.0.0", features = ["serde","bn"], default-features = false }` plus `kzg-rs = "0.2.9"`. `[patch.crates-io]` swaps in SP1-accelerated crates: `sha2` (tag `patch-sha2-0.10.9-sp1-6.10.0`), `substrate-bn` (`patch-0.6.0-sp1-6.10.0-substrate-bn-r1`), `sha3` (`patch-sha3-0.11.0-sp1-6.0.0`), `k256` (`patch-k256-13.4-sp1-6.10.0`), `p256` (`patch-p256-13.2-sp1-6.10.0`) — [RSP Cargo.toml](https://github.com/succinctlabs/rsp/blob/main/Cargo.toml)
- revm upstream is at **43.0.3** on `main`. Precompile default features are `["std","secp256k1","blst","c-kzg","portable"]`. `c-kzg`, `blst` and `secp256k1` are C libraries, and revm notes that `secp256k1` "fails to build for wasm target on Windows and Mac as it is c lib" — [revm precompile Cargo.toml](https://github.com/bluealloy/revm/blob/main/crates/precompile/Cargo.toml); [revm Cargo.toml](https://github.com/bluealloy/revm/blob/main/crates/revm/Cargo.toml)
- revm exposes `optional_balance_check`, `optional_block_gas_limit`, `optional_eip3607`, `optional_no_base_fee`, `optional_fee_charge` and similar flags, which help with sandbox-style execution — [revm Cargo.toml](https://github.com/bluealloy/revm/blob/main/crates/revm/Cargo.toml)
- SP1 guest and host skeleton from the official template [current, v6 API]:
  - guest: `#![no_main] sp1_zkvm::entrypoint!(main); let n = sp1_zkvm::io::read::<u32>(); … sp1_zkvm::io::commit_slice(&PublicValuesStruct::abi_encode(&…));`
  - host: `use sp1_sdk::{blocking::{ProveRequest, Prover, ProverClient}, include_elf, Elf, ProvingKey, SP1Stdin}; const ELF: Elf = include_elf!("fibonacci-program"); let client = ProverClient::from_env(); let (output, report) = client.execute(ELF, stdin).run()?; report.total_instruction_count(); let pk = client.setup(ELF)?; client.prove(&pk, stdin).groth16().run()` (also `.plonk()`), then `client.verify(&proof, pk.verifying_key(), None)`
  - the `evm` binary writes a fixture `{vkey: vk.bytes32(), public_values: 0x…, proof: 0x…}` for Foundry tests — [sp1-project-template script/src/bin/main.rs & evm.rs](https://github.com/succinctlabs/sp1-project-template/tree/main/script/src/bin); [program/src/main.rs](https://github.com/succinctlabs/sp1-project-template/blob/main/program/src/main.rs)
  - the template's program crate still pins `sp1-zkvm = "6.0.1"` — [template program/Cargo.toml](https://github.com/succinctlabs/sp1-project-template/blob/main/program/Cargo.toml)
- Closest open-source analogue, on RISC Zero rather than SP1: **zkoranges/zkPoEX** runs exploit PoCs with **revm inside RISC Zero v3.0.4**. Public journal: chain_id, block_number, timestamp, basefee, block_gas_limit, state_root, assertion and deal hashes, optional nonce. Private: PoC bytecode and calldata. Stated limits: single `Exploit.exploit()` transaction only, `BLOCKHASH` disallowed, inherits revm semantic mismatches, "public journal fields can leak information about the exploit's mechanics". The repo was archived 2026-02-17 — [zkoranges/zkPoEX](https://github.com/zkoranges/zkPoEX)

### Inferences
- **Recommended guest design [estimate]:** raw revm 38 with `CacheDB<EmptyDB>`. Fund a deployer EOA, then run a fixed sequence of transactions:
  1. CREATE `Setup` (with value). Its constructor deploys the target and funds it.
  2. Read `setup.target()` and compute keccak256 of the runtime code at that address. This is `targetCodeHash`, taken from the resulting state rather than trusted from input.
  3. `staticcall` invariant k and require `true`.
  4. CREATE the attacker from a fixed attacker EOA with a fixed ETH budget.
  5. Call `attack()` with the private calldata (optionally a list of transactions).
  6. `staticcall` invariant k and require `false`.
  7. `commit_slice(abi_encode(PublicValues))`.
  sp1-cc's single-call model and chain anchoring would only add complexity, because BreachZero's targets are local bytecode, not live chain state.
- Copy RSP's exact `revm` feature set and `[patch.crates-io]` block. Keep `default-features = false`, with no `c-kzg`, `blst` or `secp256k1`. Without this the RISC-V cross-compile breaks, or the precompiles run unaccelerated.
- Foundry regression tests use cheatcodes (`vm.deal`, `vm.prank`, `vm.warp`, `vm.expectRevert`), and plain revm has none. BreachZero's tests must be restated as **Setup contract + Attacker contract + tx list**, in the CTF "Setup.isSolved()" style. Attacker balance, block number/timestamp and gas limit become **public statement parameters**, hashed into `setupHash`. zkPoEX's "deal hash" plays the same role. Without this, a prover could just give the attacker unlimited ETH.
- Pin the same hardfork `SpecId` in the guest as Anvil uses, and compile with a matching solc `evm_version`. Cancun or Prague features such as PUSH0, MCOPY and TSTORE otherwise diverge.

### Gaps
- I found no official Succinct example of "revm + in-memory DB, deploy contracts, call" in a bare SP1 guest. The design above is assembled from RSP and sp1-cc.
- I did not verify SP1 v6's guest memory limit, or whether `std` revm builds cleanly for the v6 rv64im target without RSP's exact feature set.

---

## 3. Development workflow: execute-only, cycle counts, mock proofs

### Takeaway
Do nearly all development in **execute mode** (`client.execute(...).run()`, which returns public values and an instruction count with no proving). Use **SP1MockVerifier** on Anvil for end-to-end UI and escrow flows: it accepts any proof whose `proofBytes` is empty. Generate one real Groth16 proof for the demo.

### Cited Findings
- Execute mode returns `(output, report)`, and `report.total_instruction_count()` gives cycles — [sp1-project-template main.rs](https://github.com/succinctlabs/sp1-project-template/blob/main/script/src/bin/main.rs)
- The `ExecutionReport` also carries "prover gas", which is "roughly calibrated to be of a similar magnitude to RISC-V cycle count". `cycle-tracker-report-start`/`-end` annotations log per-block cycles into the report's `cycle_tracker` map — [SP1 prover gas docs](https://docs.succinct.xyz/docs/sp1/optimizing-programs/prover-gas); [SP1 cycle tracking](https://docs.succinct.xyz/docs/writing-programs/cycle-tracking)
- The SDK has a `MockProver` type, and execution accepts a `cycle_limit` option — [docs.rs sp1-sdk 6.2.2 source](https://docs.rs/sp1-sdk/6.2.2/src/sp1_sdk/lib.rs.html)
- `SP1MockVerifier.verifyProof(bytes32, bytes calldata, bytes calldata proofBytes) external pure { assert(proofBytes.length == 0); }` — [sp1-contracts SP1MockVerifier.sol](https://github.com/succinctlabs/sp1-contracts/blob/main/contracts/src/SP1MockVerifier.sol)
- SP1 SDK feature flags in v6: `native-gnark`, `network`, `cuda`, `reserved-capacity`, `tee-2fa`, `bigint-rug`, `experimental`, `mprotect`, `profiling` — [sp1 crates/sdk/Cargo.toml](https://github.com/succinctlabs/sp1/blob/dev/crates/sdk/Cargo.toml)
- Mock or network proving needs only 1+ cores and 8 GB+ RAM — [SP1 hardware requirements](https://docs.succinct.xyz/docs/sp1/getting-started/hardware-requirements)

### Inferences
- `ProverClient::from_env()` selects the backend from an environment variable. In earlier SP1 versions this was `SP1_PROVER=mock|cpu|cuda|network` **[older]**. With mock, a `.groth16()` request returns public values with empty proof bytes, which SP1MockVerifier accepts. That gives a free end-to-end loop: Python → host binary → escrow on Anvil.
- Never deploy SP1MockVerifier on a chain that holds real funds. Make the verifier address an immutable constructor parameter of the escrow, and show which verifier is in use in the UI.

### Gaps
- I could not load the v6 "recommended workflow" docs page (404). The exact v6 env-var names and mock behaviour of `ProverClient::from_env()` are not re-verified here.

---

## 4. Proving time and cost (local CPU/GPU, Succinct Prover Network)

### Takeaway
A BreachZero-sized exploit is "small" by SP1 standards [estimate: about 10–100M cycles]. On the Succinct Prover Network that means seconds to tens of seconds plus about 6 s for the Groth16 wrap, at fractions of a PROVE token. **But network provers see the private input** (see section 6). Local CPU proving on a laptop is feasible but slow, roughly minutes to tens of minutes [estimate]. Local Groth16 wrapping needs about 14–16 GB RAM, and GPU proving is CUDA on Linux x86_64 only.

### Cited Findings
- Hardware [current]: Core/Compress proving needs 16+ cores (more is better) and 16 GB+ RAM. Groth16 needs 16 GB+ RAM ("roughly 14GB" for the final wrap), PLONK 64 GB+ (about 60 GB for the wrap). GPU needs CUDA compute capability ≥ 8.0, ≥ 24 GB VRAM recommended, and "GPU proving is only supported on Linux x86_64". Docker is not needed for GPU proving because the SDK manages a native `sp1-gpu-server` — [SP1 hardware requirements](https://docs.succinct.xyz/docs/sp1/getting-started/hardware-requirements)
- Local Groth16/PLONK runs in Docker by default, and the docs warn you "might need to increase the memory limit for docker desktop if you're running on Mac". The alternative `native-gnark` path needs Go and is "not recommended" [older docs, the flag still exists in v6] — [SP1 onchain verification setup (older docs)](https://docs.succinct.xyz/onchain-verification/getting-started.html); flag confirmed in [sp1 sdk Cargo.toml](https://github.com/succinctlabs/sp1/blob/dev/crates/sdk/Cargo.toml). The `sp1-recursion-gnark-ffi` crate has `native` and `groth16-cuda` features — [gnark-ffi Cargo.toml](https://github.com/succinctlabs/sp1/blob/dev/crates/recursion/gnark-ffi/Cargo.toml). Groth16 CUDA acceleration via Icicle is behind `groth16-cuda` — [sp1-sdk 6.10.0 README](https://docs.rs/crate/sp1-sdk/latest/source/README.md)
- Network fixed overheads [current]: the STARK→SNARK wrap adds about 6 s (Groth16) or about 70 s (PLONK). "Groth16 and Compressed are 50-70s faster than Plonk". Programs under 2M PGUs are "small", and fixed overhead dominates their latency — [Prover Network FAQ](https://docs.succinct.xyz/docs/sp1/prover-network/faq). "Plonk proofs take about ~1m30s longer to generate over a compressed proof" — [SP1 proof types](https://docs.succinct.xyz/docs/sp1/generating-proofs/proof-types)
- Network pricing: "$PROVE Cost Estimate = Base Fee + PGUs * Price per PGU". The per-PGU price is set by auction (lowest bid wins). Volume discounts come through reserved capacity. The quickstart log shows an example base fee of 0.2000 PROVE and a max price of 2.0000 PROVE per bPGU (billion PGU) — [Prover Network FAQ](https://docs.succinct.xyz/docs/sp1/prover-network/faq); [Prover Network quickstart](https://docs.succinct.xyz/docs/sp1/prover-network/quickstart)
- Network access [current]: you need a secp256k1 "requester account" (e.g. `cast wallet new`) exported as `NETWORK_PRIVATE_KEY`. Fund it with PROVE bought on Ethereum mainnet and deposited via explorer.succinct.xyz (indexing takes up to 5 minutes). Requires sp1-sdk ≥ 6.1.0, the example uses `NetworkMode::Mainnet`, and the page mentions no free tier, credits or testnet — [Prover Network quickstart](https://docs.succinct.xyz/docs/sp1/prover-network/quickstart)
- Hypercube at scale: 93% of mainnet blocks proved in under 12 s (average 10.3 s) on a cluster of about 160 RTX 4090s, which cost about $300–400k (May 2025) — [Succinct blog: SP1 Hypercube](https://blog.succinct.xyz/sp1-hypercube/)
- Cycles per gas, rough mixed-scope figures: RSP on SP1 at about 376M cycles for a 19.1M-gas block (about 20 cycles/gas, including witness and state-root work), and OP Succinct at about 74.7M cycles per block — [search summary of third-party benchmark](https://hackmd.io/@2xic/B1_wo07lZx); [OP Succinct cost estimator](https://succinctlabs.github.io/op-succinct/cost-estimator.html). Cycles are a weak proxy for proving time, since in SP1 bn128_add costs about 15x more time per cycle than POP — [ethresear.ch: per-opcode proving time](https://ethresear.ch/t/measuring-per-opcode-proving-time/23955)
- SP1's older gas model constant was about 1492 cycles per raw gas unit plus an overhead of about 378 [older, 5.1.0] — [sp1-prover 5.1.0 gas/model.rs](https://docs.rs/crate/sp1-prover/5.1.0/source/src/gas/model.rs)
- Laptop data point (weak): a paper reports "SP1 prove (CPU, Apple M1) ~5 minutes" for a P-256 identity circuit. The proof type is unclear — [arXiv 2603.25190 (zk-X509), via search snippet](https://arxiv.org/pdf/2603.25190)

### Inferences
- **Cycle budget [estimate]:** a reentrancy-class scenario has Setup deploy plus funding, attacker deploy, about 10 reentrant calls, and two invariant checks. That is roughly 1–5M EVM gas, dominated by code deposit (cheap to prove). At about 5–30 cycles/gas plus fixed revm and input-deserialization overhead, expect **about 10–100M cycles**. Measure with execute mode on day 1.
- **Network cost [estimate]:** 50M PGU × 2 PROVE/bPGU (the example max) = 0.1 PROVE, plus about 0.2 PROVE base fee, so under 1 PROVE per Groth16 proof at the example caps. The USD value depends on the PROVE price, which I did not look up.
- **Local [estimate]:** on a 16-core x86 or Apple Silicon CPU, a compressed proof of tens of millions of cycles likely takes minutes to tens of minutes, plus a Groth16 wrap of minutes in Docker with ≥ 16 GB of memory allotted. Do not plan to prove live during a demo. Pre-generate the proof.

### Gaps
- No official absolute CPU proving times for SP1 v6 on small programs. No public PROVE/USD price checked.
- No published latency or cost figure for a fresh small Groth16 request on today's network (the explorer would show live data).

---

## 5. On-chain verification: interface, gateway addresses (Base Sepolia), gas

### Takeaway
The SP1 Groth16 gateway **is deployed on Base Sepolia (84532)** at `0x397A5f7f3dBd538f23DE225B51f532c34448dA9B` (the same address on Sepolia and Base mainnet). Call `ISP1Verifier(gateway).verifyProof(bytes32 programVKey, bytes publicValues, bytes proofBytes)`, which reverts on failure. Groth16 costs about **270k gas** and PLONK about 300k. On Anvil, either deploy SP1MockVerifier or deploy `SP1VerifierGroth16` (v6.1.0) yourself.

### Cited Findings
- Gateways [current]:

  | Chain | Groth16 gateway | PLONK gateway |
  |---|---|---|
  | Sepolia (11155111) | `0x397A5f7f3dBd538f23DE225B51f532c34448dA9B` | `0xd685a80aF2d1761648e56716af4868d850Dae49B` |
  | Base Sepolia (84532) | `0x397A5f7f3dBd538f23DE225B51f532c34448dA9B` | `0x3B6041173B80E77f038f3F2C0f9744f04837185e` |
  | Base (8453) | `0x397A5f7f3dBd538f23DE225B51f532c34448dA9B` | `0x3B6041173B80E77f038f3F2C0f9744f04837185e` |

  Sepolia also has a "TEE PLONK gateway" at `0x857364919fD97a1aF7d9C5E8F905C7d222af3D02` — [Succinct docs, contract addresses](https://docs.succinct.xyz/docs/sp1/verification/contract-addresses)
- Base Sepolia direct verifiers: `V6_1_0_SP1_VERIFIER_GROTH16 = 0xb69f2584CBcFf99a58C4e7002E8b89Af54a6f4e2`, `V6_1_0_SP1_VERIFIER_PLONK = 0xc3c6dDDAc8829b233Dc6536Ec024775a57b0AF2A`, `V6_0_0_…GROTH16 = 0x99A74A05a0FaBEB217C1A329b0dac59a1FA52508`, `V5_0_0_…GROTH16 = 0x50ACFBEdecf4cbe350E1a86fC6f03a821772f1e5`. Deployment JSONs also exist for chains 1, 10, 56, 143, 999, 4217, 9745, 42161, 421614, 560048, 8453, 11155420, 52085145 — [sp1-contracts deployments/84532.json](https://github.com/succinctlabs/sp1-contracts/blob/main/contracts/deployments/84532.json)
- Interface: `interface ISP1Verifier { function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes) external view; }`. "The first 4 bytes of proofBytes must match the first 4 bytes of target verifier's VERIFIER_HASH" — [ISP1Verifier.sol](https://github.com/succinctlabs/sp1-contracts/blob/main/contracts/src/ISP1Verifier.sol)
- v6.1.0 Groth16 verifier internals: `hashPublicValues = sha256(publicValues) & ((1<<253)-1)`. The proof decodes to `(exitCode, vkRoot, nonce, uint256[8] proof)`, and the 5 Groth16 public inputs are `[programVKey, publicValuesDigest, exitCode, vkRoot, nonce]`. It reverts if `exitCode != 0` or `vkRoot != VK_ROOT()` — [SP1VerifierGroth16.sol v6.1.0](https://github.com/succinctlabs/sp1-contracts/blob/main/contracts/src/v6.1.0/SP1VerifierGroth16.sol)
- Gas and size: Groth16 is about 260 bytes and about 270k gas (recommended; trusted setup from Aztec Ignition plus Succinct contributions). PLONK is about 868 bytes and about 300k gas (no circuit-specific setup) — [SP1 proof types](https://docs.succinct.xyz/docs/sp1/generating-proofs/proof-types). sp1-cc quotes about 280k gas — [sp1-contract-call](https://github.com/succinctlabs/sp1-contract-call)
- Template consumer pattern: `ISP1Verifier(verifier).verifyProof(programVKey, _publicValues, _proofBytes); PublicValuesStruct memory pv = abi.decode(_publicValues, (PublicValuesStruct));` — [sp1-project-template Fibonacci.sol](https://github.com/succinctlabs/sp1-project-template/blob/main/contracts/src/Fibonacci.sol)
- The Groth16 trusted setup is circuit-specific: 18 contributors, artifacts generated with Semaphore tooling, secure if any one participant destroyed their data. PLONK uses the universal Aztec Ignition setup, and its proving cost is about 3–4x Groth16's — [SP1 security model](https://docs.succinct.xyz/docs/sp1/security/security-model)

### Inferences
- The Groth16 public input is only `sha256(publicValues)`. Any ABI-encoded struct of BreachZero fields (hashes, claimant, commitment) therefore costs a few hundred extra gas for hashing plus `abi.decode`. Total escrow `claim()` [estimate] is about 300–350k gas, a negligible cost on Base Sepolia.
- The program vkey (`vk.bytes32()`) should be immutable in the escrow, or bound per bounty. Upgrading the guest means a new vkey, so the escrow needs either a vkey allowlist or redeployment.

### Gaps
- I found no recent official gas snapshot for v6.1.0 Groth16 beyond the docs' "~270k". Measure with `forge test --gas-report` against the fixture.

---

## 6. Zero-knowledge property: what hides the exploit, what does not (critical)

### Takeaway
**SP1:** only the **Groth16 and PLONK** outputs are zero-knowledge. Core and compressed STARK proofs are **not**. **RISC Zero:** its receipts, STARK and Groth16 alike, are documented as zero-knowledge. **In both systems, whoever generates the proof sees the private input.** Sending the exploit to the Succinct Prover Network or Boundless reveals it to third-party provers. The exception is SP1's TEE Private Proving, which is enterprise-only and in private beta. For a secret exploit, prove **locally** (or on your own rented box) and publish only the Groth16 proof.

### Cited Findings
- SP1 official: "While our implementations of Groth16 and PLONK are zero-knowledge", "individual STARK proofs in SP1 do not currently satisfy the zero-knowledge property" — [SP1 Hypercube Security Model](https://docs.succinct.xyz/docs/sp1/security/security-model)
- The SP1 proof-types page never mentions zero-knowledge, so the security-model page is the authoritative statement — [SP1 proof types](https://docs.succinct.xyz/docs/sp1/generating-proofs/proof-types)
- Independent practice: one research paper chose SP1 Groth16 mode specifically to get zero-knowledge, wrapping the compressed STARK — [arXiv 2603.28846 (via search summary)](https://arxiv.org/pdf/2603.28846). OrchidMantis (a ZK proof-of-exploit framework on SP1, for C targets) says its compressed STARK proofs are not ZK and offers `--wrap groth16` — [unprovable/OrchidMantis](https://github.com/unprovable/orchidmantis)
- RISC Zero official: "with default parameters, this system achieves perfect zero-knowledgeness and 98 bits of conjectured security" — [risc0 README](https://github.com/risc0/risc0). Receipt docs say the verifier learns only the journal, "not any of its inputs or any state during execution" — [risc0-zkvm receipt.rs docs](https://docs.rs/risc0-zkvm/3.0.1/src/risc0_zkvm/receipt.rs.html)
- Prover visibility, SP1: TEE Private Proving provides "fast proof generation on GPUs without revealing the encrypted proof inputs to any third party (including Succinct)". It runs on Phala Cloud (dstack, attestation via dstack-verifier), uses a `.private()` builder flag (example uses `.plonk()`), and "is in private beta and is only available through the Enterprise offering" — [SP1 TEE Private Proving](https://docs.succinct.xyz/docs/sp1/prover-network/private-proving). The existence of this product implies that standard network provers can read stdin.
- Prover visibility, Boundless: provers decode request inputs as a `GuestEnv`, and inputs are either inline in the request or at a URL. Privacy relies on access control, e.g. S3 permissions with trusted provers. The SDK's presigned URLs expire after 12 h — [Boundless request tutorial (search summary)](https://docs.boundless.network/developers/tutorials/request); [docs.rs boundless-market input.rs](https://docs.rs/boundless-market/1.3.3/src/boundless_market/input.rs.html)
- gnark advisory: Groth16 "when used with commitments (as in frontend.Committer) breaks the zero-knowledge property", because the commitment is binding but not hiding (fixed in later gnark). SP1's wrapper is built on gnark — [gnark GHSA-9xcg-3q8v-7fq6](https://github.com/Consensys/gnark/security/advisories/GHSA-9xcg-3q8v-7fq6)
- Leakage through public outputs: zkPoEX warns that "gas used and chosen assertions can also leak information" and that "public journal fields can leak information about the exploit's mechanics" — [zkoranges/zkPoEX](https://github.com/zkoranges/zkPoEX)

### Inferences
- With SP1, publish **only** the Groth16 proof (or PLONK). Never post, log or upload core or compressed proofs of the real exploit, because those STARKs are not ZK.
- **Exploit commitment must be hiding:** `exploitCommitment = keccak256(attackerInitcode ‖ calldata ‖ salt)` with a fresh 32-byte random `salt` kept private. A plain hash of a short or guessable exploit could be brute-forced against candidate PoCs.
- Keep public values minimal. Do not commit gas used, the number of transactions, the post-state or logs, since these leak the exploit's shape.
- Hackathon pragmatics: the demo exploit is BreachZero's own known finding, so using the Prover Network for the demo proof is acceptable. In the pitch, state clearly that production secrecy needs local, self-hosted, or TEE proving.

### Gaps
- I found no Succinct statement on whether the v6 gnark Groth16 circuit uses gnark commitments, or whether it is patched against GHSA-9xcg-3q8v-7fq6. The official doc simply asserts Groth16/PLONK are ZK.
- Boundless docs could not be fetched directly (TLS or DNS errors). The privacy points come from search summaries and docs.rs.

---

## 7. RISC Zero in late 2026: Steel, Boundless, Bonsai, router contracts, dev mode. Better for anything?

### Takeaway
RISC Zero zkVM **v3.1.0 (2026-11-10)** is solid. It is ZK at the STARK level, uses **Metal GPU on Apple Silicon** automatically, has a router on Base Sepolia, and has a working revm exploit-proving reference (zkPoEX, archived). Its showstopper for a Mac team is that **local Groth16 works only on x86 ("Apple Silicon unsupported, even via Docker")**. Bonsai is gone for individuals, and Boundless exposes inputs to provers. Steel is for view calls against real chain state and is not needed here. RISC Zero wins only if the team forks zkPoEX and has an x86 Linux box for the Groth16 step.

### Cited Findings
- Releases [current]: risc0 v3.1.0 (2026-11-10), v3.0.6 (2026-07-17), v3.0.5 (2026-02-03), plus a `v5.0.0-rc.1` tag (2026-01-15) whose meaning I did not check. risc0-ethereum v3.1.0 (2026-11-11) — [risc0 releases](https://github.com/risc0/risc0/releases); [risc0-ethereum releases](https://github.com/risc0/risc0-ethereum/releases)
- RiscZeroVerifierRouter (zkVM 3.1 docs): Base Sepolia 84532 and Base 8453 at `0x0b144e07a0826182b6b59788c34b32bfa86fb711`. Ethereum Sepolia `0x925d8331ddc0a1F0d96E68CF073DFE1d92b69187`, Ethereum mainnet `0x8EaB2D97Dfce405A1692a21b3ff3A172d593D319`. Arbitrum, OP, Linea, Avalanche and Polygon are also covered. Usage: `verifier.verify(seal, IMAGE_ID, sha256(journal))`, which "will revert if the given seal is not a verifying zero-knowledge proof" — [RISC Zero verifier contracts](https://dev.risczero.com/api/blockchain-integration/contracts/verifier)
- Interface: `function verify(bytes calldata seal, bytes32 imageId, bytes32 journalDigest) external view;` and a test `RiscZeroMockVerifier` exists — [IRiscZeroVerifier.sol](https://github.com/risc0/risc0-ethereum/blob/main/contracts/src/IRiscZeroVerifier.sol); [risc0-ethereum tree](https://github.com/risc0/risc0-ethereum/tree/main/contracts/src/test)
- Local proving: runs "on nearly any modern CPU (x86 or ARM)". CUDA is optional. On Apple Silicon, Metal is used with "no options" needed. "The Groth16 prover currently only works on x86 architecture", and Apple Silicon is "currently unsupported (even via Docker)". Under 10 GB of RAM you may need to lower `segment_limit_po2` — [RISC Zero local proving](https://dev.risczero.com/api/generating-proofs/local-proving)
- Dev mode: `RISC0_DEV_MODE` means "code is executed but not proven". It produces fake receipts (`InnerReceipt::Fake`) that "fail a standard receipt verification check". Production builds should use the `disable-dev-mode` feature — [RISC Zero dev mode](https://dev.risczero.com/api/generating-proofs/dev-mode)
- Bonsai: "no longer available for individual developers", and Boundless is "intended to be a replacement for all your proving needs" — [Boundless docs: Bonsai migration (search result)](https://docs.boundless.network/developers/tutorials/bonsai). The shutdown was reported in December 2025 — [MEXC news](https://www.mexc.com/news/286600)
- Boundless cost: "Median proving costs on Boundless are now $0.04 per billion cycles" (2026-01-11), about 73% below launch levels, with 99.9% observed uptime — [Boundless network update](https://boundlessfdn.org/blog/boundless-network-update)
- Steel moved to `github.com/boundless-xyz/steel` — [risc0-ethereum crates/steel README](https://github.com/risc0/risc0-ethereum/tree/main/crates/steel)
- Gas: RISC Zero publishes no explicit figure in the pages I found. Generic BN254 Groth16 estimates are about 207,700 + 7,160 × (number of public inputs) gas, or about 241k measured — [Nebra HackMD (search summary)](https://hackmd.io/%40nebra-one/ByoMB8Zf6)

### Inferences
- **Where RISC Zero beats SP1 for BreachZero:**
  1. A forkable revm exploit-proof codebase exists (zkPoEX on r0 3.0.4).
  2. STARK receipts are ZK, so a non-Groth16 receipt can be shared off-chain safely.
  3. Metal acceleration speeds up local core proving on the team's Macs.
- **Where it loses:**
  1. Groth16 cannot be produced on Apple Silicon at all.
  2. No hosted fallback that keeps inputs private (no Bonsai; Boundless provers see inputs).
  3. zkPoEX is archived and is single-transaction only.
- RISC Zero gas [estimate]: about 250–300k gas including the router. Measure it.

### Gaps
- No RISC Zero v3.1 proving-time datasheet numbers for Apple Silicon or CPU were found.
- Boundless per-request fixed costs (on-chain request and fulfilment gas, minimum price) were not found.
- Steel's current feature set (whether it now supports non-view or state-changing execution) was not verified because the docs site's certificate had expired.

---

## 8. Other options worth knowing (zkEVMs, Jolt, OpenVM/Axiom, Brevis Pico, ZisK, Airbender, …)

### Takeaway
For a hackathon, nothing beats SP1 or RISC Zero for "revm in a guest + Solidity verifier on Base Sepolia". Pico, ZisK, Airbender and OpenVM are optimised for L1 block proving (Ethproofs), with less turnkey app-level Solidity verification and SDK documentation. Jolt is still early. Circuit-based zkEVMs (PSE/Scroll-style) are impractical for this.

### Cited Findings
- Ethproofs active zkVMs [current]: ZKsync Airbender v3 (MatterLabs, rv32im, 0.1.0), Pico (Brevis, rv64im, 3.2.0), ZisK (rv64ima, 1.4.0-alpha), SP1 (Succinct, rv64im, 6.3.1), Zilkworm Airbender (0.1.0), zkDTVM (AntChain, 0.8.0). Inactive on Ethproofs: OpenVM 1.4.1 and "OpenVM 2.1 Preview" (Axiom), R0VM 3.0.3, SP1 Turbo 5.2.1, Ceno, venus, Ziren (MIPS) — [Ethproofs zkVMs](https://ethproofs.org/zkvms)
- An undated benchmark found RISC Zero (GPU), SP1 (GPU) and OpenVM (CPU) consistently fast, while "Pico and Jolt exhibited considerable performance variability" [older] — [Fenbushi: Benchmarking zkVMs](https://fenbushi.vc/?p=795)
- Airbender: about 21.8 MHz on one H100, and an average 51 s per proof on one RTX 4090 per Ethproofs (secondary source with vendor-favourable figures). Jolt is described as beta (v0.1) — [BlockEden on Airbender (secondary)](https://blockeden.xyz/ko/blog/2026/01/30/zksync-airbender-fastest-risc-v-zkvm-ethereum-proving/)
- ZisK claimed four-GPU Ethereum proving at 9.62 s latency, but the workload and block range were not disclosed — [CryptoSlate](https://cryptoslate.com/ethereums-12-gpu-proving-problem-just-got-a-4-gpu-answer/)
- Earlier proof-of-EVM-exploit approaches:
  - zemse/zk-proof-of-evm-challenge (zkEVM-circuit based) — [GitHub](https://github.com/zemse/zk-proof-of-evm-challenge)
  - the original 2023 zkPoEX on RISC Zero with SputnikVM (ETHDenver winner) — [Devfolio/RISC Zero blog via search](https://devfolio.co/projects/proof-of-exploit-9b8d)
  - SAC '26 paper "A Framework for Zero-Knowledge Proofs of Exploits in Solidity Smart Contracts" (Cavaliere et al.), whose references cite RISC Zero and the rust-ethereum EVM — [Crossref DOI 10.1145/3748522.3779811](https://doi.org/10.1145/3748522.3779811)

### Inferences
- "zkEVM-based approaches" today effectively *are* zkVM + revm/reth (RSP, Zeth-style). Nothing makes EVM-execution proofs easier than reusing RSP's revm setup on SP1.
- Brevis also sells a "ZK coprocessor" for historical-state queries, which is irrelevant here, since the target is local bytecode.

### Gaps
- I did not verify whether Pico, ZisK, OpenVM or Airbender have deployed Groth16/PLONK verifier routers on Base Sepolia, or app-level revm examples.
- Jolt's on-chain verifier status could not be checked (doc page 404). Lighter was not researched: it is an app-specific ZK perp DEX, not a general zkVM.

---

## 9. Simplest viable hackathon path: architecture, effort, risks

### Takeaway
Use **SP1 6.10.0**. Build one Rust workspace (guest + host CLI) copied from `sp1-project-template`, with RSP's revm 38 dependency and patch block. Python calls the host binary over subprocess or JSON. Run **execute + mock** everywhere in the UI, with SP1MockVerifier on Anvil. Make **one real Groth16 proof** of a known BreachZero finding, pre-generated ahead of time. Use the network for speed if the exploit is not secret, or a rented 16-core/32 GB x86 box otherwise. Verify it on Base Sepolia via the Groth16 gateway. Estimated effort is about 2–4 person-days for someone comfortable with Rust [estimate]. The main risks are revm/patch version mismatch and translating Foundry tests away from cheatcodes.

### Cited Findings (building blocks)
- Template layout (program / script with `main.rs` and `evm.rs` / contracts) and the v6 SDK calls — [sp1-project-template](https://github.com/succinctlabs/sp1-project-template)
- revm + SP1 dependency and patch set to copy — [RSP Cargo.toml](https://github.com/succinctlabs/rsp/blob/main/Cargo.toml)
- Gateway on Base Sepolia and mock verifier — [Succinct docs, contract addresses](https://docs.succinct.xyz/docs/sp1/verification/contract-addresses); [SP1MockVerifier.sol](https://github.com/succinctlabs/sp1-contracts/blob/main/contracts/src/SP1MockVerifier.sol)
- Reference exploit-proof design (journal fields, deal hash, single-transaction limit, BLOCKHASH disallowed) — [zkoranges/zkPoEX](https://github.com/zkoranges/zkPoEX)
- Local Groth16 memory and Docker notes — [SP1 hardware requirements](https://docs.succinct.xyz/docs/sp1/getting-started/hardware-requirements)

### Inferences: concrete minimal architecture [estimate / design proposal]

```
breachzero-zk/                      (new Rust workspace, cloned from sp1-project-template)
  lib/        PublicValues (alloy sol! struct), ExploitInput (serde), hashing helpers shared by guest+host
  program/    SP1 guest: revm 38 + CacheDB<EmptyDB>; runs scenario; commit_slice(abi_encode(pv))
  script/     host CLI `bzprove`:
                bzprove execute  --input in.json            -> {publicValues, cycles, invBefore, invAfter}
                bzprove prove    --input in.json --mode mock|groth16|network -> {vkey, publicValues, proof}
                bzprove vkey                                  -> bytes32 program vkey
  contracts/  BountyEscrow.sol (Foundry), tests against generated fixture
```

Guest public values (ABI-encoded, mirrored in Solidity):
```solidity
struct PublicValues {
    uint256 chainId;            // escrow chain, prevents cross-chain replay
    address escrow;             // escrow address, prevents cross-deployment replay
    bytes32 targetCodeHash;     // keccak256(runtime code at setup.target()) computed IN the guest
    bytes32 setupHash;          // keccak256(setupInitcode ‖ abi.encode(attackerBudget, blockEnv, gasLimit, specId))
    bytes32 invariantsHash;     // keccak256(abi.encode(InvariantSpec[]))  (target, selector) list
    uint256 invariantId;        // k
    address claimant;           // bounty recipient, bound into the proof
    bytes32 exploitCommitment;  // keccak256(attackerInitcode ‖ attackCalldata ‖ salt)
}
```
Guest logic:
1. `read` the `ExploitInput`: setup initcode, invariants list, k, claimant, chainId, escrow (public part), plus attacker initcode, calldata (or a transaction list) and salt (private part).
2. Fund the deployer, then CREATE Setup with value.
3. Read the target address and hash its runtime code.
4. Assert `inv[k]()` returns true via a revm `transact` call to the view function.
5. CREATE the attacker from the attacker EOA, funded with the public budget, then CALL `attack()` with the calldata.
6. Assert `inv[k]()` now returns false, either a decoded `false` or a revert, depending on the agreed convention.
7. Commit the public values.

Escrow (Solidity):
```solidity
function claim(bytes calldata publicValues, bytes calldata proof) external {
    ISP1Verifier(VERIFIER).verifyProof(PROGRAM_VKEY, publicValues, proof); // gateway or SP1MockVerifier
    PublicValues memory pv = abi.decode(publicValues, (PublicValues));
    Bounty storage b = bounties[keccak256(abi.encode(pv.targetCodeHash, pv.setupHash, pv.invariantsHash))];
    require(pv.chainId == block.chainid && pv.escrow == address(this));
    require(!b.paid && pv.invariantId < b.numInvariants);
    require(pv.claimant == msg.sender);            // or: pay pv.claimant regardless of sender
    b.paid = true; b.exploitCommitment = pv.exploitCommitment;
    payable(pv.claimant).transfer(b.amount);
}
```
Python integration: FastAPI calls `subprocess.run(["bzprove","execute",...])` for the UI and the mock flow, and stores `{vkey, publicValues, proof}`. web3.py sends `claim(publicValues, proof)`. Recompute `targetCodeHash`, `setupHash` and `invariantsHash` in Python with `eth_abi.encode` + `keccak` so the bounty registry and the guest agree byte-for-byte. Differential-test this against `alloy_sol_types::SolValue::abi_encode`.

Demo plan:
- (a) Live: "execute" mode shows invariant true→false and the cycle count. A mock proof is then accepted by the escrow on Anvil (SP1MockVerifier).
- (b) Recorded: one real Groth16 proof (pre-generated), verified by the Base Sepolia gateway `0x397A…dA9B`, which releases test ETH. Show the tx on BaseScan.

Effort [estimate, one Rust-capable dev]:
- 0.5 d: toolchain + template + Fibonacci round-trip with mock and execute.
- 1–1.5 d: revm guest compiling with RSP pins, scenario runner, differential check against Anvil.
- 0.5 d: escrow + Foundry tests with the fixture, plus the Base Sepolia deploy.
- 0.5 d: Python bridge + UI.
- 0.5 d: real Groth16 proof generation (Docker memory, or network or cloud box).
- For a team with no Rust, roughly double this.

Known risks and gotchas:
1. **Version skew:** revm upstream is 43.x, but SP1 patches are tagged for 6.10.0 and RSP uses revm 38.0.0. Mixing versions causes cascades of trait and feature errors. Copy the pins verbatim ([RSP Cargo.toml](https://github.com/succinctlabs/rsp/blob/main/Cargo.toml)).
2. **C precompiles:** `c-kzg`, `blst` and `secp256k1` are revm defaults and won't build for the zkVM target. Set `default-features = false` with features `bn` and `serde`, and use `kzg-rs` ([revm precompile Cargo.toml](https://github.com/bluealloy/revm/blob/main/crates/precompile/Cargo.toml)). An exploit that calls the BLS12-381 or KZG precompiles may need extra work.
3. **Cheatcodes:** Foundry PoCs relying on `vm.*` must be rewritten as plain transactions. Attacker funding and time travel become public parameters.
4. **Hardfork and semantics:** use the same SpecId as Anvil and the same solc `evm_version`. revm vs real-client mismatches are inherited ([zkPoEX](https://github.com/zkoranges/zkPoEX)). Disallow or fix `BLOCKHASH`, `PREVRANDAO` and timestamps to public values.
5. **Invariant convention:** decide whether a revert of `inv_k()` after the attack counts as "false". Define it explicitly and include it in `invariantsHash`.
6. **Groth16 on Mac:** Docker Desktop needs ≥ 16 GB memory. On Apple Silicon the x86 image may be slow or fail, and `native-gnark` needs Go. If it fails, use the network (non-secret demo) or a Linux x86 VM.
7. **Proof selector and gateway route:** check that the SDK 6.10 Groth16 proof's first 4 bytes match an active route on Base Sepolia before the demo.
8. **Security hygiene:** SDK ≥ 6.8.1. Never ship SP1MockVerifier outside Anvil. Log or upload only Groth16 proofs, never compressed or core STARKs.
9. **Cycle blow-up:** fuzz-like or loop-heavy exploits (e.g. 1000-iteration reentrancy) can reach hundreds of millions of cycles. Use `cycle_limit` and show cycles in the UI.

### Gaps
- No end-to-end benchmark exists for "revm deploy + 10-call reentrancy" in SP1 v6. The cycle and time numbers above are estimates to replace with day-1 measurements.

---

## 10. Binding the proof to a claimant (mempool front-running)

### Takeaway
Commit `claimant` (plus `chainId`, `escrow` address and a one-time bounty or nullifier key) into the SP1 public values. The Groth16 proof commits to `sha256(publicValues)`, so changing the claimant invalidates the proof. Then in the escrow, either require `pv.claimant == msg.sender`, or always pay `pv.claimant` no matter who submits. A mempool copier then gains nothing, and relayers become possible.

### Cited Findings
- SP1 binds every committed byte: the v6.1.0 verifier recomputes `sha256(publicValues)` (masked to 253 bits) as a Groth16 public input — [SP1VerifierGroth16.sol v6.1.0](https://github.com/succinctlabs/sp1-contracts/blob/main/contracts/src/v6.1.0/SP1VerifierGroth16.sol)
- Pattern: add the submitter as a public input and assert `publicInputs.submitter == msg.sender`, so "a front-runner cannot resubmit from a different address" — [Ethereum IPTF: relay-mediated proving pattern](https://iptf.ethereum.org/patterns/pattern-relay-mediated-proving/); the audit write-up is at [CodeHawks SNARKeling finding](https://codehawks.cyfrin.io/c/2026-04-snarkeling/s/148)
- Tornado Cash binds recipient, relayer and fee as public inputs, so a proof can't be reused with a different recipient — [Tornado Cash whitepaper](https://berkeley-defi.github.io/assets/material/Tornado%20Cash%20Whitepaper.pdf)
- A counterpoint from the same contest: unconstrained public inputs are still committed. The real question is whether the contract checks the same value — [CodeHawks SNARKeling discussion](https://codehawks.cyfrin.io/c/2026-04-snarkeling/s/76)
- zkPoEX includes an optional `--nonce` in the journal for replay separation — [zkoranges/zkPoEX](https://github.com/zkoranges/zkPoEX)

### Inferences
- In a zkVM there is no "unconstrained public input" pitfall. Anything passed to `commit`/`commit_slice` is bound. The pitfall moves to the **contract**: it must actually use `pv.claimant` for payment or the sender check, and must not accept a claimant parameter separately from the proof.
- Also add `pv.escrow == address(this)` and `pv.chainId == block.chainid` to stop replay across deployments or chains. Mark the bounty paid, or store `exploitCommitment` as a nullifier, to stop double claims.
- "Pay `pv.claimant` regardless of sender" is friendlier: anyone can relay, and the hacker never needs gas from a linked wallet. Both variants defeat mempool theft.
- Stronger optional binding: make the attacker contract or the invariant break depend on `claimant` (e.g. drained funds go to `claimant` in the simulated state). This is not needed for anti-front-running, because the commitment already suffices.

### Gaps
- None material. This is standard practice. The exact escrow semantics (sender check vs pay-to-claimant) are a product choice.
