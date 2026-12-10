# Smart contracts

Foundry project in `contracts/`. Compiler: solc 0.8.39, `evm_version = prague`, optimizer 200
runs, IR pipeline, no metadata suffix.

## Map

```
                        ┌──────────────────────────────┐
  donors, sponsor  ───▶ │         AuditEscrow          │ ───▶ treasury (base fee)
  requester             │  requests, pact, funding,    │ ───▶ claimant (rewards)
  controller            │  delivery, findings, payouts │ ───▶ contributors (refunds)
  operator, arbiter     └───────┬───────────┬──────────┘
                                │           │
                  ISP1Verifier.verifyProof  │ ProofTypes / FindingsTree
                                │           │
        ┌───────────────────────┴───┐   ┌───┴──────────────────────────┐
        │ SP1VerifierGroth16 v6.1.0 │   │ abi types, hashes, Merkle    │
        │   (real, any chain)       │   │ leaf, report commitment      │
        ├───────────────────────────┤   └──────────────────────────────┘
        │ LocalMockVerifier         │
        │   (chain 31337 only)      │
        └───────────────────────────┘

  DemoVaultSetup ──creates──▶ DemoCommunityVault        MockUSDC (6 decimals, faucet)
  (public setup + invariants)  (the audited fixture)
```

| Contract | Role |
|---|---|
| `src/AuditEscrow.sol` | The escrow. See [audit-escrow.md](audit-escrow.md). |
| `src/libraries/ProofTypes.sol` | `PublicValues`, `InvariantSpec`, `SetupConfig`, `ScenarioTx`, and the hash functions shared with the guest. |
| `src/libraries/FindingsTree.sol` | Merkle membership of a finding leaf (OpenZeppelin `MerkleProof`). |
| `src/interfaces/ISP1Verifier.sol` | Official SP1 verifier interface, unmodified. |
| `src/verifiers/sp1-v6.1.0/` | Official `SP1VerifierGroth16` and `Groth16Verifier`, vendored unmodified (import path aside). |
| `src/verifiers/LocalMockVerifier.sol` | Test stand-in for the verifier. Not a proof verifier. |
| `src/MockUSDC.sol` | Six-decimal ERC-20 with a public `mint`. Deployable on 31337 only. |
| `src/demo/DemoCommunityVault.sol` | Demonstration target with two deliberate, documented defects. |
| `src/demo/DemoVaultSetup.sol` | Public setup of the demo pact: deploys and seeds the vault, defines the invariants. |

Sizes (runtime bytes): `AuditEscrow` about 19 KB, `SP1Verifier` 5.7 KB, everything else under 2 KB.
Without `via_ir` the escrow is 24.1 KB, 445 bytes under the EIP-170 limit, which is why the IR
pipeline is on.

## Verifiers

### Real: `SP1VerifierGroth16` (circuit v6.1.0)

`verifyProof(bytes32 programVKey, bytes publicValues, bytes proofBytes)` reverts unless the proof
is valid. A proof is 356 bytes: a 4-byte selector, then `abi.encode(exitCode, vkRoot, nonce,
uint256[8] proof)`. The contract checks the selector against `VERIFIER_HASH()`, requires
`exitCode == 0` and `vkRoot == VK_ROOT()`, and runs the Groth16 pairing check with five public
inputs: `programVKey`, `sha256(publicValues) & (2^253 - 1)`, `exitCode`, `vkRoot`, `nonce`.

It matches the prover in `zk/` exactly:

- `sp1-prover 6.10.0` has `SP1_CIRCUIT_VERSION = v6.1.0`;
- `sha256` of `sp1-verifier 6.10.0`'s `groth16_vk.bin` is `0x4388a21c…e696`, the contract's
  `VERIFIER_HASH()`; `bzprove vkey` prints the first four bytes as `groth16VerifierSelector`;
- the crate's `VK_ROOT_BYTES` equals the contract's `VK_ROOT()` (`0x002f850e…5352`).

On public chains Succinct runs a gateway with the same interface (Base Sepolia, Sepolia and Base:
`0x397A5f7f3dBd538f23DE225B51f532c34448dA9B`). The escrow only needs an `ISP1Verifier`, so either
works. Deploying to a public chain is out of scope here.

### Mock: `LocalMockVerifier`

Accepts a 36-byte "mock seal":

```
0xc26f238a ++ keccak256(abi.encode(programVKey, keccak256(publicValues)))
```

`0xc26f238a` is `bytes4(keccak256("BreachZero.MockProof.v1"))`. Anyone can compute a seal, so
the mock gives **no soundness**. What it does give: the escrow flow can run end to end, a seal is
tied to one program and one set of public values (tampering is still caught), and a seal can
never be mistaken for a Groth16 proof or the other way round.

Guard rails against using it by accident:

1. `LocalMockVerifier`'s constructor reverts unless `block.chainid == 31337`.
2. `verifyProof` reverts unless `block.chainid == 31337`.
3. `AuditEscrow`'s constructor, on any chain other than 31337, rejects a verifier that exposes
   `IS_MOCK_VERIFIER()` or that accepts an empty proof (which is how Succinct's own
   `SP1MockVerifier` behaves).
4. `Deploy.s.sol` and `SeedDemo.s.sol` revert on any chain other than 31337.
5. `bzprove` labels every mock artifact `"mode": "mock", "cryptographic": false` and
   `bzprove verify` refuses it without `--allow-mock`.

### One escrow, one verifier

`VERIFIER` and `PROGRAM_VKEY` are `immutable`. A new guest program (new vkey) or a new SP1 circuit
version needs a new escrow deployment. The local environment therefore deploys the escrow twice:
`AuditEscrow` on the mock verifier for integration work, `AuditEscrowGroth16` on the real one.

## Demo fixture

`DemoCommunityVault` is a small savings vault: deposit ETH, withdraw minus a 0.5% fee, claim a 1%
loyalty rebate. It is a controlled test fixture and says so in its source. Two defects are
deliberate:

| # | Defect | Invariant it breaks | Tier |
|---|---|---|---|
| 1 | `setFeeRecipient` has no access control | `inv_feeRecipientUnchanged`: fee recipient is still the launch treasury | high (3) |
| 2 | `claimLoyaltyRebate` pays from the pool without reducing any liability or recording the claim | `inv_solvent`: `vault.balance >= totalDeposits` | critical (4) |

A third invariant, `inv_feeWithinBounds` (medium), cannot be broken and is used by negative tests.

`DemoVaultSetup` is the pact's setup contract. Its constructor (payable, 10 ETH in the demo)
deploys the vault and makes the founding deposit; `target()` returns the vault; the three `inv_*`
view functions are the registered invariants. It has no state-changing function after
construction. The vault has no immutables, so its runtime bytecode, and with it `targetCodeHash`,
does not depend on constructor arguments: `0x2ced47df…29c1` both on Anvil and inside the guest.

The two scenarios (`bzprove demo-request --scenario …`), all sent by the scenario account with a
2 ETH budget:

| Scenario | Transactions | Result |
|---|---|---|
| `solvency` | `deposit{value: 1 ether}()`, `claimLoyaltyRebate()` | balance 10.99 ETH against deposits of 11 ETH |
| `fee-recipient` | `setFeeRecipient(actor)` | fee recipient is no longer the treasury |

## Scripts

| Script | Purpose |
|---|---|
| `script/Deploy.s.sol` | Deploys everything, funds demo accounts with mUSDC, writes the manifest. Takes the vkey from `BZ_PROGRAM_VKEY`, or from `zk/fixtures/vectors.json` when that is unset. |
| `script/SeedDemo.s.sol` | Creates and funds the two demo requests and starts their audits. Needs `BZ_SETUP_HASH`, `BZ_TARGET_CODE_HASH`; optional `BZ_ESCROW`. |
| `script/DemoConfig.sol` | Mnemonic indices of the demo roles. |
