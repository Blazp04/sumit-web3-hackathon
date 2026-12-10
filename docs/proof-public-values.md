# Public values, hashes and commitments

## Public values

The guest commits exactly one value: `abi.encode(PublicValues)`, 288 bytes.

```solidity
struct PublicValues {
    uint256 chainId;           // word 0
    address escrow;            // word 1
    uint256 requestId;         // word 2
    bytes32 targetCodeHash;    // word 3
    bytes32 setupHash;         // word 4
    bytes32 invariantsHash;    // word 5
    uint32  invariantId;       // word 6
    address claimant;          // word 7
    bytes32 exploitCommitment; // word 8
}
```

Defined once per language: `ProofTypes.PublicValues` in Solidity, `sol! { struct PublicValues }`
in `zk/lib/src/types.rs`. All fields are static, so the encoding is the nine words in order. The
escrow rejects any other length and any non-canonical padding.

| Field | Comes from | What it prevents |
|---|---|---|
| `chainId` | request | replay on another chain |
| `escrow` | request | replay on another escrow deployment |
| `requestId` | request | reuse of a proof across requests for the same code |
| `targetCodeHash` | **computed in the guest** from the state after setup | proving against different bytecode than the pact names |
| `setupHash` | computed in the guest from the setup and environment | a friendlier starting state, a bigger budget, another fork |
| `invariantsHash` | computed in the guest from the invariant list | other invariants, other tiers, another evaluation rule |
| `invariantId` | request | claiming a different (better paid) invariant |
| `claimant` | request | redirecting the reward; the escrow pays this address and nobody else |
| `exploitCommitment` | computed in the guest from the witness | double payment (nullifier), and it opens later to the scenario |

The SP1 Groth16 verifier takes `sha256(publicValues)` (top three bits cleared) as a public input
of the proof, so every byte above is bound. Changing one invalidates the proof.

## Hashes

All of these exist in both languages and are pinned to the same vectors
(`zk/fixtures/vectors.json`, `contracts/test/ProofTypes.t.sol`, `zk/lib/tests/statement.rs`).

### `setupHash`

```solidity
struct SetupConfig {
    bytes32 setupInitcodeHash;  // keccak256(setup creation code incl. constructor args)
    uint256 setupValue;         // wei sent with the deployment
    uint256 actorBudget;        // "attackerBudget" of the request
    uint256 evmChainId;
    uint256 evmSpec;            // 1 = Prague
    uint256 blockNumber;
    uint256 blockTimestamp;
    uint256 blockGasLimit;
    address blockCoinbase;
    bytes32 blockPrevrandao;
    uint256 txGasLimit;
    uint256 maxTransactions;
}
setupHash = keccak256(abi.encode(config));     // 12 words
```

### `invariantsHash`

```solidity
struct InvariantSpec { bytes4 selector; uint8 tier; }
invariantsHash = keccak256(abi.encode(uint256(1), specs));   // 1 = evaluation convention version
```

The escrow computes this itself in `registerPact` from the list it stores, so the on-chain tiers
and the proven statement cannot drift apart.

### `targetCodeHash`

`keccak256` of the runtime bytecode at `setup.target()`, read from the EVM state after the setup
transaction. It equals `EXTCODEHASH` of the same contract deployed anywhere with the same
compiler settings (the demo vault: `0x2ced47df…29c1`).

### `exploitCommitment`

```solidity
struct ScenarioTx { bool isCreate; address to; uint256 value; bytes data; }
exploitCommitment = keccak256(abi.encode(salt, transactions));
```

`salt` is 32 bytes from the operating system's random source, drawn by `bzprove` when the request
does not carry one. With it the commitment is hiding: a short or guessable scenario cannot be
found by hashing candidates. To open the commitment later, publish the salt and the transaction
list; anyone can recompute it with `ProofTypes.scenarioCommitment`.

The name `exploitCommitment` follows the task's interface. It is a commitment to the private
scenario.

### Finding leaf and findings root

```solidity
leaf = keccak256(bytes.concat(keccak256(abi.encode(exploitCommitment, uint32 invariantId))));
node = keccak256(min(a, b) ++ max(a, b));        // OpenZeppelin MerkleProof
```

The leaf binds the salted commitment to its invariant id, so a committed finding cannot be
submitted against another invariant. The double hash keeps a leaf from being read as an inner
node. `bzprove findings-tree` builds the tree: always 32 leaves, the real ones at random
positions, the rest random.

### Report commitment

```solidity
reportCommitment = keccak256(abi.encode(summaryHash, technicalHash, salt));
```

## Public and private

| Data | Where it lives | Public? |
|---|---|---|
| Setup creation code, value, budget, block environment, limits | request; hashed into `setupHash` | yes, part of the pact |
| Invariant selectors and tiers | request; registered on-chain | yes, part of the pact |
| `PublicValues` | proof artifact; calldata of `submitFinding` | yes, at disclosure |
| Groth16 proof bytes | proof artifact; calldata of `submitFinding` | yes, at disclosure |
| Scenario transactions | request (`scenario`); guest stdin | **no** |
| Salt | request or `--witness-out` file (mode 0600) | **no**, until voluntary opening |
| Post-execution storage, logs, traces, gas used | exist only inside the run | **never leave it** |
| Cycle count, proving time, memory | `*.metrics.json` (mode 0600), `execute` diagnostics | **no**: they describe the scenario's shape |
| Number of findings before disclosure | nowhere on-chain (padded tree) | **no** |
| Core and compressed STARK proofs | never written | **no**: they are not zero-knowledge |

What `bzprove` enforces:

- the proof artifact contains public values, proof bytes and the decoded public fields, and
  nothing else about the run (`mock_artifacts_are_labelled…` checks the absence of every private
  field);
- the witness is written only to the path given with `--witness-out`, with mode 0600;
- if the request has no salt, `prove` refuses to run without `--witness-out`, because a
  commitment whose salt was lost can never be opened;
- error messages name the failed check and never include witness contents;
- `execute` prints diagnostics (cycles, gas per transaction) for the operator; they are marked
  private in the output and are not part of any artifact.

What a verifier can still infer: that invariant `k` of this pact can be broken within the public
budget and the public transaction limit. That is the statement itself. It is revealed only at the
disclosure date, after the fix.
