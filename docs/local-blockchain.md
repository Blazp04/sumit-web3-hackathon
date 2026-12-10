# Local blockchain

The whole system runs on one local EVM chain: Anvil, chain id **31337**, RPC
`http://127.0.0.1:8545`. Every script calls `bz_require_local` first, which refuses any RPC URL
that is not `127.0.0.1` or `localhost` and any chain id other than 31337.

## Configuration

`scripts/local/chain.sh start` runs:

```bash
anvil --host 127.0.0.1 --port 8545 --chain-id 31337 --hardfork prague \
      --accounts 10 --balance 10000 \
      --mnemonic "test test test test test test test test test test test junk" \
      --timestamp 1767225600
```

| Setting | Value | Why |
|---|---|---|
| Hardfork | Prague | same EVM rules as the guest (`SpecId::PRAGUE`) and as solc's `evm_version` |
| Mnemonic | Anvil's public development mnemonic | deterministic accounts; the keys are public and worthless |
| Genesis timestamp | 1767225600 (2026-01-01 UTC) | every fresh chain starts from the same clock |
| Mining | automine | one block per transaction |

You can also start Anvil by hand with plain `anvil`; the scripts only need chain id 31337 on port
8545. The explicit flags make runs comparable.

## Accounts

Derived from the mnemonic by index (`contracts/script/DemoConfig.sol`, `scripts/local/env.sh`):

| Index | Role | Address |
|---|---|---|
| 0 | deployer | `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266` |
| 1 | operator (BreachZero backend) | `0x70997970C51812dc3A010C7d01b50e0d17dc79C8` |
| 2 | treasury (receives base fees) | `0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC` |
| 3 | arbiter | `0x90F79bf6EB2c4f870365E785982E1f101E93b906` |
| 4 | requester | `0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65` |
| 5 | controller (project maintainer) | `0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc` |
| 6 | donor A | `0x976EA74026E726554dB657fA54763abd0C3a0aa9` |
| 7 | donor B | `0x14dC79964da2C08b23698B3D3cc7Ca32193d9955` |
| 8 | sponsor | `0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f` |
| 9 | claimant (auditor payout address) | `0xa0Ee7A142d267C1f36714E4a8F75612F20a79720` |

Each starts with 10,000 ETH. `Deploy.s.sol` mints 10,000 mUSDC to accounts 4 to 8.

## Deploying

```bash
scripts/local/deploy.sh
# which is:
BZ_PROGRAM_VKEY=$(zk/target/release/bzprove vkey | jq -r .programVKey) \
  forge script script/Deploy.s.sol --broadcast --rpc-url http://127.0.0.1:8545   # run in contracts/
```

`BZ_PROGRAM_VKEY` is optional: without it `Deploy.s.sol` uses the vkey recorded in
`zk/fixtures/vectors.json`, which the Rust tests keep equal to the checked-in guest. So the plain
command works on its own:

```bash
anvil                                                                             # terminal 1
forge script script/Deploy.s.sol --broadcast --rpc-url http://127.0.0.1:8545      # terminal 2, in contracts/
```

`Deploy.s.sol` reverts on any chain but 31337. It deploys in a fixed order from account 0, so on a
fresh chain the addresses are always:

| Nonce | Contract | Address |
|---|---|---|
| 0 | `MockUSDC` | `0x5FbDB2315678afecb367f032d93F642f64180aa3` |
| 1 | `LocalMockVerifier` | `0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512` |
| 2 | `SP1VerifierGroth16` (v6.1.0) | `0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0` |
| 3 | `AuditEscrow` (mock verifier) | `0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9` |
| 4 | `AuditEscrow` (Groth16 verifier) | `0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9` |
| 5 | `DemoVaultSetup` (creates `DemoCommunityVault`) | `0x5FC8d32690cc91D4c39d9d3abcBD16989F875707` |

The script then writes the manifest.

## Deployment manifest: `contracts/deployments/31337.json`

```json
{
  "chainId": 31337,
  "rpcUrl": "http://127.0.0.1:8545",
  "contracts": {
    "AuditEscrow":        { "address": "0xCf7E…0Fc9", "codeHash": "0x…" },
    "AuditEscrowGroth16": { "address": "0xDc64…F6C9", "codeHash": "0x…" },
    "MockUSDC":           { "address": "0x5FbD…0aa3", "codeHash": "0x…" },
    "LocalMockVerifier":  { "address": "0xe7f1…0512", "codeHash": "0x…" },
    "SP1VerifierGroth16": { "address": "0x9fE4…a6e0", "codeHash": "0x…" },
    "DemoVaultSetup":     { "address": "0x5FC8…5707", "codeHash": "0x…" },
    "DemoCommunityVault": { "address": "0x61c3…33e1", "codeHash": "0x2ced…29c1" }
  },
  "roles": { "deployer": "0x…", "operator": "0x…", "treasury": "0x…", "arbiter": "0x…",
             "requester": "0x…", "controller": "0x…", "donorA": "0x…", "donorB": "0x…",
             "sponsor": "0x…", "claimant": "0x…" },
  "config": {
    "programVKey": "0x…",
    "sp1Version": "6.10.0",
    "sp1CircuitVersion": "v6.1.0",
    "groth16VerifierHash": "0x4388a21c…e696",
    "mockProofPrefix": "0xc26f238a",
    "mockVerifierEscrow": "AuditEscrow",
    "groth16VerifierEscrow": "AuditEscrowGroth16",
    "solc": "0.8.39",
    "evmVersion": "prague",
    "demoSeedDepositWei": 10000000000000000000,
    "demoTargetCodeHash": "0x2ced…29c1"
  }
}
```

`codeHash` is `keccak256` of the deployed runtime bytecode (`EXTCODEHASH`). The compiler runs
without the metadata suffix (`bytecode_hash = "none"`, `cbor_metadata = false`), so these hashes
depend only on the sources and the settings in `foundry.toml`. `demoTargetCodeHash` is the value
the SP1 guest computes independently inside its own EVM; `SeedDemo.s.sol` refuses to continue if
the two differ.

## Demo requests

```bash
scripts/local/seed.sh               # seeds the mock-verifier escrow
scripts/local/seed.sh --mode groth16   # seeds the Groth16-verifier escrow instead
```

`seed.sh` asks `bzprove pact` for `setupHash` and `targetCodeHash` (a setup-only run that also
checks every invariant holds), then runs `SeedDemo.s.sol`:

| | Request 1 | Request 2 |
|---|---|---|
| Currency | mUSDC | native token |
| Goal | 1,000 mUSDC | 1 ETH |
| Funding | donor A 250 + 100, donor B 200, sponsor 150 fixed, matching pool 300 (cap 200 per address) opened by the sponsor the requester designated | donor A 0.6, donor B 0.4 |
| Matched | 200 for donor A, 100 for donor B | none |
| After seeding | phase Auditing, claimant fixed | phase Auditing |

Creating a request by hand:

```bash
cast send $ESCROW "createRequest((bytes32,address,uint64,address,uint128,uint128,uint64,uint64,uint32,uint32,uint32,uint32,uint16,uint16[5],uint8),string)" \
  "($COMMIT,$TARGET,31337,$USDC,1000000000,1000000,$FUNDING_DEADLINE,$LOCK_DEADLINE,1209600,604800,2592000,259200,3000,[0,100,500,1500,4000],0)" \
  "ipfs://metadata" --private-key $KEY --rpc-url http://127.0.0.1:8545
```

Field order and meaning are in [audit-escrow.md](audit-escrow.md#terms).

## Chain lifecycle

| Command | Effect |
|---|---|
| `chain.sh start` | start Anvil in the background (pid and log in `contracts/.anvil/`) |
| `chain.sh stop` | stop it |
| `chain.sh status` | running or stopped, block number, timestamp |
| `chain.sh reset` | stop, delete the manifest, start from an empty genesis |
| `chain.sh save <name>` | `anvil_dumpState` into `contracts/.anvil/states/<name>.state`, plus a copy of the manifest |
| `chain.sh restore <name>` | restart Anvil, `anvil_loadState` the saved blob (state, blocks and clock), restore the manifest |
| `chain.sh states` | list saved states |
| `chain.sh warp <seconds>` | `evm_increaseTime` + `evm_mine` |
| `chain.sh fund <address> [eth] [musdc]` | `anvil_setBalance` and an mUSDC mint |

`run-all.sh` saves the state right after seeding as `demo-funded`. To replay the demo from there:

```bash
scripts/local/chain.sh restore demo-funded
scripts/local/demo.sh
```

Time only moves forward on a chain; to rerun the demo, restore the saved state or reset.
