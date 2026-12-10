# Backend integration

How the Python backend (`src/breachzero`) is expected to use this system. Nothing here is wired
into the backend yet: this is the interface the next task consumes. It needs only `subprocess`,
`json` and `web3`, all already available to the backend.

## Responsibilities

| Step | Backend does | With |
|---|---|---|
| 1. Pact | build the public part of a request, get hashes, have the controller register them | `bzprove pact`, `AuditEscrow.registerPact` |
| 2. Scenario | translate a confirmed finding into plain transactions against the setup (no cheatcodes) | its own code |
| 3. Check | confirm the invariant goes true to false | `bzprove execute` |
| 4. Prove | produce the artifact, keep witness and metrics private | `bzprove prove` |
| 5. Verify | check the artifact, store the verification record | `bzprove verify` |
| 6. Deliver | build the padded findings tree, commit root and report commitment | `bzprove findings-tree`, `AuditEscrow.commitReport` |
| 7. Submit | after `disclosureAt`, send each proof | `AuditEscrow.submitFinding` |
| 8. Close | finalize, reveal, publish the report location, settle, trigger payouts | `finalizeFinding`, `revealReport`, `publishReportURI`, `settle`, `releaseBaseFee`, `withdrawReward` |

## Calling `bzprove`

```python
import json, subprocess
from pathlib import Path

BZPROVE = Path("zk/target/release/bzprove")

class BzproveError(Exception):
    def __init__(self, code: str, message: str, exit_code: int, details=None):
        super().__init__(f"{code}: {message}")
        self.code, self.exit_code, self.details = code, exit_code, details

def bzprove(*args: str, timeout: float | None = 120) -> dict:
    """Run bzprove and return its JSON document; raise BzproveError on a reported failure."""
    done = subprocess.run([str(BZPROVE), *args], capture_output=True, text=True, timeout=timeout)
    try:
        out = json.loads(done.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"bzprove produced no JSON (exit {done.returncode}): {done.stderr[-2000:]}")
    if not out.get("success"):
        err = out.get("error", {})
        raise BzproveError(err.get("code", "E_UNKNOWN"), err.get("message", ""), done.returncode, err.get("details"))
    return out

pact     = bzprove("pact", "--input", "request.json")
executed = bzprove("execute", "--input", "request.json")
artifact = bzprove("prove", "--mode", "mock", "--input", "request.json",
                   "--output", "proof.json", "--witness-out", "witness.json")
checked  = bzprove("verify", "--input", "proof.json", "--allow-mock")   # no --allow-mock for groth16
tree     = bzprove("findings-tree", "--finding",
                   f'{artifact["exploitCommitment"]}:{artifact["invariantId"]}', "--output", "tree.json")
```

Rules for the caller:

- Decide by `success` and the exit code, never by parsing messages. Exit `1` means the claim was
  rejected (a finding without a working scenario goes to the attested path, not to ZK), `2` means
  the request is malformed, `3` means the machine cannot prove.
- Treat `artifact["cryptographic"]` as the only statement about proof strength. Never submit a
  mock artifact to an escrow that is not the local mock escrow; it would be rejected anyway.
- `prove --mode groth16` can run for a long time: pass `timeout=None` and run it in a worker.
- Store `proof.json` and `*.verification.json` as run artifacts. Store `witness.json`, the tree
  file and `*.metrics.json` as secrets until disclosure. Never put them in the events stream, the
  run report or the database rows the web app reads.
- `execute` diagnostics (cycles, per-transaction gas) are private for the same reason. So is the
  `findings` list printed by `findings-tree` until disclosure. Every such block carries a
  `visibility` or `findingsVisibility` marker starting with `PRIVATE`: do not forward stdout of
  these commands to logs or event streams wholesale.
- `runHash` is public from delivery on. Hash a run record that says nothing about the result, and
  include a random salt, so the hash cannot be matched against guesses of the record.
- One scenario is rewarded once. If a scenario breaks several invariants, prove and commit it
  against the highest tier only.
- Before the first donation with matching, the requester (or the operator) calls
  `designateSponsor(id, sponsor)`; only that account can open the pool.

## Talking to the escrow

Addresses come from `contracts/deployments/31337.json`; the ABI from
`contracts/out/AuditEscrow.sol/AuditEscrow.json` (`.abi`).

```python
import json
from web3 import Web3

manifest = json.load(open("contracts/deployments/31337.json"))
abi = json.load(open("contracts/out/AuditEscrow.sol/AuditEscrow.json"))["abi"]
w3 = Web3(Web3.HTTPProvider(manifest["rpcUrl"]))
assert w3.eth.chain_id == 31337
escrow = w3.eth.contract(address=manifest["contracts"]["AuditEscrow"]["address"], abi=abi)

# Delivery: only hashes go on-chain.
commitment = Web3.solidity_keccak(["bytes32", "bytes32", "bytes32"], [summary_hash, technical_hash, salt])
escrow.functions.commitReport(request_id, commitment, tree["root"], run_hash).transact({"from": operator})

# After disclosureAt: the artifact's two hex strings and the Merkle path, unchanged.
finding = tree["findings"][0]
escrow.functions.submitFinding(
    int(artifact["requestId"]), artifact["publicValues"], artifact["proof"], finding["proof"]
).transact({"from": any_account})
```

`abi.encode(bytes32, bytes32, bytes32)` of three static words equals their concatenation, which is
what `solidity_keccak` hashes here.

Which escrow: `config.mockVerifierEscrow` for mock artifacts, `config.groth16VerifierEscrow` for
real proofs. A request lives in exactly one of them, and proofs are bound to that address.

## Events to index

| Event | Use |
|---|---|
| `RequestCreated`, `ControllerVerified`, `PactRegistered` | request page, pact display |
| `Donated`, `Sponsored`, `MatchSponsorDesignated`, `MatchingOpened`, `Funded` | progress bar, donor list; `Funded` triggers the audit |
| `AuditStarted`, `ReportCommitted`, `Acknowledged`, `BaseFeeReleased` | constant-shape status during the embargo |
| `DisclosureOpened`, `FindingSubmitted`, `FindingAdjusted`, `FindingFinalized`, `ReportRevealed`, `ReportURIPublished` | public registry after disclosure; show a report only after checking its content against `summaryHash` |
| `Settled`, `RewardPaid`, `Refunded`, `LeftoverClaimed`, `UnusedMatchReturned`, `RequestFailed` | payouts |

During the embargo the public page must show only what these events show. In particular the
existing live run stream must not be exposed for a community request.

## Consistency checks worth automating

- `manifest.config.programVKey == bzprove vkey`: the deployed escrow matches the built guest.
- `manifest.config.demoTargetCodeHash == pact.targetCodeHash`: the chain and the guest agree on
  the target bytecode.
- `escrow.getRequest(id).invariantsHash == pact.invariantsHash` after `registerPact`.
- `artifact.escrow`, `chainId`, `requestId`, `claimant` equal the request's values before
  submitting.
