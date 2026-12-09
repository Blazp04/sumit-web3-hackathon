"""A throwaway local chain for tests and for `breachzero market dev-chain`.

The real local environment is the one in `scripts/local/` (Anvil on port 8545, deployed by
`contracts/script/Deploy.s.sol`, which writes `contracts/deployments/31337.json`). This helper
exists so the backend's tests and a self-contained demo can run on their own port without touching
that chain or its manifest. It deploys the *same compiled artifacts* from `contracts/out`, in the
same order and from the same accounts, and describes the result in the same manifest format.

It only ever talks to a loopback Anvil with chain id 31337, using the node's unlocked development
accounts. No private keys are involved.
"""

from __future__ import annotations

import json
import socket
import subprocess
import time
from pathlib import Path

from web3 import Web3

from breachzero.marketplace.chain import CONTRACTS, Deployment
from breachzero.marketplace.models import LOCAL_CHAIN_ID
from breachzero.policy import assert_sandbox_rpc
from breachzero.tools.base import sandbox_env, which

GENESIS_TIMESTAMP = 1767225600           # same clock as scripts/local/chain.sh
SEED_DEPOSIT = 10 * 10 ** 18
DEMO_USDC = 10_000 * 10 ** 6
ROLES = ["deployer", "operator", "treasury", "arbiter", "requester", "controller", "donorA", "donorB",
         "sponsor", "claimant"]
_ARTIFACTS = {"MockUSDC": "MockUSDC.sol/MockUSDC.json", "LocalMockVerifier": "LocalMockVerifier.sol/LocalMockVerifier.json",
              "SP1VerifierGroth16": "SP1VerifierGroth16.sol/SP1Verifier.json", "AuditEscrow": "AuditEscrow.sol/AuditEscrow.json",
              "DemoVaultSetup": "DemoVaultSetup.sol/DemoVaultSetup.json"}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def artifact(name: str, out: Path = CONTRACTS / "out") -> dict:
    return json.loads((out / _ARTIFACTS[name]).read_text())


def deploy(w3: Web3, rpc_url: str, program_vkey: str, out: Path = CONTRACTS / "out") -> dict:
    """Deploy the contract set and return a manifest in the documented format."""
    assert_sandbox_rpc(rpc_url, w3.eth.chain_id)
    accounts = w3.eth.accounts
    roles = dict(zip(ROLES, accounts))
    deployer = roles["deployer"]

    def create(name: str, *args, value: int = 0):
        art = artifact(name, out)
        tx = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]["object"]).constructor(*args).transact(
            {"from": deployer, "value": value})
        receipt = w3.eth.wait_for_transaction_receipt(tx)
        if receipt["status"] != 1:
            raise RuntimeError(f"deploying {name} failed")
        return w3.eth.contract(address=receipt["contractAddress"], abi=art["abi"])

    usdc = create("MockUSDC")
    mock = create("LocalMockVerifier")
    groth16 = create("SP1VerifierGroth16")
    vkey = bytes.fromhex(program_vkey[2:])
    escrow_mock = create("AuditEscrow", mock.address, vkey, roles["operator"], roles["treasury"], roles["arbiter"])
    escrow_groth16 = create("AuditEscrow", groth16.address, vkey, roles["operator"], roles["treasury"], roles["arbiter"])
    setup = create("DemoVaultSetup", value=SEED_DEPOSIT)
    vault = setup.functions.target().call()
    for role in ("requester", "controller", "donorA", "donorB", "sponsor"):
        w3.eth.wait_for_transaction_receipt(usdc.functions.mint(roles[role], DEMO_USDC).transact({"from": deployer}))

    def entry(address: str) -> dict:
        return {"address": address, "codeHash": "0x" + Web3.keccak(w3.eth.get_code(address)).hex().removeprefix("0x")}

    return {
        "chainId": LOCAL_CHAIN_ID, "rpcUrl": rpc_url,
        "contracts": {"AuditEscrow": entry(escrow_mock.address), "AuditEscrowGroth16": entry(escrow_groth16.address),
                      "MockUSDC": entry(usdc.address), "LocalMockVerifier": entry(mock.address),
                      "SP1VerifierGroth16": entry(groth16.address), "DemoVaultSetup": entry(setup.address),
                      "DemoCommunityVault": entry(vault)},
        "roles": roles,
        "config": {"programVKey": program_vkey, "mockVerifierEscrow": "AuditEscrow",
                   "groth16VerifierEscrow": "AuditEscrowGroth16", "mockProofPrefix": "0xc26f238a",
                   "demoSeedDepositWei": SEED_DEPOSIT,
                   "demoTargetCodeHash": entry(vault)["codeHash"]},
    }


class LocalChain:
    """An Anvil process with the BreachZero contracts deployed."""

    def __init__(self, port: int | None = None):
        self.port = port or _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.proc: subprocess.Popen | None = None
        self.manifest: dict | None = None

    def start(self, program_vkey: str, manifest_path: Path | None = None) -> Deployment:
        exe = which("anvil")
        if exe is None:
            raise RuntimeError("anvil (Foundry) is not installed")
        self.proc = subprocess.Popen(
            [exe, "--host", "127.0.0.1", "--port", str(self.port), "--chain-id", str(LOCAL_CHAIN_ID), "--hardfork",
             "prague", "--accounts", "10", "--balance", "10000", "--timestamp", str(GENESIS_TIMESTAMP)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=sandbox_env())
        w3 = Web3(Web3.HTTPProvider(self.url))
        for _ in range(100):
            try:
                if w3.is_connected():
                    break
            except Exception:
                pass
            time.sleep(0.1)
        else:
            self.stop()
            raise RuntimeError("anvil did not start")
        self.manifest = deploy(w3, self.url, program_vkey)
        if manifest_path:
            manifest_path.parent.mkdir(parents=True, exist_ok=True)
            manifest_path.write_text(json.dumps(self.manifest, indent=2))
        return Deployment.from_manifest(self.manifest, source=str(manifest_path or "ephemeral"))

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()
