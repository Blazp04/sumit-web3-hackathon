"""Local sandbox chain (Anvil) lifecycle and guarded interaction helpers."""

from __future__ import annotations

import json
import socket
import subprocess
import time
from pathlib import Path

from web3 import Web3

from breachzero.policy import SANDBOX_CHAIN_IDS, PolicyViolation, assert_sandbox_rpc
from breachzero.tools.base import run, sandbox_env, which

# Anvil's deterministic development accounts (public test keys of the default mnemonic
# "test test ... junk"). They only hold value on the local sandbox chain.
ANVIL_KEYS = [
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
]
ROLES = {"deployer": 0, "user": 1, "attacker": 2, "observer": 3}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class SandboxChain:
    """An ephemeral Anvil node bound to 127.0.0.1 with chain id 31337."""

    def __init__(self, port: int | None = None, chain_id: int = 31337, block_time: int | None = None):
        if chain_id not in SANDBOX_CHAIN_IDS:
            raise PolicyViolation(f"chain id {chain_id} is not a sandbox chain id")
        self.port = port or _free_port()
        self.chain_id = chain_id
        self.block_time = block_time
        self.proc: subprocess.Popen | None = None
        self.url = f"http://127.0.0.1:{self.port}"

    def start(self) -> "SandboxChain":
        exe = which("anvil")
        if exe is None:
            raise RuntimeError("anvil (Foundry) is not installed")
        cmd = [exe, "--host", "127.0.0.1", "--port", str(self.port), "--chain-id", str(self.chain_id),
               "--accounts", "10", "--balance", "10000", "--steps-tracing"]
        if self.block_time:
            cmd += ["--block-time", str(self.block_time)]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     env=sandbox_env())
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
        self.verify()
        return self

    def verify(self) -> None:
        """Re-check before every state-changing action that we are on the sandbox."""
        assert_sandbox_rpc(self.url, self.w3().eth.chain_id)

    def w3(self) -> Web3:
        return Web3(Web3.HTTPProvider(self.url))

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    # ------------------------------------------------------------------ actions
    def deploy(self, workspace: Path, contract_id: str, constructor_args: list[str] | None = None,
               value: str | None = None, role: str = "deployer") -> dict:
        """Deploy `src/File.sol:Name` with forge create. Returns {address, tx, ok, output}."""
        self.verify()
        cmd = ["forge", "create", contract_id, "--rpc-url", self.url, "--private-key",
               ANVIL_KEYS[ROLES[role]], "--broadcast", "--json"]
        if value:
            cmd += ["--value", value]
        if constructor_args:
            cmd += ["--constructor-args", *constructor_args]
        tr, out, err = run("forge-create", cmd, cwd=workspace, timeout=180)
        result = {"ok": False, "address": None, "tx": None, "output": tr.stdout_tail}
        start = out.find("{")
        if start >= 0:
            try:
                data = json.loads(out[start:out.rfind("}") + 1])
                result.update(ok=bool(data.get("deployedTo")), address=data.get("deployedTo"),
                              tx=data.get("transactionHash"))
            except json.JSONDecodeError:
                pass
        return result

    def cast(self, args: list[str], role: str | None = None, workspace: Path | None = None) -> str:
        """Run a cast subcommand against the sandbox only (call/send/balance/storage/...)."""
        self.verify()
        allowed = {"call", "send", "balance", "storage", "code", "receipt", "tx", "block-number",
                   "logs", "run", "estimate", "nonce", "rpc"}
        if not args or args[0] not in allowed:
            raise PolicyViolation(f"cast subcommand {args[:1]} is not allowed in the sandbox tool")
        rpc_allowed = {"eth_getStorageAt", "eth_getBalance", "eth_getCode", "eth_call",
                       "debug_traceTransaction", "anvil_setBalance", "anvil_mine", "evm_mine",
                       "evm_increaseTime", "anvil_impersonateAccount",
                       "anvil_stopImpersonatingAccount"}
        if args[0] == "rpc" and (len(args) < 2 or args[1] not in rpc_allowed):
            raise PolicyViolation(f"rpc method {args[1:2]} is not allowed in the sandbox tool")
        cmd = ["cast", *args, "--rpc-url", self.url]
        if args[0] == "send":
            cmd += ["--private-key", ANVIL_KEYS[ROLES[role or "attacker"]]]
        tr, out, err = run("cast", cmd, cwd=workspace or Path.cwd(), timeout=120)
        return (out + ("\n" + err if err else "")).strip() or tr.summary

    def snapshot(self) -> str:
        return self.w3().provider.make_request("evm_snapshot", [])["result"]

    def revert(self, snap_id: str) -> None:
        self.w3().provider.make_request("evm_revert", [snap_id])
