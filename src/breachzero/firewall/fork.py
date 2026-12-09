"""A throwaway fork of a chain, for simulating a transaction before it exists.

The screener and the verdict service both need the same primitive: copy the chain as it is now,
run one transaction on the copy, and look at what it did (receipt, call trace, revert reason, and
the alerts the monitor's detectors raise for it). The copy is a local Anvil process that forks the
upstream RPC; nothing is ever sent upstream. Reads of state the fork has not seen yet go to the
upstream node, so a read-only endpoint is enough.

The simulation is honest about being one: a contract can tell it is on a fork (the screener is the
transaction's origin, the block is not the one it will land in), which is why the on-chain guard
checks run again at execution time and never rely on what was seen here.
"""

from __future__ import annotations

import socket
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any

from web3 import Web3

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.models import Alert
from breachzero.monitor import detectors as D
from breachzero.monitor.watcher import DEFAULT_THRESHOLDS, Monitor, MonitorConfig
from breachzero.policy import is_loopback_url
from breachzero.tools.base import sandbox_env, which

SIM_GAS = 5_000_000


class ForkError(RuntimeError):
    pass


@dataclass
class SimResult:
    ok: bool                         # the transaction was mined and did not revert
    tx_hash: str
    block: int
    gas_used: int
    receipt: dict
    trace: dict | None
    revert: dict | None = None       # decoded by firewall.abi.decode_error when it reverted
    alerts: list[Alert] = field(default_factory=list)

    @property
    def revert_text(self) -> str | None:
        return None if self.ok else A.describe_error(self.revert)


class _NullSink:
    """The monitor prints and stores every alert it raises; a simulation's alerts are not real ones."""

    path = None

    def emit(self, alert: Alert) -> None:  # noqa: D401
        return None


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Fork:
    """`with Fork(rpc_url) as fork:` gives a private copy of the chain at its latest block."""

    def __init__(self, rpc_url: str, block: int | None = None, start_timeout: float = 20.0):
        self.upstream = rpc_url
        self.block = block
        self.start_timeout = start_timeout
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.proc: subprocess.Popen | None = None
        self.w3: Web3 = Web3(Web3.HTTPProvider(self.url, request_kwargs={"timeout": 30}))
        self.fork_block: int | None = None

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> "Fork":
        exe = which("anvil")
        if exe is None:
            raise ForkError("anvil (Foundry) is not installed")
        # Free gas: the sender of a simulated call must not need ETH for fees, and topping up its
        # balance instead would change what the call does.
        cmd = [exe, "--host", "127.0.0.1", "--port", str(self.port), "--fork-url", self.upstream,
               "--auto-impersonate", "--block-base-fee-per-gas", "0", "--gas-price", "0", "--steps-tracing"]
        if self.block is not None:
            cmd += ["--fork-block-number", str(self.block)]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=sandbox_env())
        deadline = time.monotonic() + self.start_timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise ForkError(f"anvil exited while forking {self.upstream}")
            try:
                if self.w3.is_connected():
                    self.fork_block = self.w3.eth.block_number
                    assert is_loopback_url(self.url)
                    return self
            except Exception:
                pass
            time.sleep(0.05)
        self.stop()
        raise ForkError("the fork did not start in time")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    def __enter__(self) -> "Fork":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # ------------------------------------------------------------------ primitives
    def rpc(self, method: str, params: list | None = None) -> Any:
        res = self.w3.provider.make_request(method, params or [])
        if "error" in res:
            raise ForkError(f"{method}: {res['error']}")
        return res.get("result")

    def warp(self, seconds: int) -> None:
        self.rpc("evm_increaseTime", [int(seconds)])
        self.rpc("evm_mine")

    def now(self) -> int:
        return int(self.w3.eth.get_block("latest")["timestamp"])

    def trace(self, tx_hash: str) -> dict | None:
        try:
            return self.rpc("debug_traceTransaction", [tx_hash, {"tracer": "callTracer"}])
        except ForkError:
            return None

    def send(self, tx: dict, watched: list[D.WatchedContract] | None = None,
             thresholds: dict | None = None) -> SimResult:
        """Run one transaction from any sender (impersonated) and report what happened.

        `tx` has from, to, data and value. A reverting transaction is still mined, so its trace and
        revert data are available. With `watched`, the monitor's detectors run over the new block
        and their alerts come back in the result.
        """
        req = {"from": Web3.to_checksum_address(tx["from"]), "to": Web3.to_checksum_address(tx["to"]),
               "data": tx.get("data") or "0x", "value": hex(int(tx.get("value") or 0)),
               "gas": hex(int(tx.get("gas") or SIM_GAS)),
               # A forking Anvil ignores --gas-price for its default price, so ask for a free
               # transaction explicitly: senders without ETH (routers, contracts) must be able to
               # run, and a funded sender must not pay a fee that changes what the call does.
               "gasPrice": "0x0"}
        tx_hash = self.rpc("eth_sendTransaction", [req])
        receipt = dict(self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30))
        trace = self.trace(tx_hash)
        ok = int(receipt.get("status", 0)) == 1
        revert = None
        if not ok:
            revert = A.decode_error((trace or {}).get("output")) or {"name": "Revert", "signature": "", "args": {}}
        result = SimResult(ok=ok, tx_hash=tx_hash, block=int(receipt["blockNumber"]), gas_used=int(receipt["gasUsed"]),
                           receipt=receipt, trace=trace, revert=revert)
        if watched:
            result.alerts = self.alerts(result.block, watched, thresholds)
        return result

    def alerts(self, block: int, watched: list[D.WatchedContract], thresholds: dict | None = None) -> list[Alert]:
        """What the monitor would have said about `block` of the fork."""
        return block_alerts(self.url, block, watched, thresholds)


def block_alerts(rpc_url: str, block: int, watched: list[D.WatchedContract],
                 thresholds: dict | None = None) -> list[Alert]:
    """Run the monitor's detectors over one block of any chain (a fork or the real one), read-only.

    Nothing is printed, stored or streamed: these alerts are an input to a decision, not incidents.
    Detectors that need history (bursts, baselines) see only this block.
    """
    cfg = MonitorConfig(rpc=rpc_url, contracts=watched, thresholds={**DEFAULT_THRESHOLDS, **(thresholds or {})},
                        alerts_file=None, trace_all_txs=True)  # type: ignore[arg-type]
    mon = Monitor(cfg)
    mon.sink = _NullSink()  # type: ignore[assignment]
    with events.capture(lambda *_: None):  # keep these out of any live event stream
        return mon.process_block(block)


def watched_guard(address: str, name: str = "", trusted_admins: set[str] | None = None,
                  privileged: list[str] | None = None, view_probes: list[str] | None = None) -> D.WatchedContract:
    """A guarded contract as the monitor sees it."""
    sigs = D.DEFAULT_PRIVILEGED_SIGS + (privileged or [])
    return D.WatchedContract(address=Web3.to_checksum_address(address), name=name,
                             trusted_admins={a.lower() for a in (trusted_admins or set())},
                             privileged_selectors={D.selector(s): s for s in sigs},
                             view_probes=view_probes or ["owner()(address)"], storage_slots=dict(D.EIP1967_SLOTS))
