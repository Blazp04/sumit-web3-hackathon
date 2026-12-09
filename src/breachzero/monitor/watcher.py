"""Block-by-block watcher: collects transactions, events, traces and state for watched
contracts, runs the detectors and dispatches alerts. Strictly read-only."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from rich.console import Console
from web3 import Web3

from breachzero import events
from breachzero.models import Alert
from breachzero.monitor import detectors as D
from breachzero.monitor.alerts import AlertSink

console = Console()

DEFAULT_THRESHOLDS = {
    "outflow_pct": 20.0,             # % of contract balance leaving in one tx
    "outflow_eth": 100.0,            # absolute ETH per tx
    "zscore": 4.0,                   # vs rolling outflow baseline
    "failed_tx_burst": 3,
    "burst_window_blocks": 20,
    "correlation_window_blocks": 50,
    "fresh_contract_blocks": 50,
    "drain_window_blocks": 25,       # outflow_burst: native outflows are summed over this many blocks
    "drain_pct": 30.0,               # ... and compared with this % of the balance at the window start
    "drain_min_txs": 3,              # ... once at least this many transactions contributed (never fewer than 2)
}


@dataclass
class MonitorConfig:
    rpc: str
    contracts: list[D.WatchedContract]
    thresholds: dict = field(default_factory=lambda: dict(DEFAULT_THRESHOLDS))
    poll_interval: float = 2.0
    alerts_file: Path = Path("alerts.jsonl")
    webhook: str | None = None
    llm_triage: bool = False
    authorization: Path | None = None
    min_severity_console: str = "low"
    # Trace every transaction to catch internal calls into watched contracts that emit no
    # events. Cheap on a dev chain, expensive on a public node; off by default.
    trace_all_txs: bool = False
    # Read the code of every contract created in a block and alert when it names a watched
    # contract. Costs a receipt and a code read per deployment transaction. Creations made inside
    # another call (factories) are only seen in traces that were fetched anyway.
    watch_deployments: bool = True

    @classmethod
    def load(cls, path: Path | None, *, rpc: str, contracts: list[str], **kw) -> "MonitorConfig":
        data = yaml.safe_load(Path(path).read_text()) if path else {}
        by_addr = {c["address"].lower(): c for c in data.get("contracts", [])}
        for a in contracts:
            by_addr.setdefault(a.lower(), {"address": a})
        watched = []
        for addr, c in by_addr.items():
            sigs = D.DEFAULT_PRIVILEGED_SIGS + c.get("privileged_functions", [])
            if c.get("abi"):
                sigs += _privileged_from_abi(Path(c["abi"]))
            watched.append(D.WatchedContract(
                address=Web3.to_checksum_address(addr), name=c.get("name", ""),
                trusted_admins={x.lower() for x in c.get("trusted_admins", [])},
                privileged_selectors={D.selector(s): s for s in sigs},
                view_probes=c.get("view_probes", ["owner()(address)", "paused()(bool)"]),
                storage_slots={**D.EIP1967_SLOTS, **c.get("storage_slots", {})},
            ))
        th = dict(DEFAULT_THRESHOLDS)
        th.update(data.get("thresholds", {}))
        for switch in ("trace_all_txs", "watch_deployments"):
            if switch in data:
                kw.setdefault(switch, bool(data[switch]))
        return cls(rpc=rpc, contracts=watched, thresholds=th, **kw)


def _privileged_from_abi(path: Path) -> list[str]:
    import re
    abi = json.loads(path.read_text())
    abi = abi.get("abi", abi) if isinstance(abi, dict) else abi
    out = []
    pat = re.compile(r"^(set|update|change|grant|revoke|upgrade|pause|unpause|sweep|mint|rescue|emergency|"
                     r"transferOwnership|renounce|withdrawAll|migrate|initialize)", re.I)
    for f in abi:
        if f.get("type") == "function" and f.get("stateMutability") not in ("view", "pure") and pat.match(f["name"]):
            out.append(f"{f['name']}({','.join(i['type'] for i in f.get('inputs', []))})")
    return out


class Monitor:
    def __init__(self, cfg: MonitorConfig):
        self.cfg = cfg
        self.w3 = Web3(Web3.HTTPProvider(cfg.rpc, request_kwargs={"timeout": 30}))
        self.chain_id = self.w3.eth.chain_id
        self.state = D.MonitorState()
        self.sink = AlertSink(cfg.alerts_file, cfg.webhook)
        self.trace_supported: bool | None = None
        self.probe_values: dict[tuple[str, str], object] = {}
        self.watched = {c.address.lower(): c for c in cfg.contracts}
        self.triage = None
        if cfg.llm_triage:
            from breachzero.monitor.triage import AlertTriage
            self.triage = AlertTriage()
        self.alerts: list[Alert] = []

    # ------------------------------------------------------------------ probes
    def _probe(self, c: D.WatchedContract, block: int) -> dict[str, object]:
        vals: dict[str, object] = {}
        for p in c.view_probes:
            name, _, ret = p.partition(")(")
            fn_sig, ret = name + ")", ret.rstrip(")")
            try:
                raw = self.w3.eth.call({"to": c.address, "data": D.selector(fn_sig)}, block_identifier=block)
                if not raw:
                    continue
                v = self.w3.codec.decode([ret], raw)[0] if ret else raw.hex()
                vals[fn_sig] = v.lower() if isinstance(v, str) else v
            except Exception:
                continue
        for name, slot in c.storage_slots.items():
            try:
                v = self.w3.eth.get_storage_at(c.address, int(slot, 16), block_identifier=block)
                iv = int.from_bytes(v, "big")
                if iv or (c.address.lower(), name) in self.probe_values:
                    vals[name] = "0x" + v.hex()[-40:] if iv < 2**160 and iv > 2**100 else hex(iv)
            except Exception:
                continue
        return vals

    def _trace(self, tx_hash: str) -> dict | None:
        if self.trace_supported is False:
            return None
        try:
            res = self.w3.provider.make_request("debug_traceTransaction", [tx_hash, {"tracer": "callTracer"}])
            if "error" in res:
                raise RuntimeError(res["error"])
            self.trace_supported = True
            return res["result"]
        except Exception:
            if self.trace_supported is None:
                console.print("[yellow]debug_traceTransaction unavailable: trace-based detectors disabled[/]")
            self.trace_supported = False
            return None

    @staticmethod
    def _touches(frame: dict | None, addr: str) -> bool:
        if not frame:
            return False
        if (frame.get("to") or "").lower() == addr:
            return True
        return any(Monitor._touches(c, addr) for c in frame.get("calls") or [])

    @staticmethod
    def _native_flows(frame: dict | None, addr: str) -> tuple[int, int, str | None]:
        out = inn = 0
        caller = None
        # A transfer only happened if neither its own frame nor any enclosing frame reverted: a
        # reverted parent undoes the transfers of children that succeeded on their own.
        stack = [(frame, False)] if frame else []
        while stack:
            f, undone = stack.pop()
            undone = undone or f.get("error") is not None
            v = int(f.get("value") or "0x0", 16) if isinstance(f.get("value"), str) else int(f.get("value") or 0)
            if f.get("type") in ("CALL", "CREATE", "CREATE2", "SELFDESTRUCT") and not undone:
                if (f.get("from") or "").lower() == addr:
                    out += v
                if (f.get("to") or "").lower() == addr:
                    inn += v
            if (f.get("to") or "").lower() == addr and caller is None:
                caller = (f.get("from") or "").lower()
            stack.extend((c, undone) for c in f.get("calls") or [])
        return out, inn, caller

    def _receipt(self, tx_hash: str) -> dict:
        receipt = dict(self.w3.eth.get_transaction_receipt(tx_hash))
        receipt["logs"] = [dict(l) for l in receipt.get("logs", [])]
        return receipt

    def _code(self, addr: str, block: int) -> bytes:
        try:
            return bytes(self.w3.eth.get_code(Web3.to_checksum_address(addr), block_identifier=block))
        except Exception:
            return b""

    def _creations(self, tx: dict, trace: dict | None, receipt: dict | None, block: int) -> list[D.Creation]:
        """Contracts this transaction created and that still exist after it. With a trace, every
        CREATE/CREATE2 frame; without one, only a deployment transaction (named by its receipt)."""
        if trace is not None:
            found = D.creations_in_trace(trace)
            for c in found:
                if not c.runtime_code:  # the tracer gave no deployed code: ask the node before trusting "empty"
                    c.runtime_code = self._code(c.address, block)
            return found
        created = (receipt or {}).get("contractAddress")
        if not created or tx.get("to") or int(receipt.get("status", 1)) != 1:
            return []
        return [D.Creation(deployer=(tx.get("from") or "").lower(), address=created.lower(),
                           init_code=D._bytes(tx.get("input") or tx.get("data")),
                           runtime_code=self._code(created, block))]

    # ------------------------------------------------------------------ main
    def process_block(self, n: int) -> list[Alert]:
        block = self.w3.eth.get_block(n, full_transactions=True)
        new_alerts: list[Alert] = []
        touched = 0
        log_tx = set()
        try:
            logs = self.w3.eth.get_logs({"fromBlock": n, "toBlock": n, "address": [c.address for c in self.cfg.contracts]})
            log_tx = {D._hex(l["transactionHash"]) for l in logs}
        except Exception:
            pass
        probes_before = {a: self._probe(c, n - 1) if n > 0 else {} for a, c in self.watched.items()}
        for tx in block["transactions"]:
            txd = dict(tx)
            h = D._hex(txd["hash"])
            to = (txd.get("to") or "").lower()
            trace = None
            relevant = [a for a in self.watched if a == to or h in log_tx]
            if relevant or self.cfg.trace_all_txs:
                # Internal calls (e.g. via an attack contract) only show up in the trace.
                trace = self._trace(h)
                relevant = list(dict.fromkeys(relevant + [a for a in self.watched if self._touches(trace, a)]))
            # Deployments are checked for every transaction, whether or not it touches a watched
            # contract: an attack contract is usually deployed before it is first used.
            receipt = None
            creations: list[D.Creation] = []
            if self.cfg.watch_deployments and (trace is not None or not to):
                try:
                    receipt = self._receipt(h) if trace is None else None
                    creations = self._creations(txd, trace, receipt, n)
                except Exception:
                    pass  # a failed read here must not stop the other detectors from seeing this transaction
            referenced = [a for a in self.watched
                          if a not in relevant and any(D.creation_reference(x, a) for x in creations)]
            if not relevant and not referenced:
                continue
            if relevant:
                touched += 1
            if receipt is None:
                receipt = self._receipt(h)
            for addr in relevant + referenced:
                c = self.watched[addr]
                touches = addr in relevant
                out, inn, caller = self._native_flows(trace, addr)
                ctx = D.TxContext(chain_id=self.chain_id, block=n, tx=txd, receipt=receipt, trace=trace, watched=c,
                                  native_out=out, native_in=inn, direct_caller=caller, creations=creations)
                if touches:
                    try:
                        ctx.balance_before = self.w3.eth.get_balance(c.address, block_identifier=n - 1)
                    except Exception:
                        pass
                    if caller and caller != ctx.sender:
                        ctx.caller_code_age = self._code_age(caller, n)
                    ctx.token_outflows = self._token_outflows(receipt, addr, n)
                alerts: list[Alert] = []
                for det in D.DETECTORS:
                    if det is D.state_probes:
                        continue
                    if not touches and det is not D.attack_contract_deployed:
                        continue  # the tx only deployed code naming this contract; nothing else applies
                    alerts += det(ctx, self.state, self.cfg.thresholds)
                alerts = D.correlate(alerts, ctx, self.state, self.cfg.thresholds)
                new_alerts += alerts
        # State probes are block-granular: attribute changes to the last tx touching the contract.
        for addr, c in self.watched.items():
            after = self._probe(c, n)
            before = probes_before.get(addr, {})
            changes = {k: (before.get(k), v) for k, v in after.items() if k in before and before.get(k) != v}
            if changes:
                txs = [D._hex(t["hash"]) for t in block["transactions"]
                       if (dict(t).get("to") or "").lower() == addr] or [D._hex(t["hash"]) for t in block["transactions"]]
                ctx = D.TxContext(chain_id=self.chain_id, block=n, tx=dict(block["transactions"][-1]) if block["transactions"] else {"hash": "0x"},
                                  receipt={"logs": []}, trace=None, watched=c, probe_changes=changes)
                al = D.state_probes(ctx, self.state, self.cfg.thresholds)
                for a in al:
                    a.transactions = txs[-3:]
                new_alerts += al
        for a in new_alerts:
            if self.triage:
                self.triage.assess(a)
            self.sink.emit(a)
            events.emit("monitor.alert", alert=a.model_dump(mode="json"))
        self.alerts += new_alerts
        events.emit("monitor.block", number=n, txs=len(block["transactions"]), touched=touched,
                    alerts=[a.id for a in new_alerts],
                    severity=max((a.severity for a in new_alerts), key=lambda s: s.rank).value if new_alerts else None)
        return new_alerts

    def _code_age(self, addr: str, n: int) -> int | None:
        try:
            if not self.w3.eth.get_code(Web3.to_checksum_address(addr), block_identifier=n):
                return None
            lo, hi = max(0, n - self.cfg.thresholds["fresh_contract_blocks"] - 1), n
            if self.w3.eth.get_code(Web3.to_checksum_address(addr), block_identifier=lo):
                return None  # older than the freshness window
            while lo < hi:  # binary search for the deployment block
                mid = (lo + hi) // 2
                if self.w3.eth.get_code(Web3.to_checksum_address(addr), block_identifier=mid):
                    hi = mid
                else:
                    lo = mid + 1
            return n - lo
        except Exception:
            return None

    def _token_outflows(self, receipt: dict, addr: str, n: int) -> list[dict]:
        out = []
        for l in receipt.get("logs", []):
            t = l.get("topics") or []
            if len(t) == 3 and D._hex(t[0]) == D.TRANSFER_TOPIC and D._addr_topic(t[1]) == addr:
                amount = int(D._hex(l["data"]), 16) if l.get("data") else 0
                token = l["address"]
                pct = None
                try:
                    bal = self.w3.eth.call({"to": token, "data": D.selector("balanceOf(address)") + addr[2:].rjust(64, "0")},
                                           block_identifier=n - 1)
                    before = int(bal.hex() or "0", 16)
                    pct = amount / before * 100 if before else None
                except Exception:
                    pass
                out.append({"token": token, "to": D._addr_topic(t[2]), "amount": str(amount), "pct": pct})
        return out

    def run(self, from_block: int | None = None, max_blocks: int | None = None, stop_event=None) -> None:
        nxt = from_block if from_block is not None else self.w3.eth.block_number
        names = ", ".join(f"{c.name or ''} {c.address}" for c in self.cfg.contracts)
        console.print(f"[bold]BreachZero monitor[/] chain {self.chain_id} · watching {names} · from block {nxt}")
        processed = 0
        while not (stop_event and stop_event.is_set()):
            head = self.w3.eth.block_number
            while nxt <= head:
                self.process_block(nxt)
                nxt += 1
                processed += 1
                if max_blocks is not None and processed >= max_blocks:
                    return
            time.sleep(self.cfg.poll_interval)
