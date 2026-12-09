"""Monitoring sessions for the web app: the sandbox drill, or a read-only watch of a real contract."""

from __future__ import annotations

import datetime as dt
import json
import logging
import re
import threading
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from breachzero import events
from breachzero.models import utcnow
from breachzero.policy import SANDBOX_CHAIN_IDS, is_loopback_url
from breachzero.sandbox.workspace import ROOT
from breachzero.server import mode as M
from breachzero.server.core import EventLog, read_json, write_json
from breachzero.store import INTERRUPTED_SESSION, Store

log = logging.getLogger("breachzero.monitors")
RUNS = ROOT / "runs"
_ID = re.compile(r"monitor-[a-z]+-[0-9]{8}-[0-9]{6}")


@dataclass
class ActiveSession:
    id: str
    log: EventLog
    stop: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread | None = None


class MonitorManager:
    """Monitoring sessions in worker threads. Sessions, their event logs and alerts live in the database;
    the session folder keeps JSONL copies next to the drill's sandbox files."""

    def __init__(self, runs_dir: Path = RUNS, store: Store | None = None):
        self.runs_dir = runs_dir
        self.store = store or Store.from_env(runs_dir)
        self.active: dict[str, ActiveSession] = {}

    def _record(self, sid: str):
        def on_append(ev: dict) -> None:
            self.store.add_event(sid, ev)
            if ev["type"] == "monitor.alert":
                self.store.add_alert(sid, ev["alert"])
        return on_append

    def _save(self, d: Path, meta: dict) -> None:
        write_json(d / "meta.json", meta)
        try:
            self.store.put_session(meta)
        except Exception:
            log.exception("could not record session %s", meta["id"])

    def _new(self, kind: str, meta: dict) -> tuple[Path, dict, ActiveSession]:
        sid = f"monitor-{kind}-{dt.datetime.now():%Y%m%d-%H%M%S}"
        d = self.runs_dir / sid
        d.mkdir(parents=True, exist_ok=True)
        meta = {"id": sid, "kind": kind, "status": "running", "started_at": utcnow(), "finished_at": None,
                "error": None, **meta}
        s = ActiveSession(sid, EventLog(d / "events.jsonl", on_append=self._record(sid)))
        self.active[sid] = s
        self.store.put_session(meta)  # the session row exists before any of its alerts
        write_json(d / "meta.json", meta)
        return d, meta, s

    def _run(self, d: Path, meta: dict, s: ActiveSession, work) -> None:
        def target():
            with events.capture(s.log.append):
                try:
                    work()
                    meta.update(status="finished", finished_at=utcnow())
                except Exception as e:
                    traceback.print_exc()
                    meta.update(status="failed", error=f"{type(e).__name__}: {e}"[:500], finished_at=utcnow())
                    events.emit("monitor.failed", error=meta["error"])
                finally:
                    self._save(d, meta)
                    s.log.close()

        s.thread = threading.Thread(target=target, name=s.id, daemon=True)
        s.thread.start()

    # ------------------------------------------------------------------ start / stop
    def start_drill(self) -> str:
        from breachzero.monitor.drill import run_drill

        if any(s.id.startswith("monitor-drill") and s.thread and s.thread.is_alive() for s in self.active.values()):
            raise ValueError("a drill is already running")
        d, meta, s = self._new("drill", {"title": "Sandbox drill", "chain_id": 31337, "sandbox": True, "demo": True,
                                         "contracts": [{"name": "CommunityVault", "address": None}]})

        def on_ready(mon, vault):
            meta["contracts"] = [{"name": "CommunityVault", "address": vault}]
            self._save(d, meta)

        self._run(d, meta, s, lambda: run_drill(d, pace_s=0.9, on_ready=on_ready, stop=s.stop))
        return s.id

    def start_watch(self, rpc: str, contracts: list[dict], demo: bool | None = None) -> str:
        """A read-only watch. `demo` is the mode it is started in; without one, a sandbox chain is demo."""
        from web3 import Web3

        from breachzero.monitor.watcher import Monitor, MonitorConfig

        u = urlparse(rpc)
        if u.scheme not in {"http", "https"} or not u.hostname:
            raise ValueError("RPC must be an http(s) URL")
        if not contracts:
            raise ValueError("add at least one contract address")
        for c in contracts:
            if not Web3.is_address(c.get("address", "")):
                raise ValueError(f"{c.get('address')!r} is not a contract address")
        d = None
        cfg = MonitorConfig.load(None, rpc=rpc, contracts=[c["address"] for c in contracts], poll_interval=2.0,
                                 alerts_file=Path("unused"))
        names = {c["address"].lower(): c.get("name") or "" for c in contracts}
        for wc in cfg.contracts:
            wc.name = names.get(wc.address.lower(), "")
        try:
            mon = Monitor(cfg)  # connects and reads the chain id
        except Exception as e:
            raise ValueError(f"could not reach the RPC endpoint: {type(e).__name__}") from e
        sandbox = mon.chain_id in SANDBOX_CHAIN_IDS and is_loopback_url(rpc)
        listed = [{"name": wc.name, "address": wc.address} for wc in cfg.contracts]
        d, meta, s = self._new("watch", {"title": listed[0]["name"] or "Watched contract", "chain_id": mon.chain_id,
                                         "sandbox": sandbox, "contracts": listed, "rpc_host": u.hostname,
                                         "demo": sandbox if demo is None else bool(demo)})
        mon.sink.path = d / "alerts.jsonl"

        def work():
            events.emit("monitor.started", chain_id=mon.chain_id, rpc=u.hostname, sandbox=sandbox, contracts=listed)
            mon.run(stop_event=s.stop)
            events.emit("monitor.stopped", alerts=len(mon.alerts))

        self._run(d, meta, s, work)
        return s.id

    def stop(self, sid: str) -> bool:
        s = self.active.get(sid)
        if not s:
            return False
        s.stop.set()
        return True

    # ------------------------------------------------------------------ read
    def log_for(self, sid: str) -> EventLog | None:
        s = self.active.get(sid)
        if s:
            return s.log
        if not _ID.fullmatch(sid) or self.store.session(sid) is None:
            return None
        return EventLog.replay(self.store.events(sid))

    @staticmethod
    def _alerts(d: Path) -> list[dict]:
        out = []
        p = d / "alerts.jsonl"
        if p.exists():
            for line in p.read_text().splitlines():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out

    def _live(self, meta: dict) -> dict:
        """A session recorded as running whose worker is gone was cut off by a restart or a crash."""
        s = self.active.get(meta["id"])
        if meta["status"] == "running" and (s is None or (s.thread is not None and not s.thread.is_alive())):
            return {**meta, "status": "failed", "error": INTERRUPTED_SESSION}
        return meta

    def list(self, demo: bool | None = None) -> list[dict]:
        """Newest first. `demo` True or False keeps the sessions of that mode only (see `server/mode.py`)."""
        self.sync_from_disk()
        # The table also holds the firewall's drill sessions (ids `firewall-drill-...`); they have
        # their own list under /api/firewall and are not monitoring sessions.
        out = M.only((self._live(m) for m in self.store.sessions() if _ID.fullmatch(m["id"])), demo, M.session_is_demo)
        return sorted(out, key=lambda s: s["id"].split("-", 2)[2], reverse=True)

    def detail(self, sid: str) -> dict | None:
        if not _ID.fullmatch(sid):
            return None
        meta = self.store.session(sid)
        if meta is None:
            return None
        return {"summary": self._live(meta), "alerts": self.store.alerts(sid)}

    def sync_from_disk(self) -> int:
        """Record sessions that exist on disk but not in the database (from before it existed, or
        recorded by examples/monitor_demo.py)."""
        if not self.runs_dir.exists():
            return 0
        known = self.store.session_ids()
        added = 0
        for d in sorted(self.runs_dir.iterdir()):
            if d.name in known or d.name in self.active or not d.is_dir() or not _ID.fullmatch(d.name):
                continue
            alerts = self._alerts(d)
            meta = read_json(d / "meta.json")
            if meta is None:  # session recorded by examples/monitor_demo.py before the web app existed
                stamp = d.name.rsplit("-", 2)[-2:]
                meta = {"id": d.name, "kind": "drill", "title": "Sandbox drill (CLI)", "status": "finished",
                        "started_at": alerts[0]["created_at"] if alerts else None,
                        "finished_at": alerts[-1]["created_at"] if alerts else None,
                        "chain_id": alerts[0]["chain_id"] if alerts else 31337, "sandbox": True, "error": None,
                        "contracts": [{"name": "CommunityVault", "address": alerts[0]["contract"]}] if alerts else [],
                        "stamp": "-".join(stamp)}
            elif meta.get("status") == "running":  # its process is gone
                meta = {**meta, "status": "failed", "error": INTERRUPTED_SESSION}
            try:
                self.store.import_session(meta, EventLog.load(d / "events.jsonl").events, alerts)
                added += 1
            except Exception:
                log.exception("could not import session %s", d.name)
        return added


def response_plan(chain_id: int, contract: str, action: str, sandbox: bool) -> dict:
    """Describe a response action without sending anything. Execution stays in `breachzero respond`."""
    from web3 import Web3

    from breachzero.monitor.detectors import selector

    if not Web3.is_address(contract):
        raise ValueError("not a contract address")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\(\)", action):
        raise ValueError("only argument-less actions such as pause() are supported")
    live = not (sandbox and chain_id in SANDBOX_CHAIN_IDS)
    return {
        "dry_run": True, "chain_id": chain_id, "contract": Web3.to_checksum_address(contract), "action": action,
        "calldata": selector(action), "live_chain": live,
        "message": f"Dry run: would call {action} on {Web3.to_checksum_address(contract)} (chain {chain_id}). "
                   "Nothing was sent.",
        "requirements": ([
            "An unexpired authorization file naming this chain, contract and action",
            "The --execute flag on `breachzero respond`",
            "A confirmation typed by the operator in the terminal",
        ] if live else ["Sandbox chain: `breachzero respond --execute` signs with the local development key"]),
        "command": f"breachzero respond --rpc $RPC_URL --contract {Web3.to_checksum_address(contract)} "
                   f"--action '{action}'" + (" --authorization authorization.yaml --execute" if live else " --execute"),
    }
