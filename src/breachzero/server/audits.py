"""Audit runs for the web app: start a pipeline in a worker thread, list and read past runs."""

from __future__ import annotations

import difflib
import logging
import re
import threading
import traceback
import uuid
from dataclasses import dataclass
from pathlib import Path

from breachzero import events
from breachzero import report as reporting
from breachzero.models import utcnow
from breachzero.pipeline import AuditConfig, AuditPipeline
from breachzero.sandbox.workspace import ROOT
from breachzero.server import mode as M
from breachzero.server.core import EventLog, read_json, write_json
from breachzero.store import INTERRUPTED_RUN, Store

log = logging.getLogger("breachzero.audits")
RUNS = ROOT / "runs"
_RUN_ID = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}")
_SOL_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,80}\.sol$")

SAMPLES = [
    {
        "id": "community-vault", "name": "CommunityVault", "file": "CommunityVault.sol",
        "summary": "ETH vault with a withdrawal fee.",
        "note": "Deliberately vulnerable demo contract with four planted issues.",
        "contract": ROOT / "examples/contracts/CommunityVault.sol",
        "tests": ROOT / "examples/tests/CommunityVault.functional.t.sol",
    },
    {
        "id": "yield-pool", "name": "YieldPool", "file": "YieldPool.sol",
        "summary": "Staking pool that pays 1% per day.",
        "note": "Two economic flaws that Slither and Mythril do not report.",
        "contract": ROOT / "examples/contracts/YieldPool.sol",
        "tests": ROOT / "examples/tests/YieldPool.functional.t.sol",
    },
]

DEPTHS = {
    # per-iteration budgets; "standard" defers to config/acceptance.yaml
    "quick": {"fuzzing": {"budget_seconds": 10}, "mythril": {"timeout_seconds": 30}},
    "standard": {},
}


def samples() -> list[dict]:
    from breachzero.agents.scripted import PLAYBOOKS

    out = []
    for s in SAMPLES:
        src = s["contract"].read_text()
        out.append({"id": s["id"], "name": s["name"], "file": s["file"], "summary": s["summary"],
                    "note": s["note"], "lines": len(src.splitlines()), "source": src,
                    "has_tests": s["tests"].exists(), "has_playbook": s["file"] in PLAYBOOKS})
    return out


@dataclass
class ActiveRun:
    run_id: str
    log: EventLog
    thread: threading.Thread | None = None


class AuditManager:
    """Runs audits in worker threads. Run records, event logs and reports live in the database;
    the run folder keeps the evidence (workspace, versions, transcripts, rendered reports)."""

    def __init__(self, runs_dir: Path = RUNS, store: Store | None = None):
        self.runs_dir = runs_dir
        self.store = store or Store.from_env(runs_dir)
        self.active: dict[str, ActiveRun] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ start
    def start(self, *, sample: str | None, contracts: list[dict], tests: list[dict], mode: str,
              depth: str = "quick", max_iterations: int | None = None, demo: bool | None = None) -> str:
        """`demo` is the mode the run is started in (see `server/mode.py`); a sample or the scripted
        playbook is always demo."""
        if mode not in {"ai", "scripted", "tools"}:
            raise ValueError("mode must be ai, scripted or tools")
        contract_paths, test_paths = self._inputs(sample, contracts, tests)
        acc = AuditConfig.load_acceptance(ROOT / "config/acceptance.yaml")
        for k, v in DEPTHS.get(depth, {}).items():
            acc[k].update(v)
        if max_iterations:
            acc["max_iterations"] = max(1, min(int(max_iterations), 5))

        client, label = None, None
        if mode == "scripted":
            from breachzero.agents.scripted import LABEL, PLAYBOOKS, ScriptedClient

            names = [p.name for p in contract_paths]
            if len(names) != 1 or names[0] not in PLAYBOOKS or not sample:
                raise ValueError("a scripted playbook exists only for the CommunityVault sample")
            client, label = ScriptedClient(PLAYBOOKS[names[0]](), pace_s=1.1), LABEL
        cfg = AuditConfig(contracts=contract_paths, functional_tests=test_paths, use_ai=mode != "tools",
                          acceptance=acc, runs_dir=self.runs_dir, llm_client=client, agent_label=label)
        pipeline = AuditPipeline(cfg)
        run_id = pipeline.run_id
        meta = {"run_id": run_id, "target": pipeline.report.target, "mode": mode, "depth": depth,
                "sample": sample, "status": "running", "started_at": utcnow(), "finished_at": None,
                "accepted": None, "error": None, "demo": bool(sample or mode == "scripted" or demo)}
        uploaded = None if sample else [{"kind": kind, "name": f["name"], "content": f["content"]}
                                        for kind, items in (("contract", contracts), ("test", tests)) for f in items]
        event_log = EventLog(pipeline.run_dir / "events.jsonl", on_append=lambda ev: self.store.add_event(run_id, ev))
        run = ActiveRun(run_id, event_log)

        def work():
            with events.capture(event_log.append):
                try:
                    report = pipeline.run()
                    meta.update(status="finished", accepted=report.accepted, finished_at=utcnow())
                except Exception as e:  # surface the failure to the UI instead of dying silently
                    traceback.print_exc()
                    meta.update(status="failed", error=f"{type(e).__name__}: {e}"[:600], finished_at=utcnow())
                    events.emit("run.failed", error=meta["error"])
                finally:
                    write_json(pipeline.run_dir / "meta.json", meta)
                    try:  # the record is final before the stream closes, so the UI reads the finished run
                        self.store.finish_run(meta, read_json(pipeline.run_dir / "report.json"),
                                              read_json(pipeline.run_dir / "tool_findings.json"))
                    except Exception:
                        log.exception("could not record the result of %s", run_id)
                    event_log.close()

        run.thread = threading.Thread(target=work, name=f"audit-{run_id}", daemon=True)
        with self._lock:
            self.active[run_id] = run
        try:
            self.store.put_run(meta, inputs=uploaded)
        except Exception:
            with self._lock:
                self.active.pop(run_id, None)
            raise
        write_json(pipeline.run_dir / "meta.json", meta)
        run.thread.start()
        return run_id

    def _inputs(self, sample, contracts, tests) -> tuple[list[Path], list[Path]]:
        if sample:
            s = next((x for x in SAMPLES if x["id"] == sample), None)
            if s is None:
                raise ValueError(f"unknown sample {sample!r}")
            return [s["contract"]], [s["tests"]] if s["tests"].exists() else []
        if not contracts:
            raise ValueError("provide a sample or at least one Solidity file")
        up = self.runs_dir / "_uploads" / uuid.uuid4().hex[:10]
        out: tuple[list[Path], list[Path]] = ([], [])
        for group, items, sub in ((0, contracts, "src"), (1, tests, "tests")):
            for f in items:
                name, content = str(f.get("name", "")), str(f.get("content", ""))
                if not _SOL_NAME.match(name):
                    raise ValueError(f"invalid file name {name!r}: expected something like Vault.sol")
                if len(content) > 400_000:
                    raise ValueError(f"{name} is too large")
                (up / sub).mkdir(parents=True, exist_ok=True)
                p = up / sub / name
                p.write_text(content)
                out[group].append(p)
        return out

    # ------------------------------------------------------------------ read
    def log_for(self, run_id: str) -> EventLog | None:
        run = self.active.get(run_id)
        if run:
            return run.log
        if not _RUN_ID.fullmatch(run_id) or self.store.run(run_id) is None:
            return None
        return EventLog.replay(self.store.events(run_id))

    def _dir(self, run_id: str) -> Path | None:
        if not _RUN_ID.fullmatch(run_id):
            return None
        d = self.runs_dir / run_id
        return d if d.is_dir() else None

    def _live(self, meta: dict) -> dict:
        """A run recorded as running that this process is not running was cut off by a restart."""
        if meta["status"] == "running" and meta["run_id"] not in self.active:
            return {**meta, "status": "failed", "error": INTERRUPTED_RUN}
        return meta

    def list(self, demo: bool | None = None) -> list[dict]:
        """Newest first. `demo` True or False keeps the runs of that mode only (see `server/mode.py`)."""
        self.sync_from_disk()
        return M.only((self._live(r) for r in self.store.runs()), demo, M.run_is_demo)

    def detail(self, run_id: str) -> dict | None:
        if not _RUN_ID.fullmatch(run_id):
            return None
        rec = self.store.run(run_id)
        if rec is None:
            return None
        summary = {**self._live(rec["meta"]), **rec["digest"], "has_events": rec["has_events"]}
        summary["demo"] = M.run_is_demo(summary)
        d = self._dir(run_id)
        versions = sorted((p.name for p in (d / "versions").glob("v*") if p.is_dir()),
                          key=lambda n: int(n[1:])) if d and (d / "versions").exists() else []
        return {"summary": summary, "report": rec["report"], "versions": versions,
                "tool_findings": rec["tool_findings"] or [],
                "diff": self._diff(d, versions) if d and len(versions) > 1 else []}

    # ------------------------------------------------------------------ import from disk
    def sync_from_disk(self) -> int:
        """Record runs that exist on disk but not in the database: runs made by the CLI, and runs
        from before the database existed. A CLI run is imported once its report is written."""
        if not self.runs_dir.exists():
            return 0
        known = self.store.run_ids()
        added = 0
        for d in sorted(self.runs_dir.iterdir()):
            if d.name in known or not d.is_dir() or not _RUN_ID.fullmatch(d.name):
                continue
            meta, report = read_json(d / "meta.json"), read_json(d / "report.json")
            if meta is None and report is None:
                continue  # a CLI run still being written, or an empty folder
            if meta is not None and meta.get("status") == "running":
                # A server run missing from the database predates it, so its process is gone.
                meta = {**meta, "status": "failed", "error": INTERRUPTED_RUN}
            if meta is None:  # run created by the CLI
                usage = report.get("llm_usage") or {}
                meta = {"run_id": d.name, "target": report.get("target"), "sample": None, "depth": None,
                        "mode": "ai" if usage.get("model") else "tools", "status": "finished",
                        "started_at": report.get("started_at"), "finished_at": report.get("finished_at"),
                        "accepted": report.get("accepted"), "error": None}
            try:
                self.store.import_run(meta, report, read_json(d / "tool_findings.json"),
                                      EventLog.load(d / "events.jsonl").events)
                added += 1
            except Exception:
                log.exception("could not import run %s", d.name)
        return added

    @staticmethod
    def _diff(d: Path, versions: list[str]) -> list[dict]:
        a, b = d / "versions" / versions[0], d / "versions" / versions[-1]
        out = []
        for name in sorted({p.name for p in a.glob("*.sol")} | {p.name for p in b.glob("*.sol")}):
            la = (a / name).read_text().splitlines() if (a / name).exists() else []
            lb = (b / name).read_text().splitlines() if (b / name).exists() else []
            lines = list(difflib.unified_diff(la, lb, f"{versions[0]}/{name}", f"{versions[-1]}/{name}",
                                              lineterm="", n=3))
            if lines:
                body = [l for l in lines if not l.startswith(("+++", "---"))]
                out.append({"file": name, "from": versions[0], "to": versions[-1], "lines": body,
                            "added": sum(l.startswith("+") for l in body),
                            "removed": sum(l.startswith("-") for l in body)})
        return out

    def file(self, run_id: str, path: str, version: str | None = None) -> str | None:
        d = self._dir(run_id)
        if d is None:
            return None
        if version:
            if not re.fullmatch(r"v[0-9]{1,3}", version):
                return None
            base, rel = (d / "versions" / version).resolve(), Path(path).name
        else:
            base, rel = (d / "workspace").resolve(), path
            if not rel.startswith(("src/", "test/")):
                return None
        p = (base / rel).resolve()
        if not p.is_relative_to(base) or not p.is_file() or p.suffix != ".sol":
            return None
        return p.read_text(errors="replace")

    def report_file(self, run_id: str, fmt: str) -> Path | None:
        d = self._dir(run_id)
        if d is None or fmt not in {"html", "md", "json"}:
            return None
        p = d / f"report.{fmt}"
        if not p.exists():
            return None
        # A page written by an older template is redrawn from the run's data before it is served.
        if fmt == "html" and f'content="{reporting.HTML_GENERATOR}"' not in p.read_text(errors="replace")[:600]:
            try:
                reporting.rerender_html(d)
            except Exception:  # an unreadable run still serves the page it has
                traceback.print_exc()
        return p
