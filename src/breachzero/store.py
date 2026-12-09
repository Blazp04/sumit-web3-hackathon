"""Database behind the web app: audit runs, monitoring sessions, their event logs and alerts.

PostgreSQL when DATABASE_URL is set (production); otherwise a SQLite file (BREACHZERO_DB, default
runs/breachzero.db), so local use needs no database server. The same queries run on both.

The database is the system of record for the API. Each run folder in runs/<id>/ stays the run's
evidence bundle: the Foundry workspace, source snapshots per version, agent transcripts, the rendered
reports and copies of meta.json, events.jsonl and alerts.jsonl. Because the bundle is complete, runs
written by the CLI or before the database existed are imported from disk (see the managers' sync).
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

log = logging.getLogger("breachzero.store")

SEVERITIES = ["critical", "high", "medium", "low", "informational"]
OPEN = {"confirmed", "suspected", "unreproduced"}
INTERRUPTED_RUN = "The server stopped while this audit was running."
INTERRUPTED_SESSION = "The server stopped while this session was running."

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_runs(
  run_id TEXT PRIMARY KEY,
  target TEXT, mode TEXT, depth TEXT, sample TEXT,
  status TEXT NOT NULL,            -- running | finished | failed
  started_at TEXT, finished_at TEXT,
  accepted INTEGER, error TEXT,
  demo INTEGER,                    -- 1 started in demo mode, 0 in live mode, NULL from before the switch
  digest {JSON},                   -- criteria and finding counts for the run list
  report {JSON},                   -- report.json of the finished run
  tool_findings {JSON},
  inputs {JSON});                  -- uploaded sources: list of kind / name / content
CREATE TABLE IF NOT EXISTS monitor_sessions(
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,              -- drill | watch
  status TEXT NOT NULL,
  started_at TEXT, finished_at TEXT, error TEXT,
  meta {JSON} NOT NULL);           -- title, chain_id, sandbox, contracts, rpc_host
CREATE TABLE IF NOT EXISTS events(
  stream TEXT NOT NULL,            -- audit run id or monitor session id
  seq INTEGER NOT NULL,
  t {FLOAT},
  type TEXT NOT NULL,
  data {JSON} NOT NULL,
  PRIMARY KEY (stream, seq));
CREATE TABLE IF NOT EXISTS alerts(
  id {SERIAL},
  session_id TEXT NOT NULL REFERENCES monitor_sessions(id) ON DELETE CASCADE,
  alert_id TEXT, created_at TEXT, severity TEXT, detector TEXT, contract TEXT, chain_id BIGINT,
  data {JSON} NOT NULL);
CREATE INDEX IF NOT EXISTS idx_alerts_session ON alerts(session_id, id);
"""

_RUN_COLS = ("run_id", "target", "mode", "depth", "sample", "status", "started_at", "finished_at", "accepted", "error",
             "demo")


def _flag(v) -> int | None:
    return None if v is None else int(bool(v))


def digest(report: dict | None) -> dict:
    """What the run list shows about a report: criteria of the last iteration and finding counts."""
    report = report or {}
    findings = report.get("findings") or []
    crit = (report.get("iterations") or [{}])[-1].get("criteria") or []
    categories: dict[str, int] = {}
    for f in findings:
        categories[f["category"]] = categories.get(f["category"], 0) + 1
    return {
        "criteria": [{"name": c["name"], "passed": c["passed"], "required": c.get("required", True)} for c in crit],
        "categories": categories,
        "iterations": len(report.get("iterations") or []),
        "findings": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES},
        "findings_total": len(findings),
        "findings_open": sum(1 for f in findings if f["status"] in OPEN),
        "findings_resolved": sum(1 for f in findings if f["status"] == "resolved"),
        "criteria_passed": sum(1 for c in crit if c["passed"]),
        "criteria_total": len(crit),
        "criteria_failing": [c["name"] for c in crit if c.get("required", True) and not c["passed"]],
    }


def _dumps(obj: Any) -> str:
    # PostgreSQL text and JSONB cannot hold NUL; tool output occasionally contains it.
    return json.dumps(obj, default=str).replace("\\u0000", "")


def _loads(value: Any) -> Any:
    return json.loads(value) if isinstance(value, (str, bytes)) else value


class _Conn:
    """sqlite3 / psycopg connection with one calling convention (`?` placeholders, dict rows)."""

    def __init__(self, raw, pg: bool):
        self.raw, self.pg = raw, pg

    def _sql(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.pg else sql

    def execute(self, sql: str, params: tuple = ()):
        return self.raw.execute(self._sql(sql), params) if params else self.raw.execute(sql)

    def all(self, sql: str, params: tuple = ()) -> list[dict]:
        return [dict(r) for r in self.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple = ()) -> dict | None:
        r = self.execute(sql, params).fetchone()
        return dict(r) if r else None

    def many(self, sql: str, rows: list[tuple]) -> None:
        if rows:
            self.raw.cursor().executemany(self._sql(sql), rows)


class Store:
    def __init__(self, url: str | None = None, path: Path | None = None):
        self.url = (url or "").strip() or None
        self.path = Path(path) if path else None
        self.pg = bool(self.url)
        self._pool = None
        self._lock = threading.Lock()
        if not self.pg and self.path is None:
            raise ValueError("a SQLite path or a PostgreSQL URL is required")

    @classmethod
    def from_env(cls, runs_dir: Path) -> "Store":
        return cls(url=os.environ.get("DATABASE_URL"),
                   path=Path(os.environ.get("BREACHZERO_DB") or Path(runs_dir) / "breachzero.db"))

    @property
    def backend(self) -> str:
        return "postgres" if self.pg else "sqlite"

    def describe(self) -> str:
        return "PostgreSQL " + re.sub(r"//[^@/]*@", "//", self.url) if self.pg else f"SQLite {self.path}"

    # ------------------------------------------------------------------ connections
    def _schema(self) -> str:
        if self.pg:
            s = SCHEMA.format(JSON="JSONB", FLOAT="DOUBLE PRECISION",
                              SERIAL="BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY")
            return re.sub(r"\bTEXT\b", 'TEXT COLLATE "C"', s)  # byte-wise ordering, as in SQLite
        return SCHEMA.format(JSON="TEXT", FLOAT="REAL", SERIAL="INTEGER PRIMARY KEY AUTOINCREMENT")

    def _get_pool(self):
        with self._lock:
            if self._pool is None:
                from psycopg.rows import dict_row
                from psycopg_pool import ConnectionPool

                self._pool = ConnectionPool(self.url, min_size=1, max_size=int(os.environ.get("BREACHZERO_DB_POOL", "10")),
                                            kwargs={"row_factory": dict_row}, open=True, name="breachzero")
            return self._pool

    @contextmanager
    def connect(self) -> Iterator[_Conn]:
        """One transaction: committed on success, rolled back on error."""
        if self.pg:
            with self._get_pool().connection() as raw:
                yield _Conn(raw, True)
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        raw = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        raw.row_factory = sqlite3.Row
        raw.execute("PRAGMA journal_mode=WAL")
        try:
            yield _Conn(raw, False)
            raw.commit()
        except BaseException:
            raw.rollback()
            raise
        finally:
            raw.close()

    def _json(self, obj: Any):
        if obj is None:
            return None
        if self.pg:
            from psycopg.types.json import Jsonb

            return Jsonb(obj, dumps=_dumps)
        return _dumps(obj)

    def init(self, retries: int = 30) -> None:
        """Create the schema (waiting for the database to come up) and close out work a previous
        process left running."""
        schema = self._schema()
        for attempt in range(1, retries + 1):
            try:
                self.ping()
                break
            except Exception as e:
                if not _unreachable(e) or attempt == retries:
                    raise
                log.warning("database not reachable yet (%s), retrying (%d/%d)", e, attempt, retries)
                time.sleep(2)
        with self.connect() as c:
            if self.pg:
                c.execute("SELECT pg_advisory_xact_lock(7231)")  # one replica migrates at a time
                c.execute(schema)
            else:
                c.raw.executescript(schema)
            self._migrate(c)
        now = _now()
        with self.connect() as c:
            c.execute("UPDATE audit_runs SET status = 'failed', error = ?, finished_at = COALESCE(finished_at, ?) "
                      "WHERE status = 'running'", (INTERRUPTED_RUN, now))
            c.execute("UPDATE monitor_sessions SET status = 'failed', error = ?, finished_at = COALESCE(finished_at, ?) "
                      "WHERE status = 'running'", (INTERRUPTED_SESSION, now))

    def _migrate(self, c: _Conn) -> None:
        """Columns added after a table was first created."""
        if self.pg:
            c.execute("ALTER TABLE audit_runs ADD COLUMN IF NOT EXISTS demo INTEGER")
        elif "demo" not in {r["name"] for r in c.all("PRAGMA table_info(audit_runs)")}:
            c.execute("ALTER TABLE audit_runs ADD COLUMN demo INTEGER")

    def ping(self) -> bool:
        with self.connect() as c:
            return c.one("SELECT 1 AS ok")["ok"] == 1

    def close(self) -> None:
        if self._pool is not None:
            self._pool.close()
            self._pool = None

    # ------------------------------------------------------------------ audit runs
    def put_run(self, meta: dict, inputs: list[dict] | None = None) -> None:
        vals = tuple(_flag(meta.get(k)) if k in ("accepted", "demo") else meta.get(k) for k in _RUN_COLS)
        with self.connect() as c:
            c.execute(
                f"INSERT INTO audit_runs({', '.join(_RUN_COLS)}, inputs) VALUES ({', '.join('?' * (len(_RUN_COLS) + 1))}) "
                "ON CONFLICT (run_id) DO UPDATE SET " + ", ".join(f"{k} = excluded.{k}" for k in _RUN_COLS[1:]),
                vals + (self._json(inputs),))

    def finish_run(self, meta: dict, report: dict | None, tool_findings: list | None) -> None:
        with self.connect() as c:
            c.execute("UPDATE audit_runs SET status = ?, finished_at = ?, accepted = ?, error = ?, "
                      "report = ?, tool_findings = ?, digest = ? WHERE run_id = ?",
                      (meta["status"], meta.get("finished_at"),
                       None if meta.get("accepted") is None else int(bool(meta["accepted"])), meta.get("error"),
                       self._json(report), self._json(tool_findings), self._json(digest(report)), meta["run_id"]))

    @staticmethod
    def _run_row(r: dict) -> dict:
        meta = {k: r[k] for k in _RUN_COLS}
        for k in ("accepted", "demo"):
            if meta[k] is not None:
                meta[k] = bool(meta[k])
        return meta

    def runs(self) -> list[dict]:
        """Run list: meta, digest and whether an event log exists. Newest first."""
        with self.connect() as c:
            rows = c.all(f"SELECT {', '.join('r.' + k for k in _RUN_COLS)}, r.digest, "
                         "EXISTS (SELECT 1 FROM events e WHERE e.stream = r.run_id) AS has_events "
                         "FROM audit_runs r ORDER BY r.run_id DESC")
        return [{**self._run_row(r), **(_loads(r["digest"]) or digest(None)), "has_events": bool(r["has_events"])}
                for r in rows]

    def run(self, run_id: str) -> dict | None:
        with self.connect() as c:
            r = c.one(f"SELECT {', '.join('r.' + k for k in _RUN_COLS)}, r.digest, r.report, r.tool_findings, "
                      "EXISTS (SELECT 1 FROM events e WHERE e.stream = r.run_id) AS has_events "
                      "FROM audit_runs r WHERE r.run_id = ?", (run_id,))
        if r is None:
            return None
        return {"meta": self._run_row(r), "digest": _loads(r["digest"]) or digest(None),
                "report": _loads(r["report"]), "tool_findings": _loads(r["tool_findings"]),
                "has_events": bool(r["has_events"])}

    def run_ids(self) -> set[str]:
        with self.connect() as c:
            return {r["run_id"] for r in c.all("SELECT run_id FROM audit_runs")}

    def import_run(self, meta: dict, report: dict | None, tool_findings: list | None, events: list[dict]) -> None:
        self.put_run(meta)
        self.finish_run(meta, report, tool_findings)
        self.add_events(meta["run_id"], events)

    # ------------------------------------------------------------------ monitoring sessions
    _SESSION_COLS = ("id", "kind", "status", "started_at", "finished_at", "error")

    def put_session(self, meta: dict) -> None:
        cols = self._SESSION_COLS
        rest = {k: v for k, v in meta.items() if k not in cols}
        with self.connect() as c:
            c.execute(f"INSERT INTO monitor_sessions({', '.join(cols)}, meta) VALUES ({', '.join('?' * (len(cols) + 1))}) "
                      "ON CONFLICT (id) DO UPDATE SET " + ", ".join(f"{k} = excluded.{k}" for k in (*cols[1:], "meta")),
                      tuple(meta.get(k) for k in cols) + (self._json(rest),))

    def _session_rows(self, where: str = "", params: tuple = ()) -> list[dict]:
        with self.connect() as c:
            rows = c.all(f"SELECT s.*, EXISTS (SELECT 1 FROM events e WHERE e.stream = s.id) AS has_events "
                         f"FROM monitor_sessions s {where} ORDER BY s.started_at DESC, s.id DESC", params)
            counts: dict[str, dict[str, int]] = {}
            for r in c.all("SELECT session_id, severity, COUNT(*) AS n FROM alerts GROUP BY 1, 2 ORDER BY 1, 2"):
                counts.setdefault(r["session_id"], {})[r["severity"]] = r["n"]
        out = []
        for r in rows:
            by_sev = counts.get(r["id"], {})
            out.append({**(_loads(r["meta"]) or {}), **{k: r[k] for k in self._SESSION_COLS},
                        "has_events": bool(r["has_events"]), "alerts_total": sum(by_sev.values()),
                        "alerts": {s: by_sev.get(s, 0) for s in SEVERITIES}})
        return out

    def sessions(self) -> list[dict]:
        return self._session_rows()

    def session(self, sid: str) -> dict | None:
        rows = self._session_rows("WHERE s.id = ?", (sid,))
        return rows[0] if rows else None

    def session_ids(self) -> set[str]:
        with self.connect() as c:
            return {r["id"] for r in c.all("SELECT id FROM monitor_sessions")}

    def import_session(self, meta: dict, events: list[dict], alerts: list[dict]) -> None:
        self.put_session(meta)
        self.add_events(meta["id"], events)
        for a in alerts:
            self.add_alert(meta["id"], a)

    # ------------------------------------------------------------------ events and alerts
    def _event_row(self, stream: str, ev: dict) -> tuple:
        data = {k: v for k, v in ev.items() if k not in ("seq", "t", "type")}
        return (stream, ev["seq"], ev.get("t"), ev["type"], self._json(data))

    def add_event(self, stream: str, ev: dict) -> None:
        with self.connect() as c:
            c.execute("INSERT INTO events(stream, seq, t, type, data) VALUES (?,?,?,?,?) "
                      "ON CONFLICT (stream, seq) DO NOTHING", self._event_row(stream, ev))

    def add_events(self, stream: str, evs: list[dict]) -> None:
        with self.connect() as c:
            c.many("INSERT INTO events(stream, seq, t, type, data) VALUES (?,?,?,?,?) "
                   "ON CONFLICT (stream, seq) DO NOTHING", [self._event_row(stream, e) for e in evs])

    def events(self, stream: str) -> list[dict]:
        with self.connect() as c:
            rows = c.all("SELECT seq, t, type, data FROM events WHERE stream = ? ORDER BY seq", (stream,))
        return [{"seq": r["seq"], "t": r["t"], "type": r["type"], **(_loads(r["data"]) or {})} for r in rows]

    def add_alert(self, session_id: str, a: dict) -> None:
        with self.connect() as c:
            c.execute("INSERT INTO alerts(session_id, alert_id, created_at, severity, detector, contract, chain_id, data) "
                      "VALUES (?,?,?,?,?,?,?,?)",
                      (session_id, a.get("id"), a.get("created_at"), a.get("severity"), a.get("detector"),
                       a.get("contract"), a.get("chain_id"), self._json(a)))

    def alerts(self, session_id: str) -> list[dict]:
        with self.connect() as c:
            return [_loads(r["data"]) for r in
                    c.all("SELECT data FROM alerts WHERE session_id = ? ORDER BY id", (session_id,))]


def _unreachable(e: Exception) -> bool:
    """Connection-level failures worth waiting out (the database container is still starting)."""
    if isinstance(e, sqlite3.OperationalError):
        return "locked" in str(e)
    try:
        import psycopg
        import psycopg_pool

        return isinstance(e, (psycopg.OperationalError, psycopg_pool.PoolTimeout))
    except ImportError:
        return False


def _now() -> str:
    from breachzero.models import utcnow

    return utcnow()
