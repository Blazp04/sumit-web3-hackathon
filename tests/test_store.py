"""The database layer and the managers' use of it. Runs on SQLite; also on PostgreSQL when
BREACHZERO_TEST_DATABASE_URL points at an empty, disposable database."""

import json
import os

import pytest

from breachzero.server.audits import AuditManager
from breachzero.server.core import EventLog
from breachzero.server.monitors import MonitorManager
from breachzero.store import INTERRUPTED_RUN, INTERRUPTED_SESSION, Store

PG_URL = os.environ.get("BREACHZERO_TEST_DATABASE_URL")
REPORT = {
    "target": "Vault.sol", "accepted": True, "started_at": "2026-11-25T10:00:00+00:00",
    "finished_at": "2026-11-25T10:04:00+00:00", "llm_usage": {},
    "findings": [{"category": "reentrancy", "severity": "high", "status": "resolved"},
                 {"category": "access-control", "severity": "medium", "status": "confirmed"}],
    "iterations": [{"iteration": 0, "criteria": [{"name": "compiles", "passed": True},
                                                  {"name": "no_open_findings", "passed": False}]}],
}


@pytest.fixture(params=["sqlite", "postgres"])
def store(request, tmp_path):
    if request.param == "postgres":
        if not PG_URL:
            pytest.skip("BREACHZERO_TEST_DATABASE_URL not set")
        s = Store(url=PG_URL)
        s.init()
        with s.connect() as c:
            c.execute("TRUNCATE audit_runs, monitor_sessions, events, alerts")
    else:
        s = Store(path=tmp_path / "test.db")
        s.init()
    yield s
    s.close()


def meta(run_id="20261125-100000-abcdef", **kw):
    return {"run_id": run_id, "target": "Vault.sol", "mode": "tools", "depth": "quick", "sample": None,
            "status": "running", "started_at": "2026-11-25T10:00:00+00:00", "finished_at": None,
            "accepted": None, "error": None, **kw}


def test_run_lifecycle_and_digest(store):
    store.put_run(meta(), inputs=[{"kind": "contract", "name": "Vault.sol", "content": "contract V {}"}])
    [listed] = store.runs()
    assert listed["status"] == "running" and listed["accepted"] is None and listed["findings_total"] == 0
    store.finish_run(meta(status="finished", accepted=True, finished_at="2026-11-25T10:04:00+00:00"),
                     REPORT, [{"tool": "slither", "check": "reentrancy-eth"}])
    rec = store.run("20261125-100000-abcdef")
    assert rec["meta"]["accepted"] is True and rec["meta"]["status"] == "finished"
    assert rec["report"] == REPORT and rec["tool_findings"][0]["tool"] == "slither"
    d = rec["digest"]
    assert d["findings"]["high"] == 1 and d["findings_open"] == 1 and d["findings_resolved"] == 1
    assert d["criteria_failing"] == ["no_open_findings"] and d["categories"] == {"reentrancy": 1, "access-control": 1}
    assert store.run("20261125-999999-ffffff") is None


def test_runs_are_listed_newest_first(store):
    for rid in ("20261125-100000-aaaaaa", "20261126-090000-bbbbbb", "20261124-230000-cccccc"):
        store.put_run(meta(rid))
    assert [r["run_id"] for r in store.runs()] == ["20261126-090000-bbbbbb", "20261125-100000-aaaaaa",
                                                  "20261124-230000-cccccc"]


def test_events_keep_order_and_payload(store):
    store.put_run(meta())
    log = EventLog(on_append=lambda ev: store.add_event("20261125-100000-abcdef", ev))
    log.append("run.started", {"target": "Vault.sol", "nested": {"a": [1, 2]}})
    log.append("tool.finished", {"stdout": "weird \x00 byte", "ok": True})
    log.append("run.finished", {"accepted": True})
    evs = store.events("20261125-100000-abcdef")
    assert [e["seq"] for e in evs] == [0, 1, 2] and [e["type"] for e in evs][-1] == "run.finished"
    assert evs[0]["nested"] == {"a": [1, 2]} and evs[1]["ok"] is True
    assert store.runs()[0]["has_events"] is True
    store.add_events("20261125-100000-abcdef", evs)  # re-importing is a no-op
    assert len(store.events("20261125-100000-abcdef")) == 3


def test_sessions_and_alert_counts(store):
    sess = {"id": "monitor-drill-20261125-100000", "kind": "drill", "status": "running",
            "started_at": "2026-11-25T10:00:00+00:00", "finished_at": None, "error": None,
            "title": "Sandbox drill", "chain_id": 31337, "sandbox": True, "contracts": [{"name": "V", "address": "0x1"}]}
    store.put_session(sess)
    for sev in ("critical", "high", "high"):
        store.add_alert(sess["id"], {"id": f"a-{sev}", "severity": sev, "created_at": "2026-11-25T10:01:00+00:00",
                                     "contract": "0x1", "chain_id": 31337, "detector": "value_outflow", "title": "t"})
    store.put_session({**sess, "status": "finished", "finished_at": "2026-11-25T10:05:00+00:00"})
    s = store.session(sess["id"])
    assert s["status"] == "finished" and s["contracts"][0]["name"] == "V" and s["sandbox"] is True
    assert s["alerts_total"] == 3 and s["alerts"]["high"] == 2 and s["alerts"]["low"] == 0
    assert [a["id"] for a in store.alerts(sess["id"])] == ["a-critical", "a-high", "a-high"]


def test_init_closes_out_work_left_running(store):
    store.put_run(meta())
    store.put_session({"id": "monitor-watch-20261125-100000", "kind": "watch", "status": "running",
                       "started_at": "2026-11-25T10:00:00+00:00", "finished_at": None, "error": None})
    store.init()
    assert store.run("20261125-100000-abcdef")["meta"]["error"] == INTERRUPTED_RUN
    assert store.session("monitor-watch-20261125-100000")["status"] == "failed"
    assert store.session("monitor-watch-20261125-100000")["error"] == INTERRUPTED_SESSION


def test_runs_and_sessions_on_disk_are_imported(store, tmp_path):
    runs = tmp_path / "runs"
    cli = runs / "20261120-080000-c11c11"           # CLI run: report only
    cli.mkdir(parents=True)
    (cli / "report.json").write_text(json.dumps(REPORT))
    (cli / "events.jsonl").write_text("\n".join(json.dumps({"seq": i, "t": 1.0, "type": "x", "i": i}) for i in range(4)))
    old = runs / "20261121-080000-01d01d"           # server run from before the database, cut off
    old.mkdir()
    (old / "meta.json").write_text(json.dumps(meta("20261121-080000-01d01d")))
    busy = runs / "20261122-080000-b05ab0"          # CLI run still being written: skipped for now
    busy.mkdir()
    mon = runs / "monitor-demo-20261122-090000"     # monitor_demo.py session: alerts only
    mon.mkdir()
    (mon / "alerts.jsonl").write_text(json.dumps({"id": "a1", "severity": "critical", "chain_id": 31337,
                                                  "contract": "0xabc", "created_at": "2026-11-22T09:00:05+00:00"}))
    audits, monitors = AuditManager(runs, store=store), MonitorManager(runs, store=store)
    listed = {r["run_id"]: r for r in audits.list()}
    assert set(listed) == {"20261120-080000-c11c11", "20261121-080000-01d01d"}
    assert listed["20261120-080000-c11c11"]["accepted"] is True and listed["20261120-080000-c11c11"]["has_events"]
    assert listed["20261121-080000-01d01d"]["status"] == "failed"
    assert [e["i"] for e in audits.log_for("20261120-080000-c11c11").events] == [0, 1, 2, 3]
    assert audits.detail("20261120-080000-c11c11")["report"]["target"] == "Vault.sol"
    (busy / "report.json").write_text(json.dumps(REPORT))  # it finished: the next listing picks it up
    assert len(audits.list()) == 3 and audits.sync_from_disk() == 0
    [s] = monitors.list()
    assert s["alerts"]["critical"] == 1 and s["contracts"][0]["address"] == "0xabc"
    assert monitors.detail(s["id"])["alerts"][0]["id"] == "a1"
    assert audits.log_for("not-a-run-id") is None and monitors.detail("monitor-x-1") is None


def test_demo_mode_splits_runs_and_sessions(store, tmp_path):
    """Demo mode on shows the demo's records, off shows production's; no mode shows all (server/mode.py)."""
    store.put_run(meta("20261125-100000-aaaaaa", target="CommunityVault.sol", sample="community-vault", mode="scripted",
                       demo=True))
    store.put_run(meta("20261125-100001-bbbbbb", target="Vault.sol", demo=True))           # uploaded in demo mode
    store.put_run(meta("20261125-100002-cccccc", target="CommunityVault.sol", demo=False))  # uploaded in production
    store.put_run(meta("20261125-100003-dddddd", target="YieldPool.sol"))   # before the switch, an example contract
    store.put_run(meta("20261125-100004-eeeeee", target="Registry.sol"))    # before the switch, anything else
    audits = AuditManager(tmp_path / "runs", store=store)
    ids = lambda rows: sorted(r["run_id"][-6:] for r in rows)  # noqa: E731
    assert ids(audits.list(True)) == ["aaaaaa", "bbbbbb", "dddddd"]
    assert ids(audits.list(False)) == ["cccccc", "eeeeee"]
    assert len(audits.list()) == 5 and store.run("20261125-100002-cccccc")["meta"]["demo"] is False

    base = {"status": "finished", "started_at": "2026-11-25T10:00:00+00:00", "finished_at": None, "error": None}
    store.put_session({**base, "id": "monitor-drill-20261125-100000", "kind": "drill", "sandbox": True})
    store.put_session({**base, "id": "monitor-watch-20261125-100001", "kind": "watch", "sandbox": True})
    store.put_session({**base, "id": "monitor-watch-20261125-100002", "kind": "watch", "sandbox": True, "demo": False})
    store.put_session({**base, "id": "monitor-watch-20261125-100003", "kind": "watch", "sandbox": False})
    monitors = MonitorManager(tmp_path / "runs", store=store)
    sids = lambda rows: sorted(s["id"][-6:] for s in rows)  # noqa: E731
    assert sids(monitors.list(True)) == ["100000", "100001"]
    assert sids(monitors.list(False)) == ["100002", "100003"]


def test_the_demo_column_is_added_to_an_older_database(tmp_path):
    import sqlite3

    path = tmp_path / "old.db"
    with sqlite3.connect(path) as c:  # audit_runs as it was before Demo mode
        c.execute("CREATE TABLE audit_runs(run_id TEXT PRIMARY KEY, target TEXT, mode TEXT, depth TEXT, sample TEXT, "
                  "status TEXT NOT NULL, started_at TEXT, finished_at TEXT, accepted INTEGER, error TEXT, "
                  "digest TEXT, report TEXT, tool_findings TEXT, inputs TEXT)")
        c.execute("INSERT INTO audit_runs(run_id, target, status) VALUES ('20261120-080000-a1a1a1', 'A.sol', 'finished')")
    s = Store(path=path)
    s.init()
    assert s.runs()[0]["demo"] is None
    s.put_run(meta("20261125-100000-abcdef", demo=True))
    assert s.run("20261125-100000-abcdef")["meta"]["demo"] is True
