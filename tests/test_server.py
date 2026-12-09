"""Web-app plumbing that needs no external tools: event capture, the event log, the scripted
playbook client, upload validation and the response plan."""

import threading

import pytest

from breachzero import events
from breachzero.agents.scripted import PLAYBOOKS, ScriptedClient
from breachzero.models import ToolRun
from breachzero.server.audits import AuditManager
from breachzero.server.core import EventLog
from breachzero.server.monitors import response_plan


def test_emit_is_a_noop_without_a_listener_and_scoped_with_one():
    events.emit("nobody.listening", x=1)  # must not raise
    seen = []
    with events.capture(lambda t, d: seen.append((t, d))):
        events.emit("a", n=1)
        other = []
        th = threading.Thread(target=lambda: events.emit("from.other.thread", n=2) or other.append(events.listening()))
        th.start()
        th.join()
    events.emit("after", n=3)
    assert seen == [("a", {"n": 1})]      # other threads and later calls do not leak in
    assert other == [False]


def test_traced_reports_start_and_result():
    @events.traced("slither", lambda ws, budget=5: {"budget_s": budget})
    def fake(ws, budget=5):
        return ToolRun(tool="slither", command=[], ok=True, summary="slither: 1 High"), []

    seen = []
    with events.capture(lambda t, d: seen.append((t, d))):
        fake("ws", budget=9)
    (t0, d0), (t1, d1) = seen
    assert (t0, d0["tool"], d0["budget_s"]) == ("tool.started", "slither", 9)
    assert (t1, d1["ok"], d1["summary"], d1["id"]) == ("tool.finished", True, "slither: 1 High", d0["id"])


def test_event_log_round_trip(tmp_path):
    log = EventLog(tmp_path / "events.jsonl")
    log.append("run.started", {"target": "A.sol"})
    log.append("run.finished", {"accepted": True})
    evs, closed = log.wait(after=-1, timeout=0.01)
    assert [e["seq"] for e in evs] == [0, 1] and not closed
    assert log.wait(after=0, timeout=0.01)[0][0]["type"] == "run.finished"
    log.close()
    again = EventLog.load(tmp_path / "events.jsonl")
    assert [e["type"] for e in again.events] == ["run.started", "run.finished"] and again.closed


def _ask(client, system, messages):
    return client.create(model="m", system=[{"type": "text", "text": system}], messages=messages)


def test_scripted_client_follows_the_playbook_per_agent_pass():
    client = ScriptedClient(PLAYBOOKS["CommunityVault.sol"]())
    task = ('Deployed on the sandbox chain at: {"CommunityVault": "0x5FbDB2315678afecb367f032d93F642f64180aa3"}\n'
            '{"id": "SL0-1", "tool": "slither", "impact": "High", "check": "reentrancy-eth"}\n'
            '{"id": "SL0-3", "tool": "slither", "impact": "Low", "check": "events-maths"}\n')
    msgs = [{"role": "user", "content": task}]
    calls = []
    for _ in range(40):
        msg = _ask(client, "You are the audit agent of BreachZero.", msgs)
        uses = [c for c in msg.content if c.type == "tool_use"]
        assert uses, "every scripted turn must act"
        calls += [(u.name, u.input) for u in uses]
        if uses[-1].name == "finish_audit":
            break
        msgs = msgs + [{"role": "assistant", "content": []}, {"role": "user", "content": []}]
    names = [n for n, _ in calls]
    assert names.count("record_finding") == 4 and names[-1] == "finish_audit"
    cast = next(i for n, i in calls if n == "sandbox_cast")
    assert cast["args"][1] == "0x5FbDB2315678afecb367f032d93F642f64180aa3"   # address read from the task
    triaged = [i["tool_finding_id"] for n, i in calls if n == "triage_tool_finding"]
    assert triaged == ["SL0-1"]                                              # only High/Medium it has a rule for
    assert _ask(client, "You are the remediation agent of BreachZero.", [{"role": "user", "content": "fix"}]).content[-1].name == "read_file"


def test_scripted_client_ends_honestly_when_the_playbook_runs_out():
    client = ScriptedClient(PLAYBOOKS["CommunityVault.sol"]())
    for _ in range(3):  # a third audit pass has no script
        msg = _ask(client, "You are the audit agent of BreachZero.", [{"role": "user", "content": "task"}])
    assert msg.content[-1].name == "finish_audit"
    assert "not re-audited" in msg.content[-1].input["residual_risks"][0]


def test_uploads_are_validated(tmp_path):
    mgr = AuditManager(tmp_path)
    for name in ("../evil.sol", "a/b.sol", "notes.txt", ".sol"):
        with pytest.raises(ValueError):
            mgr._inputs(None, [{"name": name, "content": "contract A {}"}], [])
    with pytest.raises(ValueError):
        mgr._inputs(None, [], [])
    contracts, tests = mgr._inputs(None, [{"name": "Vault.sol", "content": "contract V {}"}],
                                   [{"name": "Vault.t.sol", "content": "contract T {}"}])
    assert contracts[0].read_text() == "contract V {}" and contracts[0].is_relative_to(tmp_path)
    assert tests[0].name == "Vault.t.sol"
    assert mgr.file("20261123-000000-abcdef", "src/../../meta.json") is None


def test_response_plan_never_executes_and_names_the_live_requirements():
    live = response_plan(1, "0x5FbDB2315678afecb367f032d93F642f64180aa3", "pause()", sandbox=False)
    assert live["dry_run"] and live["live_chain"] and live["calldata"] == "0x8456cb59"
    assert any("authorization" in r for r in live["requirements"])
    assert not response_plan(31337, "0x5FbDB2315678afecb367f032d93F642f64180aa3", "pause()", sandbox=True)["live_chain"]
    with pytest.raises(ValueError):
        response_plan(1, "0x5FbDB2315678afecb367f032d93F642f64180aa3", "transfer(address)", sandbox=False)


def test_the_mode_header_picks_demo_live_or_everything():
    from starlette.requests import Request

    from breachzero.server import mode

    ask = lambda value: mode.requested(Request({"type": "http", "headers": [(b"x-breachzero-mode", value.encode())] if value else []}))  # noqa: E731
    assert (ask("demo"), ask("live"), ask("Production"), ask(""), ask("other")) == (True, False, False, None, None)
    rows = [{"kind": "drill"}, {"kind": "watch", "sandbox": False}, {"kind": "firewall-drill"}]
    assert [r["demo"] for r in mode.only(rows, None, mode.session_is_demo)] == [True, False, True]
    assert mode.only(rows, False, mode.session_is_demo) == [{"kind": "watch", "sandbox": False, "demo": False}]
    assert mode.request_is_demo({"repo": "fixture:demo-vault"}) and not mode.request_is_demo({"repo": "https://x/y"})
    assert mode.deployment_is_demo({"sandbox": True}) and not mode.deployment_is_demo(None)
