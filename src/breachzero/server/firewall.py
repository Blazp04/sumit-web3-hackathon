"""The contract firewall in the web app: drill sessions, and the services of a live deployment.

Two independent things live here.

Drill sessions run `breachzero.firewall.drill.run_drill` in a worker thread and record its events
through the same store and event log as the monitoring sessions (ids `firewall-drill-<stamp>`).
They need no configuration: every drill starts its own throwaway chain.

The live deployment is optional. When `BREACHZERO_FIREWALL_DEPLOYMENT` names a manifest (written by
`breachzero firewall dev-chain`) and its chain answers, the manager builds the screener, the
verdict service and the guardian for it, runs the latter two in background threads and serves
their state. Only the environment variable attaches: a manifest lying in the default location is
not picked up, because the verdict service and the guardian send transactions on a sandbox chain
and no start of the app (the test suite's included) should begin signing on a chain nobody named.
Without a deployment every live route answers 503 "not attached" and the drill still works.

Routes, all under /api/firewall (amounts are wei as decimal strings; errors are {"detail": text})
-------------------------------------------------------------------------------------------------
GET  status                    {artifacts_built, anvil, attached, attaching, reason, manifest, manifest_env,
                                deployment | null, services, layers: [{layer, name, where, fails}],
                                drill: {available, running: id | null, reason}}
POST drill                     -> {id}. 409 while a drill runs, 503 when Anvil or the artifacts are missing.
GET  sessions                  [{id, kind: "firewall-drill", title, status: running | finished | failed, started_at,
                                finished_at, error, chain_id, sandbox, contracts, ok, stopped, steps_total,
                                steps_passed, has_events}], newest first
GET  sessions/{id}             {summary: <a row of the list>, info: <firewall.started payload> | null,
                                result: {ok, stopped, steps: [<drill.result payload>], summary: {...} | null}}
GET  sessions/{id}/events      {events: [{seq, t, type, ...payload}], closed}   event types: `firewall/drill.py`,
                               plus `firewall.failed` {error} when the drill could not run at all
GET  sessions/{id}/stream      server-sent events, `?after=<seq>`; ends with `event: end`
POST sessions/{id}/stop        {ok: true}; 404 when it is not running
GET  live                      {attached: true, deployment, block, now, guards: [<guard state>], services}
POST live/services             body {screener?, verdicts?, guardian?, all?: bool} -> {services}
POST live/attach               re-reads the manifest and attaches again -> <status>
POST attest                    body {guard, from, data, value?, user?} -> the screener's decision JSON (`screener.py`).
                               `from` is the msg.sender of the guarded call and `data` its call data, exactly as the
                               guard will receive it. A call routed through a contract that tags its calls with the
                               user (DemoRouter) has `from` = the router, and the attestation has to cover the
                               router's own bytes: the call followed by the user's address as a 32-byte word. Send
                               those bytes as `data` (`router.withdrawCallData(user, amount)`), or send the bare call
                               as `data` and the address as `user` and the word is appended here. The user then calls
                               `router.withdrawAttested(amount, attestation, signatures)`; the attestation is of use
                               to that user only, and `attested_calldata` is of no use for a routed call.
                               400 bad input; 503 not attached or screener off, with
                               {detail, code, route: "hold", hold_path_open: true, hint}
GET  decisions?limit=          {enabled, available, counts: {approve, decline}, decisions: [...]}, newest first
GET  holds?limit=              {enabled, available, mode, pending: [<hold>], verdicts: [<verdict>]}
GET  pauses?limit=             {enabled, available, mode, state: [<scope state>], actions: [<guardian decision>],
                                watched: [...]}
GET  guards/{address}          <guard state>; 400 not an address, 404 not a guard of the deployment
GET  ccip/{sender}/{data}.json EIP-3668 (CCIP Read) gateway for `AttestationLookup`: `sender` is the lookup contract,
POST ccip   {sender, data}     `data` the ABI-encoded `attest(chainId, guard, account, data, value)` call it put into
                               its OffchainLookup error. 200 {data: "0x" + abi.encode(attestation, signatures)}.
                               Errors carry {message, detail, code}: 400 bad_request | wrong_chain, 404 unknown_sender,
                               403 declined (+ decision, id, route, reasons), 429 rate_limited, 503 not_attached |
                               screener_offline | unavailable. Open like `attest`, and it asks the same screener, so
                               it shares its rate limits and its decision log (`firewall/ccip.py`).
POST replay-history            body {to_block?, screen?: bool, placement?: "auto" | "relocated"} -> the history replay
                               report of the deployment's OpenVault against GuardedVault (`firewall/history.py`,
                               `ReplayReport.to_json()`). Sandbox deployments only. 400 bad input or no open vault,
                               409 a replay is already running or cannot be set up, 503 not attached.

Next to the audit runs, also mounted here:
GET  /api/runs/{run_id}/guard/phylax   the run's guard spec exported as Phylax Credible Layer assertions:
                               {run_id, filename, solidity, manifest, counts: {exported, not_exported, not_validated},
                                files: {solidity, manifest} | null}. The two files are (re)written into the run's own
                               guard/phylax/ folder. 404 no such run or no guard spec, 409 the spec cannot be exported.

Quorum mode. With BREACHZERO_FIREWALL_QUORUM_NODES=N (2 to 16) and a sandbox deployment, `attest` and `ccip` are
answered by a `QuorumCoordinator` over N in-process `ScreenerNode`s holding development keys (`quorum_dev_accounts`),
and the decision JSON gains a `quorum` key; `services.screener` is then the coordinator's status (`mode: "quorum"`,
`nodes`). Start the chain with `breachzero firewall dev-chain --attesters N --quorum M` so the guards name those keys.

deployment     {chain_id, rpc, sandbox, source, contracts: {name: address}, roles: {name: address},
                guards: [{name, kind, address}], config_delay}
services       {screener | verdicts | guardian: {available, enabled, error, ...the service's own status()}}
guard state    {address, name, kind, version, block, now, config: {GuardConfig field: value}, config_delay,
                pending_config: {hash, eta} | null, roles: {governance, verdictSigner, guardian, attesters,
                attesterQuorum}, role_names: {address: name}, guarded_assets_wei,
                caps: {tx | block | window: {used_wei, cap_wei, resets_at}},
                scopes: [{name, paused, paused_until, pause_available_at, cooling_down}],
                holds: {count, pending_total_wei, items: [<hold>]}}       newest 25 holds first
               With guard v2 (`version` "2") `config` has `capCeiling` (0 for none) and no `cancelMemory`.
               The three caps are quoted on one base: the guarded balance at the opening of the current outflow
               window, less what is owed to pending holds (with no window open, the base the next one would get).
               `cap_wei` "0" means that cap is switched off. `block.used_wei` and `window.used_wei` are what has
               been counted against the cap, which is outflow beyond what each account put in during the window.
               `window.resets_at` is the END of the window (a timestamp) and is there whenever any cap is on; with
               no window open it is when a window opened now would end. `block.resets_at` is the next block
               number. `tx.used_wei` is the gross outflow of the transaction in progress, so read from outside a
               transaction it is "0"; `tx.resets_at` is 0.
hold           {guard, guard_name, hold_id, account, amount_wei, scope, status, forced, approved, requested_at,
                release_at, releasable, seconds_left, digest, next_hold: {forced, delay}}
               (+ `verdict` in GET holds, `account_name` in a guard state). `digest` is the guard's `holdDigest(id)`:
               a verdict has to carry it next to the id, and the account can take a pending hold back with
               `cancelOwnHold(id)`. `next_hold` is about the hold's account: whether the next hold it opens would
               be forced (a verdict cancelled one of its holds and no hold has used that up yet) and that hold's delay.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import re
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import anyio
from eth_account.signers.local import LocalAccount
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from web3 import Web3

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import ccip as CCIP
from breachzero.firewall import deploy as D
from breachzero.firewall import keys
from breachzero.firewall.attestation import routed_call_data
from breachzero.firewall.drill import DEMO_MONITOR_THRESHOLDS, LAYERS
from breachzero.firewall.screener import ScreenerOffline
from breachzero.firewall.verdicts import HOLD_STATUS, SUPPORTED_GUARD_VERSION
from breachzero.models import utcnow
from breachzero.policy import PolicyViolation, is_loopback_url
from breachzero.sandbox.workspace import ROOT
from breachzero.server import mode as modes
from breachzero.server.core import EventLog, write_json
from breachzero.server.monitors import ActiveSession
from breachzero.store import INTERRUPTED_SESSION, Store

log = logging.getLogger("breachzero.firewall.server")
RUNS = ROOT / "runs"
SESSION_ID = re.compile(r"firewall-drill-[0-9]{8}-[0-9]{6}")
MANIFEST_ENV = "BREACHZERO_FIREWALL_DEPLOYMENT"
DRAIN_ENV = "BREACHZERO_FIREWALL_DRAIN_PCT"
QUORUM_ENV = "BREACHZERO_FIREWALL_QUORUM_NODES"
CCIP_SENDERS_ENV = "BREACHZERO_FIREWALL_CCIP_SENDERS"
RUN_ID = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}")     # an audit run, as `server/audits.py` names them
MAX_QUORUM_NODES = 16                                      # the guard takes at most 16 attesters
# Development keys of in-process quorum nodes: the attester role first, then indices past the ten
# sandbox roles and the auditor's (`audit_record.AUDITOR_DEV_INDEX`). Sandbox only, like every dev key.
_QUORUM_EXTRA_FROM = 11
NO_MANIFEST = (f"no firewall deployment is configured: set {MANIFEST_ENV} to a manifest "
               "(`breachzero firewall dev-chain` writes one and prints the command)")
# What live mode (Demo mode off) says about a deployment on a sandbox chain: it is the demo's.
SANDBOX_IN_LIVE = ("the attached firewall deployment runs on a sandbox chain, which belongs to the demo. Switch on "
                   f"Demo mode to see it, or attach a deployment on a live chain ({MANIFEST_ENV})")
HOLD_HINT = ("No attestation can be issued right now. Calls below the attestation threshold need none, and a larger "
             "exit can still leave through the hold path (requestWithdraw): it pays out after the hold delay, and "
             "anyone can finalize it, with no BreachZero service involved.")
HOLDS_LISTED = 25


class NotAttached(RuntimeError):
    """No live deployment is attached; the live routes answer 503 with this message."""


class DrillBusy(ValueError):
    pass


class DrillUnavailable(RuntimeError):
    pass


class ReplayBusy(RuntimeError):
    pass


def quorum_dev_accounts(count: int) -> list[LocalAccount]:
    """The keys of `count` development attester nodes: the sandbox's attester role, then fresh
    indices of the same public mnemonic. `breachzero firewall dev-chain --attesters N` deploys the
    guards with exactly these, and the app's quorum mode runs one node per key."""
    if not 1 <= count <= MAX_QUORUM_NODES:
        raise ValueError(f"the number of attester nodes must be between 1 and {MAX_QUORUM_NODES}")
    return [keys.dev_account("attester")] + [keys.dev_account(_QUORUM_EXTRA_FROM + i) for i in range(count - 1)]


def quorum_nodes_wanted() -> int:
    """How many in-process nodes the environment asks for; 0 when quorum mode is off."""
    raw = (os.environ.get(QUORUM_ENV) or "").strip()
    if not raw:
        return 0
    try:
        count = int(raw)
    except ValueError:
        raise ValueError(f"{QUORUM_ENV} must be a number of nodes, not {raw!r}") from None
    if not 2 <= count <= MAX_QUORUM_NODES:
        raise ValueError(f"{QUORUM_ENV} must be between 2 and {MAX_QUORUM_NODES} (unset it for a single screener)")
    return count


@dataclass
class Live:
    """A deployment the app is attached to, and whichever of its three services could be built."""

    dep: D.FirewallDeployment
    w3: Web3
    screener: Any = None             # a Screener, or in quorum mode a QuorumCoordinator (same surface)
    nodes: list = field(default_factory=list)                # quorum mode: the in-process ScreenerNodes
    gateway: Any = None              # the EIP-3668 gateway in front of `screener`
    verdicts: Any = None
    guardian: Any = None
    errors: dict[str, str] = field(default_factory=dict)     # service -> why it is not available
    thresholds: dict = field(default_factory=dict)           # the guardian's monitor thresholds
    attached_at: str = ""


def _why(e: Exception) -> str:
    # Only messages this code base wrote itself are passed on. A transport error carries the RPC
    # URL, which for a hosted node includes its API key.
    return str(e) if isinstance(e, (PolicyViolation, A.ArtifactMissing, ValueError)) else type(e).__name__


def _rpc_label(url: str) -> str:
    return url if is_loopback_url(url) else (urlparse(url).hostname or "remote node")


def _plain(v: Any) -> Any:
    """Contract values as JSON, by the project's convention (`marketplace.chain.jsonable`)."""
    if isinstance(v, (bytes, bytearray)):
        return "0x" + bytes(v).hex()
    if isinstance(v, bool) or not isinstance(v, int):
        return [_plain(x) for x in v] if isinstance(v, (list, tuple)) else v
    return v if abs(v) < 2 ** 53 else str(v)


class FirewallManager:
    def __init__(self, runs_dir: Path = RUNS, store: Store | None = None, *, pace_s: float = 0.8,
                 verdict_interval: float = 2.0, guardian_interval: float = 1.0):
        self.runs_dir = Path(runs_dir)
        self.store = store or Store.from_env(self.runs_dir)
        self.pace_s = pace_s                       # the drill's pause per step, for someone watching
        self.verdict_interval, self.guardian_interval = verdict_interval, guardian_interval
        self.active: dict[str, ActiveSession] = {}
        self._live: Live | None = None
        self._reason = NO_MANIFEST
        self._manifest: str | None = None
        self._attaching = False
        self._closed = False
        self._lock = threading.RLock()
        self._replaying = threading.Lock()         # one history replay at a time: each is a node process

    # ================================================================== drill sessions
    def _save(self, d: Path, meta: dict) -> None:
        write_json(d / "meta.json", meta)
        try:
            self.store.put_session(meta)
        except Exception:
            log.exception("could not record session %s", meta["id"])

    def drill_available(self) -> str | None:
        """None when a drill can run here, else what is missing."""
        from breachzero.tools.base import which

        if which("anvil") is None:
            return "anvil (Foundry) is not installed on the server"
        if not A.available() or not (A.OUT / "GuardedVault.sol" / "GuardedVault.json").exists():
            return "the firewall contracts are not built: run `forge build` in contracts/"
        return None

    def running(self) -> str | None:
        return next((s.id for s in self.active.values() if s.thread and s.thread.is_alive()), None)

    def start_drill(self) -> str:
        from breachzero.firewall.drill import run_drill

        with self._lock:
            if self.running():
                raise DrillBusy("a firewall drill is already running")
            missing = self.drill_available()
            if missing:
                raise DrillUnavailable(missing)
            sid = f"firewall-drill-{dt.datetime.now():%Y%m%d-%H%M%S}"
            while (self.runs_dir / sid).exists():   # two starts within one second
                time.sleep(0.25)
                sid = f"firewall-drill-{dt.datetime.now():%Y%m%d-%H%M%S}"
            d = self.runs_dir / sid
            d.mkdir(parents=True, exist_ok=True)
            meta = {"id": sid, "kind": "firewall-drill", "title": "Firewall drill", "status": "running",
                    "started_at": utcnow(), "finished_at": None, "error": None, "chain_id": 31337, "sandbox": True,
                    "contracts": [], "ok": None, "stopped": False, "steps_total": None, "steps_passed": None}
            s = ActiveSession(sid, EventLog(d / "events.jsonl", on_append=lambda ev: self.store.add_event(sid, ev)))
            self.active[sid] = s
            self.store.put_session(meta)
            write_json(d / "meta.json", meta)

        def on_ready(info: dict) -> None:
            meta["contracts"] = [{"name": c["name"], "address": c["address"], "twin": c["twin"]}
                                 for c in info["contracts"]]
            self._save(d, meta)

        def target() -> None:
            with events.capture(s.log.append):
                try:
                    result = run_drill(d, pace_s=self.pace_s, stop=s.stop, on_ready=on_ready)
                    meta.update(status="finished", finished_at=utcnow(), ok=result.ok, stopped=result.stopped,
                                steps_total=len(result.steps), steps_passed=sum(1 for x in result.steps if x.ok))
                except Exception as e:
                    traceback.print_exc()
                    meta.update(status="failed", error=f"{type(e).__name__}: {e}"[:500], finished_at=utcnow())
                    events.emit("firewall.failed", error=meta["error"])
                finally:
                    self._save(d, meta)
                    s.log.close()

        s.thread = threading.Thread(target=target, name=sid, daemon=True)
        s.thread.start()
        return sid

    def stop(self, sid: str) -> bool:
        s = self.active.get(sid)
        if not s or not (s.thread and s.thread.is_alive()):
            return False
        s.stop.set()
        return True

    def log_for(self, sid: str) -> EventLog | None:
        s = self.active.get(sid)
        if s:
            return s.log
        if not SESSION_ID.fullmatch(sid) or self.store.session(sid) is None:
            return None
        return EventLog.replay(self.store.events(sid))

    def _view(self, meta: dict) -> dict:
        """A session row for the API. A session recorded as running whose worker is gone was cut
        off by a restart or a crash. The alert counters of the shared table mean nothing here."""
        meta = {k: v for k, v in meta.items() if k not in ("alerts", "alerts_total")}
        s = self.active.get(meta["id"])
        if meta["status"] == "running" and (s is None or (s.thread is not None and not s.thread.is_alive())):
            return {**meta, "status": "failed", "error": INTERRUPTED_SESSION}
        return meta

    def list(self) -> list[dict]:
        return [self._view(m) for m in self.store.sessions() if SESSION_ID.fullmatch(m["id"])]

    def detail(self, sid: str) -> dict | None:
        if not SESSION_ID.fullmatch(sid):
            return None
        meta = self.store.session(sid)
        if meta is None:
            return None
        s = self.active.get(sid)
        evs = list(s.log.events) if s else self.store.events(sid)
        payload = lambda ev: {k: v for k, v in ev.items() if k not in ("seq", "t", "type")}   # noqa: E731
        started = next((payload(e) for e in evs if e["type"] == "firewall.started"), None)
        finished = next((payload(e) for e in reversed(evs) if e["type"] == "firewall.finished"), None)
        steps = [payload(e) for e in evs if e["type"] == "drill.result"]
        return {"summary": self._view(meta), "info": started,
                "result": {"ok": finished["ok"] if finished else None,
                           "stopped": bool(finished and finished["stopped"]), "steps": steps,
                           "summary": finished["summary"] if finished else None}}

    # ================================================================== live deployment
    def monitor_thresholds(self, sandbox: bool) -> dict:
        """What the live guardian's monitor is tuned to. The sandbox demo uses the drill's values, so
        the same three withdrawals pause the same scope in both."""
        thresholds = dict(DEMO_MONITOR_THRESHOLDS) if sandbox else {}
        raw = (os.environ.get(DRAIN_ENV) or "").strip()
        if raw:
            try:
                thresholds["drain_pct"] = float(raw)
            except ValueError:
                log.warning("%s is not a number: %r", DRAIN_ENV, raw)
        return thresholds

    def attach_in_background(self) -> threading.Thread | None:
        """Attach to the deployment named by the environment without holding up or failing start-up."""
        if not (os.environ.get(MANIFEST_ENV) or "").strip():
            self._reason = NO_MANIFEST
            return None
        self._attaching = True

        def run() -> None:
            try:
                self.attach_from_env()
            except Exception as e:   # nothing about the firewall may keep the app from starting
                log.exception("attaching the firewall deployment failed")
                self._reason = f"attaching failed: {_why(e)}"
            finally:
                self._attaching = False

        thread = threading.Thread(target=run, name="firewall-attach", daemon=True)
        thread.start()
        return thread

    def attach_from_env(self) -> bool:
        path = (os.environ.get(MANIFEST_ENV) or "").strip()
        if not path:
            self.detach()
            self._manifest, self._reason = None, NO_MANIFEST
            return False
        self._manifest = path
        try:
            dep = D.FirewallDeployment.load(Path(path))
        except Exception as e:
            self.detach()
            self._reason = f"the manifest {path} could not be read ({type(e).__name__})"
            return False
        if dep is None:
            self.detach()
            self._reason = f"the manifest {path} does not exist"
            return False
        return self.attach(dep)

    def attach(self, dep: D.FirewallDeployment) -> bool:
        """Build the services for `dep` and start them. False, with `reason` set, when the chain does
        not answer or does not hold the manifest's contracts."""
        from breachzero.firewall.guardian import Guardian
        from breachzero.firewall.verdicts import VerdictService

        with self._lock:
            self.detach()
            where = _rpc_label(dep.rpc_url)
            try:
                w3 = Web3(Web3.HTTPProvider(dep.rpc_url, request_kwargs={"timeout": 10}))
                chain_id = int(w3.eth.chain_id)
            except Exception:
                self._reason = f"the chain at {where} did not answer"
                return False
            if chain_id != dep.chain_id:
                self._reason = f"the node at {where} is chain {chain_id}, the manifest says {dep.chain_id}"
                return False
            try:
                missing = [g["name"] for g in dep.guards if not w3.eth.get_code(Web3.to_checksum_address(g["address"]))]
            except Exception:
                self._reason = f"the chain at {where} did not answer"
                return False
            if not dep.guards or missing:
                self._reason = (f"the chain at {where} does not hold the manifest's guarded contracts"
                                + (f" ({', '.join(missing)})" if missing else "") + ": is this a new chain?")
                return False
            # A guard of another version must not be attached: its configuration would be read into
            # the wrong fields without any error, and the services would sign for limits that are
            # not the contract's.
            try:
                versions = {g["name"]: D.guard(w3, g["address"]).functions.guardVersion().call() for g in dep.guards}
            except Exception:
                self._reason = f"the manifest's guarded contracts at {where} do not answer as BreachZero guards"
                return False
            other = [f"{name} is version {v}" for name, v in versions.items() if v != SUPPORTED_GUARD_VERSION]
            if other:
                self._reason = (f"the guarded contracts at {where} are not guard version {SUPPORTED_GUARD_VERSION} "
                                f"({', '.join(other)}), which is the one this build works with: deploy the demo set "
                                "again (`breachzero firewall dev-chain`)")
                return False
            if self._closed:
                return False

            sandbox = keys.is_sandbox(dep.rpc_url, chain_id)
            live = Live(dep=dep, w3=w3, thresholds=self.monitor_thresholds(sandbox), attached_at=utcnow())
            try:
                live.screener, live.nodes = self._build_screener(dep, w3, sandbox)
            except Exception as e:
                live.errors["screener"] = _why(e)
            # The gateway asks whatever `live.screener` is at the moment of the request, so switching
            # the screener off, or a test that wraps `screen`, reaches it too.
            live.gateway = CCIP.CcipGateway(lambda *a, **kw: live.screener.screen(*a, **kw), chain_id,
                                            senders=self._ccip_senders(dep))
            try:
                live.verdicts = VerdictService.from_deployment(dep)
                live.verdicts.start(interval=self.verdict_interval)
            except Exception as e:
                live.verdicts = None
                live.errors["verdicts"] = _why(e)
            try:
                live.guardian = Guardian.from_deployment(dep, thresholds=dict(live.thresholds))
                live.guardian.start(interval=self.guardian_interval)
            except Exception as e:
                live.guardian = None
                live.errors["guardian"] = _why(e)
            self._live, self._reason = live, ""
            log.info("firewall attached to chain %s at %s", chain_id, where)
            return True

    def _build_screener(self, dep: D.FirewallDeployment, w3: Web3, sandbox: bool) -> tuple[Any, list]:
        """The screener of the deployment: one key, or with QUORUM_ENV a coordinator over that many
        in-process development nodes. Raises with a message for the status page when the
        configuration cannot work."""
        from breachzero.firewall.screener import Screener

        count = quorum_nodes_wanted()
        if not count:
            return Screener.from_deployment(dep), []
        if not sandbox:
            raise ValueError(f"{QUORUM_ENV} runs development attester nodes inside this process and is for the local "
                             "sandbox only. A real quorum is separate node processes, each with its own key and RPC "
                             "endpoint, and a coordinator that is given their addresses.")
        from breachzero.firewall.quorum import QuorumCoordinator, ScreenerNode

        accounts = quorum_dev_accounts(count)
        held = {a.address.lower() for a in accounts}
        for g in dep.guards:
            roles = D.roles_dict(D.guard(w3, g["address"]).functions.guardRoles().call())
            members, quorum = {a.lower() for a in roles["attesters"]}, int(roles["attesterQuorum"])
            if len(members & held) < quorum:
                raise ValueError(f"{QUORUM_ENV}={count}, but only {len(members & held)} of those development keys are "
                                 f"attesters of {g['name']}, which wants {quorum} of {len(members)}. Start the chain "
                                 f"with `breachzero firewall dev-chain --attesters {count} --quorum <M>`.")
        nodes = [ScreenerNode.from_deployment(dep, account, name=f"node-{i + 1}") for i, account in enumerate(accounts)]
        return QuorumCoordinator.from_deployment(dep, nodes), nodes

    @staticmethod
    def _ccip_senders(dep: D.FirewallDeployment) -> list[str]:
        """The lookup contracts the gateway answers for: the manifest's `AttestationLookup` and
        whatever CCIP_SENDERS_ENV lists. None configured: any sender is served (it authorizes
        nothing; see `firewall/ccip.py`)."""
        listed = [a.strip() for a in (os.environ.get(CCIP_SENDERS_ENV) or "").split(",") if a.strip()]
        if dep.contracts.get("AttestationLookup"):
            listed.append(dep.contracts["AttestationLookup"])
        senders = [a for a in listed if Web3.is_address(a)]
        for bad in set(listed) - set(senders):
            log.warning("%s: %r is not an address and is ignored", CCIP_SENDERS_ENV, bad)
        return senders

    def detach(self) -> None:
        with self._lock:
            live, self._live = self._live, None
        if live is None:
            return
        for service in (live.verdicts, live.guardian):
            if service is not None:
                try:
                    service.stop()
                except Exception:
                    log.exception("could not stop a firewall service")

    def shutdown(self) -> None:
        """Stop the background services and any running drill (its chain is a child process)."""
        self._closed = True
        sessions = [s for s in self.active.values() if s.thread and s.thread.is_alive()]
        for s in sessions:
            s.stop.set()
        self.detach()
        for s in sessions:
            s.thread.join(timeout=15)

    @property
    def attached(self) -> bool:
        return self._live is not None

    def _require(self) -> Live:
        live = self._live
        if live is None:
            raise NotAttached(self._reason or NO_MANIFEST)
        return live

    def _deployment(self, live: Live) -> dict:
        dep = live.dep
        return {"chain_id": dep.chain_id, "rpc": _rpc_label(dep.rpc_url),
                "sandbox": keys.is_sandbox(dep.rpc_url, dep.chain_id), "source": dep.source,
                "contracts": dict(dep.contracts), "roles": dict(dep.roles), "guards": dep.guards,
                "config_delay": dep.config_delay, "attached_at": live.attached_at}

    def _services(self, live: Live | None) -> dict:
        out: dict[str, dict] = {}
        for name in ("screener", "verdicts", "guardian"):
            service = getattr(live, name) if live else None
            if service is None:
                why = (live.errors.get(name) if live else None) or "not attached"
                out[name] = {"available": False, "enabled": False, "error": why}
                continue
            try:
                status = {k: v for k, v in service.status().items() if k != "rpc_url"}
            except Exception as e:
                status = {"status_error": type(e).__name__}
            out[name] = {"available": True, "error": None, **status, "enabled": bool(service.enabled)}
        if live and live.guardian is not None:
            out["guardian"]["thresholds"] = dict(live.thresholds)
        return out

    def sandbox_attached(self) -> bool:
        """Whether the attached deployment runs on a sandbox chain (the demo's development chain)."""
        live = self._live
        return live is not None and keys.is_sandbox(live.dep.rpc_url, live.dep.chain_id)

    def status(self) -> dict:
        from breachzero.tools.base import which

        live = self._live
        missing = self.drill_available()
        return {"artifacts_built": A.available(), "anvil": which("anvil") is not None,
                "attached": live is not None, "attaching": self._attaching,
                "reason": None if live else (self._reason or NO_MANIFEST),
                "manifest": self._manifest, "manifest_env": MANIFEST_ENV,
                "deployment": self._deployment(live) if live else None, "services": self._services(live),
                "layers": LAYERS,
                "drill": {"available": missing is None, "running": self.running(), "reason": missing}}

    def set_services(self, *, screener: bool | None = None, verdicts: bool | None = None,
                     guardian: bool | None = None) -> dict:
        """Switch services on or off: the demo's "BreachZero goes offline" control. A switched-off
        screener answers nothing, a switched-off verdict service rules on nothing (it catches up on
        the holds still pending when it comes back), a switched-off guardian sees alerts and does
        not act on them."""
        live = self._require()
        for name, want in (("screener", screener), ("verdicts", verdicts), ("guardian", guardian)):
            service = getattr(live, name)
            if want is not None and service is not None:
                service.enabled = bool(want)
        return self._services(live)

    def attest(self, guard: Any, sender: Any, data: Any, value: Any = 0, client: str | None = None,
               user: Any = None) -> dict:
        """Ask the screener about one call. With `user` the call is a routed one: `sender` is a router
        that tags its calls with the user it acts for, and the attestation has to cover the bytes
        the router really sends, which are `data` followed by the user's address as one word."""
        live = self._require()
        if live.screener is None:
            raise ScreenerOffline(f"the screener is not available: {live.errors.get('screener', 'not built')}")
        if user is not None:
            data = "0x" + routed_call_data(data, user).hex()
        return live.screener.screen(guard, sender, data, value, client=client).to_json()

    def ccip_gateway(self) -> CCIP.CcipGateway:
        """The EIP-3668 gateway of the attached deployment. A gateway that cannot answer right now
        says so with 503, which sends an EIP-3668 client on to the lookup's next URL."""
        live = self._live
        hold = {"route": "hold", "hold_path_open": True, "hint": HOLD_HINT}
        if live is None:
            raise CCIP.GatewayError(503, self._reason or NO_MANIFEST, "not_attached", **hold)
        if live.screener is None:
            raise CCIP.GatewayError(503, f"the screener is not available: {live.errors.get('screener', 'not built')}",
                                    "screener_offline", **hold)
        return live.gateway

    def replay_history(self, *, to_block: int | None = None, screen: bool = False, placement: str = "auto") -> dict:
        """Replay everything that happened to the deployment's OpenVault against GuardedVault.

        Reads the attached chain and sends nothing to it: the replay runs on a private fork. It
        needs the sandbox node's own accounts for the twin's roles, so it is refused elsewhere.
        """
        from breachzero.firewall import history as H

        live = self._require()
        dep = live.dep
        if not keys.is_sandbox(dep.rpc_url, dep.chain_id):
            raise ValueError("the history replay of the demo vault needs a sandbox deployment")
        if not dep.contracts.get("OpenVault"):
            raise ValueError("the attached deployment has no OpenVault to replay")
        if placement not in ("auto", "relocated"):
            raise ValueError("placement must be \"auto\" or \"relocated\"")
        if to_block is not None and (isinstance(to_block, bool) or not isinstance(to_block, int) or to_block < 0):
            raise ValueError("to_block must be a block number")
        if not self._replaying.acquire(blocking=False):
            raise ReplayBusy("a history replay is already running")
        try:
            with events.capture(lambda *_: None):    # the replay's own screenings are not live decisions
                report = H.replay_demo_vault(dep.rpc_url, dep.contracts["OpenVault"], to_block=to_block,
                                             screen=bool(screen), placement=placement, labels=dict(dep.contracts))
        finally:
            self._replaying.release()
        return report.to_json()

    def decisions(self, limit: int = 50) -> dict:
        live = self._require()
        scr = live.screener
        if scr is None:
            return {"enabled": False, "available": False, "counts": {"approve": 0, "decline": 0}, "decisions": []}
        return {"enabled": bool(scr.enabled), "available": True, "counts": scr.status()["decisions"],
                "decisions": scr.decisions(limit)}

    def holds(self, limit: int = 50) -> dict:
        live = self._require()
        vs = live.verdicts
        if vs is None:
            return {"enabled": False, "available": False, "mode": None, "pending": [], "verdicts": []}
        terms: dict[tuple[str, str], dict] = {}

        def next_hold(guard: str, account: str) -> dict:
            if (guard, account) not in terms:
                forced, delay = D.guard(live.w3, guard).functions.nextHoldTerms(account).call()
                terms[(guard, account)] = {"forced": bool(forced), "delay": int(delay)}
            return terms[(guard, account)]

        pending = [{**h, "next_hold": next_hold(h["guard"], h["account"])} for h in vs.pending()]
        return {"enabled": bool(vs.enabled), "available": True, "mode": "execute" if vs.can_send else "propose",
                "pending": pending, "verdicts": vs.verdicts(limit)}

    def pauses(self, limit: int = 50) -> dict:
        live = self._require()
        g = live.guardian
        if g is None:
            return {"enabled": False, "available": False, "mode": None, "state": [], "actions": [], "watched": []}
        return {"enabled": bool(g.enabled), "available": True, "mode": "execute" if g.can_send else "propose",
                "state": g.pause_state(), "actions": g.actions(limit), "watched": g.watched()}

    def live(self) -> dict:
        live = self._require()
        block = live.w3.eth.get_block("latest")
        return {"attached": True, "deployment": self._deployment(live), "block": int(block["number"]),
                "now": int(block["timestamp"]), "guards": [self.guard_state(g["address"]) for g in live.dep.guards],
                "services": self._services(live)}

    def guard_state(self, address: str) -> dict:
        """One guard as the chain has it right now. KeyError when it is not part of the deployment."""
        live = self._require()
        entry = next((g for g in live.dep.guards if g["address"].lower() == address.lower()), None)
        if entry is None:
            raise KeyError(address)
        w3, dep = live.w3, live.dep
        c = D.guard(w3, entry["address"])
        block = w3.eth.get_block("latest")
        at, now = int(block["number"]), int(block["timestamp"])
        call = lambda fn, *args: getattr(c.functions, fn)(*args).call(block_identifier=at)   # noqa: E731
        config = D.config_dict(call("guardConfig"))
        roles = D.roles_dict(call("guardRoles"))
        per_tx, per_block, per_window = call("capUsage")
        pending_hash, eta = call("pendingConfig")
        scopes = []
        for raw in call("guardScopes"):
            until, available = int(call("pausedUntil", raw)), int(call("pauseAvailableAt", raw))
            scopes.append({"name": A.scope_name(raw), "paused": until > now, "paused_until": until,
                           "pause_available_at": available, "cooling_down": until <= now < available})
        count = int(call("holdCount"))
        holds = []
        terms: dict[str, dict] = {}   # the next hold's terms belong to the account, so one read per account
        for hold_id in range(count, max(0, count - HOLDS_LISTED), -1):
            account, amount, requested_at, release_at, scope, status, forced, approved = call("getHold", hold_id)
            if account not in terms:
                next_forced, next_delay = call("nextHoldTerms", account)
                terms[account] = {"forced": bool(next_forced), "delay": int(next_delay)}
            holds.append({"guard": c.address, "guard_name": entry["name"], "hold_id": hold_id, "account": account,
                          "account_name": dep.name_of(account), "amount_wei": str(amount),
                          "scope": A.scope_name(scope), "status": HOLD_STATUS[int(status)], "forced": bool(forced),
                          "approved": bool(approved), "requested_at": int(requested_at),
                          "release_at": int(release_at), "releasable": now >= int(release_at),
                          "seconds_left": max(0, int(release_at) - now),
                          # What a verdict has to carry next to the id, as the contract computes it.
                          "digest": "0x" + bytes(call("holdDigest", hold_id)).hex(),
                          "next_hold": terms[account]})
        members = [roles["governance"], roles["verdictSigner"], roles["guardian"], *roles["attesters"]]
        # `capUsage` of guard v2: the caps share the base of the open outflow window, `used` is what
        # was counted (for the transaction cap: the gross outflow of a transaction in progress, so
        # zero here), and the window's `resetsAt` is its end. The module docstring has the details.
        cap = lambda usage: {"used_wei": str(usage[0]), "cap_wei": str(usage[1]), "resets_at": int(usage[2])}  # noqa: E731
        return {"address": c.address, "name": entry["name"], "kind": entry["kind"], "version": call("guardVersion"),
                "block": at, "now": now, "config": {k: _plain(v) for k, v in config.items()},
                "config_delay": int(call("configDelay")),
                "pending_config": {"hash": "0x" + bytes(pending_hash).hex(), "eta": int(eta)} if int(eta) else None,
                "roles": {k: _plain(v) for k, v in roles.items()},
                "role_names": {a: dep.name_of(a) for a in members},
                "guarded_assets_wei": str(call("guardedAssets")),
                "caps": {"tx": cap(per_tx), "block": cap(per_block), "window": cap(per_window)},
                "scopes": scopes,
                "holds": {"count": count, "pending_total_wei": str(call("pendingHoldTotal")), "items": holds}}


# ====================================================================== routes
class ServicesIn(BaseModel):
    screener: bool | None = None
    verdicts: bool | None = None
    guardian: bool | None = None
    all: bool | None = None


def _unavailable(detail: str, code: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"detail": detail, "code": code, **extra}, status_code=503)


def phylax_export(run_dir: Path, run_id: str) -> dict:
    """The Phylax export of one audit run, as the API returns it. Writes into the run's own
    `guard/phylax/` folder; when that cannot be written the export is still returned."""
    from breachzero.firewall.export_phylax import export_run

    files: dict | None
    try:
        out = export_run(run_dir)
        folder = Path("guard") / "phylax"
        files = {"solidity": str(folder / out.filename),
                 "manifest": str(folder / (out.filename.removesuffix(".a.sol") + ".manifest.json"))}
    except OSError:
        out, files = export_run(run_dir, write=False), None
    m = out.manifest
    return {"run_id": run_id, "filename": out.filename, "solidity": out.solidity, "manifest": m,
            "counts": {"exported": len(m.get("exported", [])), "not_exported": len(m.get("not_exported", [])),
                       "not_validated": len(m.get("not_validated", []))},
            "files": files}


def mount(app: FastAPI, fw: FirewallManager, stream, run_dir=None) -> None:
    """Add the firewall routes to `app`. `stream(log, after)` is the app's SSE response helper;
    `run_dir(run_id)` resolves an audit run to its folder (None when there is no such run)."""
    app.state.firewall = fw

    def audit_run(run_id: str) -> Path | None:
        if run_dir is not None:
            return run_dir(run_id)
        d = fw.runs_dir / run_id
        return d if RUN_ID.fullmatch(run_id) and d.is_dir() else None

    def hidden(request: Request) -> bool:
        """Live mode (Demo mode off) does not show a deployment on a sandbox chain: it is the demo's."""
        return modes.requested(request) is False and fw.sandbox_attached()

    def live(fn, request: Request | None = None):
        """Run a read of the live deployment; "not attached" and a silent chain are 503, not 500."""
        if request is not None and hidden(request):
            return _unavailable(SANDBOX_IN_LIVE, "not_attached", attached=False)
        try:
            return fn()
        except NotAttached as e:
            return _unavailable(str(e), "not_attached", attached=False)
        except HTTPException:
            raise
        except Exception as e:
            log.warning("firewall read failed: %s: %s", type(e).__name__, e)
            return _unavailable(f"the deployment's chain could not be read ({type(e).__name__})", "chain_unavailable",
                                attached=True)

    @app.get("/api/firewall/status")
    def firewall_status(request: Request):
        status = fw.status()
        if hidden(request):
            status.update(attached=False, deployment=None, reason=SANDBOX_IN_LIVE, services=fw._services(None))
        return status

    # ------------------------------------------------------------------ drill sessions
    @app.post("/api/firewall/drill")
    def firewall_start_drill():
        try:
            return {"id": fw.start_drill()}
        except DrillBusy as e:
            raise HTTPException(409, str(e)) from e
        except DrillUnavailable as e:
            raise HTTPException(503, str(e)) from e

    @app.get("/api/firewall/sessions")
    def firewall_sessions(request: Request):
        # Every drill is demo: it deploys the demo contracts on a chain of its own.
        return modes.only(fw.list(), modes.requested(request), modes.session_is_demo)

    @app.get("/api/firewall/sessions/{sid}")
    def firewall_session(sid: str):
        d = fw.detail(sid)
        if d is None:
            raise HTTPException(404, "session not found")
        return d

    @app.get("/api/firewall/sessions/{sid}/events")
    def firewall_session_events(sid: str):
        events_log = fw.log_for(sid)
        if events_log is None:
            raise HTTPException(404, "session not found")
        return {"events": list(events_log.events), "closed": events_log.closed}

    @app.get("/api/firewall/sessions/{sid}/stream")
    def firewall_session_stream(sid: str, after: int = -1):
        return stream(fw.log_for(sid), after)

    @app.post("/api/firewall/sessions/{sid}/stop")
    def firewall_session_stop(sid: str):
        if not fw.stop(sid):
            raise HTTPException(404, "session is not running")
        return {"ok": True}

    # ------------------------------------------------------------------ live deployment
    @app.get("/api/firewall/live")
    def firewall_live(request: Request):
        return live(fw.live, request)

    @app.post("/api/firewall/live/services")
    def firewall_services(req: ServicesIn, request: Request):
        wanted = {n: (getattr(req, n) if getattr(req, n) is not None else req.all)
                  for n in ("screener", "verdicts", "guardian")}
        if all(v is None for v in wanted.values()):
            raise HTTPException(400, "name at least one of screener, verdicts, guardian or all, with true or false")
        return live(lambda: {"services": fw.set_services(**wanted)}, request)

    @app.post("/api/firewall/live/attach")
    def firewall_attach():
        fw.attach_from_env()
        return fw.status()

    @app.post("/api/firewall/attest")
    def firewall_attest(request: Request, body: Any = Body(None)):
        # The one firewall route meant for a protocol's users (see `_OPEN_API` in app.py). The body
        # is checked by the screener itself, so every malformed request is a 400 with its reason.
        if not isinstance(body, dict):
            raise HTTPException(400, "send a JSON object with guard, from, data and optionally value and user")
        hold = {"route": "hold", "hold_path_open": True, "hint": HOLD_HINT}
        client = request.client.host if request.client else None
        try:
            # `user` marks a routed call: `from` is then a router that appends the user's address to
            # the call data it sends to the guard, and the attestation has to cover those bytes.
            return fw.attest(body.get("guard"), body.get("from"), body.get("data"), body.get("value", 0), client=client,
                             user=body.get("user"))
        except NotAttached as e:
            return _unavailable(str(e), "not_attached", **hold)
        except ScreenerOffline as e:
            return _unavailable(str(e), "screener_offline", **hold)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    # EIP-3668 gateway: GET /api/firewall/ccip/{sender}/{data}.json and POST /api/firewall/ccip. Open
    # like `attest`, and answered by the same screener, so one rate limit covers both doors.
    CCIP.add_routes(app, fw.ccip_gateway)

    @app.post("/api/firewall/replay-history")
    async def firewall_replay_history(body: Any = Body(None)):
        from breachzero.firewall.history import HistoryError

        options = body if isinstance(body, dict) else {}
        if body is not None and not isinstance(body, dict):
            raise HTTPException(400, "send a JSON object, or no body")
        unknown = set(options) - {"to_block", "screen", "placement"}
        if unknown:
            raise HTTPException(400, f"unknown option(s): {', '.join(sorted(unknown))}")

        def run():
            try:
                return fw.replay_history(to_block=options.get("to_block"), screen=bool(options.get("screen", False)),
                                         placement=options.get("placement", "auto"))
            except NotAttached as e:
                return _unavailable(str(e), "not_attached", attached=False)
            except ReplayBusy as e:
                raise HTTPException(409, str(e)) from e
            except HistoryError as e:
                raise HTTPException(409, f"the replay could not be set up: {e}") from e
            except ValueError as e:
                raise HTTPException(400, str(e)) from e

        # Seconds on a development chain (it forks the chain and re-sends its history): off the event loop.
        return await anyio.to_thread.run_sync(run)

    @app.get("/api/runs/{run_id}/guard/phylax")
    def run_guard_phylax(run_id: str):
        from breachzero.firewall.export_phylax import ExportError

        d = audit_run(run_id)
        if d is None:
            raise HTTPException(404, "run not found")
        try:
            return phylax_export(d, run_id)
        except ExportError as e:
            missing = "has no guard spec" in str(e)
            raise HTTPException(404 if missing else 409, "the run has no guard spec" if missing else str(e)) from e

    @app.get("/api/firewall/decisions")
    def firewall_decisions(request: Request, limit: int = 50):
        return live(lambda: fw.decisions(max(1, min(limit, 500))), request)

    @app.get("/api/firewall/holds")
    def firewall_holds(request: Request, limit: int = 50):
        return live(lambda: fw.holds(max(1, min(limit, 500))), request)

    @app.get("/api/firewall/pauses")
    def firewall_pauses(request: Request, limit: int = 50):
        return live(lambda: fw.pauses(max(1, min(limit, 500))), request)

    @app.get("/api/firewall/guards/{address}")
    def firewall_guard(address: str, request: Request):
        if not Web3.is_address(address):
            raise HTTPException(400, "not an address")

        def read():
            try:
                return fw.guard_state(address)
            except KeyError:
                raise HTTPException(404, "not a guarded contract of the attached deployment") from None

        return live(read, request)
