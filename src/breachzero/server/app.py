"""HTTP API for the BreachZero web app (FastAPI). Start with `breachzero serve`."""

from __future__ import annotations

import json
import os
import subprocess
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

import anyio
import yaml
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from breachzero.sandbox.workspace import ROOT
from breachzero.server import audits as A
from breachzero.server import firewall as F
from breachzero.server import github as gh
from breachzero.server import mode as modes
from breachzero.server import monitors as M
from breachzero.server.core import EventLog
from breachzero.store import Store

DIST = ROOT / "web" / "dist"

TOOLS = [
    ("forge", "Foundry", "Compile, unit, fuzz and invariant tests, security regression tests"),
    ("anvil", "Anvil", "Local sandbox chain (127.0.0.1, chain id 31337)"),
    ("cast", "Cast", "Sandbox chain interaction"),
    ("slither", "Slither", "Static analysis"),
    ("myth", "Mythril", "Symbolic execution over compiled bytecode"),
    ("echidna", "Echidna", "Property fuzzing"),
    ("medusa", "Medusa", "Parallel property fuzzing"),
]
GUARDRAILS = [
    ("Sandbox-only testing", "Every deploy, cast call and fork must target a loopback RPC with chain id 31337."),
    ("Agent-written Solidity is scanned", "ffi, env, rpc, fork, broadcast and file cheatcodes are rejected before a file reaches disk."),
    ("Writes are confined", "The auditor writes only tests. The remediator writes only sources. Earlier evidence is immutable."),
    ("Credentials are stripped", "RPC URLs, private keys, mnemonics and API keys are removed from tool environments."),
    ("Live actions need authorization", "Response actions on a real chain need an authorization file, --execute and a typed confirmation."),
    ("Honest verdicts", "Reports say \"criteria met\", never \"secure\", and always list limitations and residual risks."),
]


class FileIn(BaseModel):
    name: str
    content: str


class StartAudit(BaseModel):
    sample: str | None = None
    contracts: list[FileIn] = Field(default_factory=list)
    tests: list[FileIn] = Field(default_factory=list)
    mode: Literal["ai", "scripted", "tools"] = "tools"
    depth: Literal["quick", "standard"] = "quick"
    max_iterations: int | None = Field(None, ge=1, le=5)


class WatchedIn(BaseModel):
    address: str
    name: str = ""


class StartWatch(BaseModel):
    rpc: str
    contracts: list[WatchedIn]


class PlanIn(BaseModel):
    chain_id: int
    contract: str
    action: str = "pause()"
    sandbox: bool = False


def ai_configured() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))


def _tool_status() -> list[dict]:
    from breachzero.tools.base import which

    out = []
    for binary, name, role in TOOLS:
        path = which(binary)
        version = None
        if path:
            try:
                flag = "version" if binary == "myth" else "--version"
                res = subprocess.run([path, flag], capture_output=True, text=True, timeout=30)
                version = ((res.stdout or res.stderr).strip().splitlines() or [""])[0][:60]
            except Exception:
                version = None
        out.append({"binary": binary, "name": name, "role": role, "installed": bool(path), "version": version})
    return out


async def _sse(log: EventLog, after: int):
    cursor = after
    while True:
        evs, closed = await anyio.to_thread.run_sync(log.wait, cursor, 10.0)
        for ev in evs:
            yield f"data: {json.dumps(ev, default=str)}\n\n"
            cursor = ev["seq"]
        if closed and not evs:
            yield "event: end\ndata: {}\n\n"
            return
        if not evs:
            yield ": keepalive\n\n"


def _stream(log: EventLog | None, after: int) -> StreamingResponse:
    if log is None:
        raise HTTPException(404, "not found")
    return StreamingResponse(_sse(log, after), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# Paths that stay reachable without an operator session when BREACHZERO_REQUIRE_AUTH is on. The
# marketplace routes authorize every call themselves; health and sign-in must be open. The firewall's
# attest route and its EIP-3668 gateway (/api/firewall/ccip, the same question asked by a wallet
# library) are the ones a protected protocol's own users call (the screener rate-limits both); the
# rest of /api/firewall is operator console.
_OPEN_API = ("/api/health", "/api/auth/", "/api/market/", "/api/docs", "/api/openapi.json", "/api/firewall/attest",
             "/api/firewall/ccip")


def create_app(store: Store | None = None, market=None, firewall: F.FirewallManager | None = None) -> FastAPI:
    store = store or Store.from_env(A.RUNS)
    store.init()  # schema, and close out work a previous process left running
    audits, monitors = A.AuditManager(store=store), M.MonitorManager(store=store)
    audits.sync_from_disk()
    monitors.sync_from_disk()
    firewall = firewall or F.FirewallManager(store=store)
    firewall.attach_in_background()  # only when BREACHZERO_FIREWALL_DEPLOYMENT names a manifest; never blocks
    if market is None:
        from breachzero.marketplace.service import Marketplace

        market = Marketplace(store)
    watcher = market.start_watcher() if market.chain is not None else None

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        if watcher is not None:
            watcher.set()
        firewall.shutdown()
        store.close()

    app = FastAPI(title="BreachZero", docs_url="/api/docs", openapi_url="/api/openapi.json", lifespan=lifespan)
    app.state.market = market

    if (os.environ.get("BREACHZERO_REQUIRE_AUTH") or "").lower() in {"1", "true", "yes"}:
        # The operator console (audit runs, monitoring) was built for loopback use and has no
        # access control of its own. On a deployment that also serves the public marketplace,
        # this switch puts it behind an operator's wallet session.
        from fastapi.responses import JSONResponse

        from breachzero.marketplace.auth import COOKIE
        from breachzero.marketplace.models import Role

        @app.middleware("http")
        async def operators_only(request, call_next):
            path = request.url.path
            if path.startswith("/api/") and not path.startswith(_OPEN_API):
                session = market.auth.session(request.cookies.get(COOKIE))
                if session is None:
                    return JSONResponse({"detail": "sign in with an operator wallet"}, status_code=401)
                if Role.OPERATOR not in market.perms.global_roles(session.address):
                    return JSONResponse({"detail": "this area is for BreachZero operators"}, status_code=403)
            return await call_next(request)

    from breachzero.marketplace.api import mount as mount_market

    mount_market(app, market)
    cache: dict = {}
    # Tool versions take a few seconds to collect; have them ready before the first page load.
    threading.Thread(target=lambda: cache.setdefault("tools", _tool_status()), daemon=True).start()

    # ------------------------------------------------------------------ system
    # GitHub lookups for the /launch wizard, with the server's token (server/github.py).
    gh.mount(app)

    @app.get("/api/health")
    def health():
        store.ping()
        return {"ok": True, "database": store.backend}

    @app.get("/api/system")
    async def system():
        if "tools" not in cache:
            cache["tools"] = await anyio.to_thread.run_sync(_tool_status)
        acc = yaml.safe_load((ROOT / "config/acceptance.yaml").read_text())
        return {"tools": cache["tools"], "acceptance": acc, "depths": A.DEPTHS,
                "ai": {"configured": ai_configured(), "model": "claude-opus-5-5"},
                "market_ai": market.config().get("llm"),
                "guardrails": [{"title": t, "detail": d} for t, d in GUARDRAILS]}

    @app.get("/api/samples")
    def samples(request: Request):
        # The sample contracts are the demo's; production audits start from an uploaded contract.
        return [] if modes.requested(request) is False else A.samples()

    # ------------------------------------------------------------------ audits
    @app.get("/api/runs")
    def runs(request: Request):
        return audits.list(modes.requested(request))

    @app.post("/api/runs")
    def start_run(req: StartAudit, request: Request):
        if req.mode == "ai" and not ai_configured():
            raise HTTPException(400, "No Anthropic credentials are configured on the server.")
        try:
            run_id = audits.start(sample=req.sample, contracts=[f.model_dump() for f in req.contracts],
                                  tests=[f.model_dump() for f in req.tests], mode=req.mode, depth=req.depth,
                                  max_iterations=req.max_iterations, demo=modes.requested(request))
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return {"run_id": run_id}

    @app.get("/api/runs/{run_id}")
    def run_detail(run_id: str):
        d = audits.detail(run_id)
        if d is None:
            raise HTTPException(404, "run not found")
        return d

    @app.get("/api/runs/{run_id}/events")
    def run_events(run_id: str):
        log = audits.log_for(run_id)
        if log is None:
            raise HTTPException(404, "run not found")
        return {"events": list(log.events), "closed": log.closed}

    @app.get("/api/runs/{run_id}/stream")
    def run_stream(run_id: str, after: int = -1):
        return _stream(audits.log_for(run_id), after)

    @app.get("/api/runs/{run_id}/file", response_class=PlainTextResponse)
    def run_file(run_id: str, path: str, version: str | None = None):
        text = audits.file(run_id, path, version)
        if text is None:
            raise HTTPException(404, "file not found")
        return text

    @app.get("/api/runs/{run_id}/report.{fmt}")
    def run_report(run_id: str, fmt: str):
        p = audits.report_file(run_id, fmt)
        if p is None:
            raise HTTPException(404, "report not found")
        return FileResponse(p, filename=f"breachzero-{run_id}.{fmt}" if fmt != "html" else None)

    # ------------------------------------------------------------------ monitoring
    @app.get("/api/monitor/sessions")
    def sessions(request: Request):
        return monitors.list(modes.requested(request))

    @app.post("/api/monitor/drill")
    def start_drill():
        try:
            return {"id": monitors.start_drill()}
        except ValueError as e:
            raise HTTPException(409, str(e)) from e

    @app.post("/api/monitor/watch")
    def start_watch(req: StartWatch, request: Request):
        try:
            return {"id": monitors.start_watch(req.rpc, [c.model_dump() for c in req.contracts],
                                               demo=modes.requested(request))}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/monitor/sessions/{sid}/stop")
    def stop_session(sid: str):
        if not monitors.stop(sid):
            raise HTTPException(404, "session is not running")
        return {"ok": True}

    @app.get("/api/monitor/sessions/{sid}")
    def session_detail(sid: str):
        d = monitors.detail(sid)
        if d is None:
            raise HTTPException(404, "session not found")
        return d

    @app.get("/api/monitor/sessions/{sid}/events")
    def session_events(sid: str):
        log = monitors.log_for(sid)
        if log is None:
            raise HTTPException(404, "session not found")
        return {"events": list(log.events), "closed": log.closed}

    @app.get("/api/monitor/sessions/{sid}/stream")
    def session_stream(sid: str, after: int = -1):
        return _stream(monitors.log_for(sid), after)

    @app.post("/api/monitor/respond/plan")
    def plan(req: PlanIn):
        try:
            return M.response_plan(req.chain_id, req.contract, req.action, req.sandbox)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    # ------------------------------------------------------------------ contract firewall
    F.mount(app, firewall, _stream, run_dir=audits._dir)

    # ------------------------------------------------------------------ web app
    if (DIST / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            if path.startswith("api/"):
                raise HTTPException(404, "not found")
            f = (DIST / path).resolve()
            if path and f.is_relative_to(DIST.resolve()) and f.is_file():
                return FileResponse(f)
            # The page itself must always be fresh: it names the hashed asset files of the current build.
            return FileResponse(DIST / "index.html", headers={"Cache-Control": "no-cache"})

    return app
