"""HTTP API of the marketplace, mounted into the existing FastAPI app.

    /api/auth/*                  wallet sign-in (SIWE)
    /api/market/config           chain, escrow, ABI, prover and model status
    /api/market/requests/*       funding requests and their public state
    /api/market/contributions/*  donations and sponsors
    /api/market/controller/*     controller verification, scope pact, private dashboard
    /api/market/findings/*       private findings, fix review, disclosure approvals; disclosed findings
    /api/market/reports/*        private report, revealed summary
    /api/market/zk/*             prover status, public proof verification
    /api/market/jobs/*           progress of audit and agent jobs (authorized viewers only)

Routes without a session dependency are public and return only what `Marketplace`'s public
methods return. Every other route resolves the caller from the session cookie and leaves the
role check to the service method it calls.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field

from breachzero.aiagent.models import FindingInput
from breachzero.marketplace.auth import COOKIE, AuthError, Session, cookie_params, same_origin
from breachzero.marketplace.chain import ChainError
from breachzero.marketplace.permissions import PermissionDenied
from breachzero.marketplace.service import MarketError, Marketplace, NewRequest, PactIn
from breachzero.marketplace.zkprove import env_summary
from breachzero.server import mode as modes


class VerifyIn(BaseModel):
    message: str = Field(max_length=4000)
    signature: str = Field(max_length=2000)


class TxIn(BaseModel):
    tx: str = Field(pattern=r"^0x[0-9a-fA-F]{64}$")


class EvidenceIn(BaseModel):
    method: str
    signature: str | None = Field(None, max_length=2000)
    address: str | None = None
    note: str = Field("", max_length=500)


class SignatureIn(BaseModel):
    signature: str = Field(max_length=2000)


class ConsentIn(BaseModel):
    source: bool = False
    exploit: bool = False


class ReviewIn(BaseModel):
    approve: bool
    note: str = Field("", max_length=1000)


class DeployedIn(BaseModel):
    chain_id: int
    address: str
    tx: str = ""


class ApproveIn(BaseModel):
    approve: bool = True
    waive_fix: bool = False


class NoteIn(BaseModel):
    note: str = Field("", max_length=1000)


class TravelIn(BaseModel):
    seconds: int = Field(gt=0, le=400 * 86400)


def mount(app: FastAPI, market: Marketplace) -> None:
    router = APIRouter()

    def fail(e: Exception) -> HTTPException:
        if isinstance(e, (MarketError, PermissionDenied, AuthError)):
            return HTTPException(e.status, str(e))
        if isinstance(e, ChainError):
            return HTTPException(503 if e.code == "chain_unavailable" else 409, str(e))
        raise e

    def call(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (MarketError, PermissionDenied, AuthError, ChainError) as e:
            raise fail(e) from e

    def optional_user(request: Request) -> Session | None:
        return market.auth.session(request.cookies.get(COOKIE))

    def user(request: Request) -> Session:
        session = optional_user(request)
        if session is None:
            raise HTTPException(401, "sign in with your wallet first")
        return session

    def writer(request: Request, session: Session = Depends(user)) -> Session:
        """A signed-in caller making a state-changing request from this site."""
        if not same_origin(request.headers.get("origin"), request.headers.get("host")):
            raise HTTPException(403, "cross-site request refused")
        return session

    # ------------------------------------------------------------------ auth
    @router.get("/api/auth/nonce")
    def nonce():
        return {"nonce": market.auth.new_nonce()}

    @router.post("/api/auth/verify")
    def verify(body: VerifyIn, request: Request, response: Response):
        if not same_origin(request.headers.get("origin"), request.headers.get("host")):
            raise HTTPException(403, "cross-site request refused")
        token, session = call(market.auth.verify, body.message, body.signature, host=request.headers.get("host"))
        response.set_cookie(value=token, **cookie_params())
        return {"authenticated": True, "address": session.address, "chain_id": session.chain_id,
                "roles": market.perms.all_roles(session.address)}

    @router.get("/api/auth/me")
    def me(session: Session | None = Depends(optional_user)):
        if session is None:
            return {"authenticated": False, "address": None, "roles": []}
        return {"authenticated": True, "address": session.address, "chain_id": session.chain_id,
                "roles": market.perms.all_roles(session.address)}

    @router.post("/api/auth/logout")
    def logout(request: Request, response: Response):
        market.auth.logout(request.cookies.get(COOKIE))
        response.delete_cookie(COOKIE, path="/")
        return {"authenticated": False}

    # ------------------------------------------------------------------ public
    @router.get("/api/market/config")
    def config(request: Request):
        out = call(market.config)
        if modes.requested(request) is False:
            out = {**out, "fixtures": []}     # the fixtures are the demo's contracts
        return out

    @router.get("/api/market/requests")
    def requests(request: Request):
        return modes.only(call(market.list_requests), modes.requested(request), modes.request_is_demo)

    @router.get("/api/market/requests/{rid}")
    def request_detail(rid: str, session: Session | None = Depends(optional_user)):
        return call(market.request_view, rid, session)

    @router.get("/api/market/contributions/{rid}")
    def contributions(rid: str, session: Session | None = Depends(optional_user)):
        return call(lambda: market.contributions(market.visible(rid, session)))

    @router.get("/api/market/registry/{target}")
    def registry(target: str):
        return call(market.registry, target)

    @router.get("/api/market/reports/{rid}/summary")
    def report_summary(rid: str):
        return call(market.public_report, rid)

    @router.get("/api/market/findings/{rid}")
    def disclosed_findings(rid: str, session: Session | None = Depends(optional_user)):
        req = call(market.visible, rid, session)
        disclosed = call(lambda: market._disclosed(req, market._onchain(req)))
        return {"disclosed": disclosed is not None, "findings": (disclosed or {}).get("findings", [])}

    @router.get("/api/market/findings/{rid}/{fid}/verify")
    def verify_disclosed(rid: str, fid: str):
        return call(market.verify_disclosed, rid, fid)

    @router.get("/api/market/zk/status")
    def zk_status():
        return env_summary(market.zk.prover)

    @router.post("/api/market/zk/verify")
    def zk_verify(artifact: dict):
        if len(str(artifact)) > 20_000:
            raise HTTPException(413, "not a proof artifact")
        return call(market.verify_artifact, artifact)

    # ------------------------------------------------------------------ requests (signed in)
    @router.post("/api/market/requests")
    def create_request(body: NewRequest, request: Request, session: Session = Depends(writer)):
        return call(market.create_request, session, body, demo=modes.requested(request))

    @router.post("/api/market/requests/{rid}/confirm")
    def confirm_request(rid: str, body: TxIn, session: Session = Depends(writer)):
        return call(market.confirm_request, session, rid, body.tx)

    @router.post("/api/market/requests/{rid}/start-audit")
    def start_audit(rid: str, session: Session = Depends(writer)):
        return call(market.start_audit, session, rid)

    @router.post("/api/market/requests/{rid}/disclose")
    def disclose(rid: str, session: Session = Depends(writer)):
        return call(market.disclose, session, rid)

    @router.post("/api/market/requests/{rid}/finalize")
    def finalize(rid: str, _session: Session = Depends(writer)):
        return call(market.finalize, rid)

    @router.post("/api/market/requests/{rid}/settle")
    def settle(rid: str, session: Session = Depends(writer)):
        return call(market.settle, session, rid)

    @router.post("/api/market/requests/{rid}/withdraw-rewards")
    def withdraw(rid: str, _session: Session = Depends(writer)):
        return call(market.withdraw_rewards, rid)

    # ------------------------------------------------------------------ controller
    @router.get("/api/market/controller/{rid}")
    def controller_status(rid: str, session: Session = Depends(user)):
        return call(market.controller_status, session, rid)

    @router.post("/api/market/controller/{rid}/challenge")
    def controller_challenge(rid: str, session: Session = Depends(writer)):
        return call(market.controller_challenge, session, rid)

    @router.post("/api/market/controller/{rid}/verify")
    def controller_verify(rid: str, body: EvidenceIn, session: Session = Depends(writer)):
        return call(market.controller_submit, session, rid, body.method, body.signature, body.address, body.note)

    @router.get("/api/market/controller/{rid}/pact")
    def pact_view(rid: str, session: Session | None = Depends(optional_user)):
        return call(market.pact_view, session, rid)

    @router.post("/api/market/controller/{rid}/pact")
    def pact_prepare(rid: str, body: PactIn, session: Session = Depends(writer)):
        return call(market.pact_prepare, session, rid, body)

    @router.post("/api/market/controller/{rid}/pact/sign")
    def pact_sign(rid: str, body: SignatureIn, session: Session = Depends(writer)):
        return call(market.pact_sign, session, rid, body.signature)

    @router.post("/api/market/controller/{rid}/pact/confirm")
    def pact_confirm(rid: str, session: Session = Depends(writer)):
        return call(market.pact_confirm, session, rid)

    @router.post("/api/market/controller/{rid}/llm-consent")
    def llm_consent(rid: str, body: ConsentIn, session: Session = Depends(writer)):
        return call(market.set_llm_consent, session, rid, body.source, body.exploit)

    @router.get("/api/market/controller/{rid}/findings")
    def private_findings(rid: str, session: Session = Depends(user)):
        return call(market.private_findings, session, rid)

    @router.get("/api/market/controller/{rid}/disclosure")
    def disclosure_status(rid: str, session: Session = Depends(user)):
        return call(market.disclosure_status, session, rid)

    # ------------------------------------------------------------------ findings and reports (private)
    @router.post("/api/market/findings/{rid}")
    def add_finding(rid: str, body: FindingInput, session: Session = Depends(writer)):
        return call(market.add_finding, session, rid, body)

    @router.get("/api/market/findings/{rid}/{fid}/private")
    def private_finding(rid: str, fid: str, session: Session = Depends(user)):
        return call(market.private_finding, session, rid, fid)

    @router.post("/api/market/findings/{rid}/{fid}/run")
    def run_agent(rid: str, fid: str, session: Session = Depends(writer)):
        return call(market.run_agent, session, rid, fid)

    @router.post("/api/market/findings/{rid}/{fid}/fix-review")
    def fix_review(rid: str, fid: str, body: ReviewIn, session: Session = Depends(writer)):
        return call(market.review_fix, session, rid, fid, body.approve, body.note)

    @router.post("/api/market/findings/{rid}/{fid}/deployed")
    def deployed(rid: str, fid: str, body: DeployedIn, session: Session = Depends(writer)):
        return call(market.mark_deployed, session, rid, fid, body.chain_id, body.address, body.tx)

    @router.post("/api/market/findings/{rid}/{fid}/verify-deployments")
    def verify_deployments(rid: str, fid: str, session: Session = Depends(writer)):
        return call(market.verify_deployments, session, rid, fid)

    @router.post("/api/market/findings/{rid}/{fid}/approve-disclosure")
    def approve_disclosure(rid: str, fid: str, body: ApproveIn, session: Session = Depends(writer)):
        return call(market.approve_disclosure, session, rid, fid, body.approve, body.waive_fix)

    @router.post("/api/market/findings/{rid}/{fid}/attest")
    def attest_finding(rid: str, fid: str, body: NoteIn, session: Session = Depends(writer)):
        return call(market.attest_finding, session, rid, fid, body.note)

    @router.get("/api/market/reports/{rid}/private")
    def private_report(rid: str, session: Session = Depends(user)):
        return call(market.private_report, session, rid)

    # ------------------------------------------------------------------ jobs (authorized viewers only)
    @router.get("/api/market/jobs/{job_id}")
    def job(job_id: str, session: Session = Depends(user)):
        return call(market.job_view, session, job_id)

    @router.get("/api/market/jobs/{job_id}/events")
    def job_events(job_id: str, session: Session = Depends(user)):
        call(market.job_view, session, job_id)
        log = market.jobs.log_for(job_id)
        return {"events": list(log.events) if log else [], "closed": log.closed if log else True}

    @router.get("/api/market/jobs/{job_id}/stream")
    def job_stream(job_id: str, after: int = -1, session: Session = Depends(user)):
        from breachzero.server.app import _stream

        call(market.job_view, session, job_id)
        return _stream(market.jobs.log_for(job_id), after)

    # ------------------------------------------------------------------ local development
    @router.post("/api/market/dev/time-travel")
    def time_travel(body: TravelIn, session: Session = Depends(writer)):
        return call(market.time_travel, session, body.seconds)

    app.include_router(router)
