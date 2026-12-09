"""The marketplace application layer: everything between the HTTP API and the pieces underneath
(escrow, prover, agent, vault).

One rule shapes this module. There are two kinds of read:

* **public** methods (`list_requests`, `request_view`, `registry`, ...) build their answer from
  the chain, the pact (already public on-chain) and the `public` part of a finding that has been
  disclosed. They never call `self.db.secret`.
* **private** methods take the caller's session, check the caller's role on that request, and
  only then open the vault.

Money is never computed here. Funding progress, base fees, rewards and refunds are read from the
escrow.
"""

from __future__ import annotations

import logging
import os
import shutil
import threading
import time
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from eth_utils import keccak, to_checksum_address
from pydantic import BaseModel, Field

from breachzero import events
from breachzero.aiagent.models import AgentState, FindingInput, PrivateBundle
from breachzero.aiagent.policy import DataPolicy
from breachzero.aiagent.sources import FIXTURES, RepoSnapshot, SourceError, load_snapshot
from breachzero.aiagent.tools import Binding, RunContext
from breachzero.aiagent.workflow import FindingAgent
from breachzero.llm import LLMProvider, LLMSettings, UsageLedger, build_provider
from breachzero.marketplace import attest, disclosure, pact as pactlib, reports
from breachzero.marketplace.auth import AuthService, Session
from breachzero.marketplace.chain import ChainError, ChainService, allowed_chains, jsonable
from breachzero.marketplace.controller import ControllerService, VerificationError
from breachzero.marketplace.crypto import Vault
from breachzero.marketplace.db import MarketStore, new_id
from breachzero.marketplace.jobs import JobManager
from breachzero.marketplace.models import (TIER_NAMES, ZERO_ADDRESS, ChainPhase, FindingTrack, FixStatus, Role,
                                           ZkStatus)
from breachzero.marketplace.pact import Pact, PactError
from breachzero.marketplace.permissions import PermissionDenied, Permissions
from breachzero.marketplace.zkprove import ZkError, ZkProver, ZkService, env_summary
from breachzero.models import utcnow
from breachzero.sandbox.workspace import ROOT
from breachzero.store import Store

log = logging.getLogger("breachzero.market")
DAY = 86400
METADATA_PREFIX = "breachzero:request:"
DEFAULT_TIER_BPS = [0, 100, 500, 1500, 4000]


class MarketError(Exception):
    def __init__(self, message: str, status: int = 400, code: str = "bad_request"):
        super().__init__(message)
        self.status, self.code = status, code


class NewRequest(BaseModel):
    title: str = Field(min_length=3, max_length=120)
    description: str = Field("", max_length=2000)
    repo: str = Field(min_length=3, max_length=300, description="fixture:<id>, a repository URL or a local path")
    commit: str = Field("", max_length=64)
    target: str = ZERO_ADDRESS
    target_chain_id: int | None = None
    audit_type: str = "zk-invariant"
    setup_contract: str = ""
    target_contract: str = ""
    token: str = "usdc"                          # usdc | native | 0x... ERC-20
    goal: str = Field(description="Funding goal in whole token units, e.g. 1000")
    min_donation: str = "1"
    funding_days: float = Field(7, gt=0, le=365)
    start_window_days: float = Field(14, ge=0, le=365)
    ack_window_days: float = Field(7, gt=0, le=365)
    disclosure_delay_days: float = Field(30, ge=0, le=730)
    challenge_window_days: float = Field(3, gt=0, le=365)
    base_fee_bps: int = Field(3000, ge=0, le=10_000)
    tier_bps: list[int] = Field(default_factory=lambda: list(DEFAULT_TIER_BPS), min_length=5, max_length=5)
    leftover: str = "refund_pro_rata"            # refund_pro_rata | fix_bounty
    require_fix_before_disclosure: bool = True
    publish_technical_report: bool = False


class PactIn(BaseModel):
    invariants: list[dict] | None = None         # [{name, tier}] in pact order; fixtures have a documented default
    setup_initcode: str | None = None            # for repositories that are not a fixture
    setup_abi: list[dict] | None = None
    target_abi: list[dict] | None = None
    setup_value: str | None = None
    attacker_budget: str | None = None
    block_environment: dict | None = None
    limits: dict | None = None


class Marketplace:
    def __init__(self, store: Store, *, state_dir: Path | None = None, chain: ChainService | None = ...,
                 prover: ZkProver | None = None, vault: Vault | None = None,
                 provider_factory=None, pipeline_mode: str | None = None):
        self.state_dir = Path(state_dir or ROOT / "runs" / "market")
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db = MarketStore(store, vault or Vault.from_env(self.state_dir))
        self.db.init()
        if chain is ...:
            try:
                chain = ChainService.from_env(self.db)
            except Exception as e:  # a broken manifest must not keep the rest of the app from starting
                log.warning("chain service unavailable: %s", e)
                chain = None
        elif chain is not None:
            chain.db = self.db
        self.chain: ChainService | None = chain
        self.zk = ZkService(prover or ZkProver(scratch=self.state_dir / "zk-scratch"))
        self.auth = AuthService(self.db, self.chain)
        self.perms = Permissions(self.db, self.chain)
        self.controllers = ControllerService(self.db, self.chain)
        self.jobs = JobManager(self.db)
        self.jobs.recover()
        self._provider_factory = provider_factory
        self.pipeline_mode = pipeline_mode or os.environ.get("BREACHZERO_MARKET_PIPELINE") or "tools"
        self.proof_mode = (os.environ.get("BREACHZERO_PROOF_MODE") or "auto").lower()
        self.auto_start = (os.environ.get("BREACHZERO_AUTO_START") or "true").lower() in {"1", "true", "yes"}
        self._sync_lock = threading.Lock()
        self._public_checks = threading.BoundedSemaphore(2)
        self._attest_backend = None

    # ================================================================== helpers
    def provider(self, ledger: UsageLedger | None = None) -> LLMProvider:
        if self._provider_factory is not None:
            return self._provider_factory(ledger)
        return build_provider(LLMSettings.from_env(), ledger)

    def _chain(self) -> ChainService:
        if self.chain is None or not self.chain.connected():
            raise MarketError("the chain is not available: start the local node and deploy the contracts "
                              "(scripts/local/chain.sh start && scripts/local/deploy.sh)", 503, "chain_unavailable")
        return self.chain

    def _req(self, rid: str) -> dict:
        req = self.db.get("request", rid)
        if req is None:
            raise MarketError("request not found", 404, "not_found")
        return req

    def visible(self, rid: str, user: Session | None = None) -> dict:
        """A request as far as this caller may know of it: a draft exists only for its creator."""
        req = self._req(rid)
        if req.get("onchain_id") is None and not (user and req["requester"].lower() == user.key):
            raise MarketError("request not found", 404, "not_found")
        return req

    def _save_req(self, req: dict, status: str | None = None) -> dict:
        doc = {k: v for k, v in req.items() if k not in ("id", "request_id", "status", "created_at", "updated_at")}
        self.db.put("request", req["id"], doc, request_id=req["id"], status=status or req.get("status") or "draft")
        return self.db.get("request", req["id"])

    def _onchain(self, req: dict) -> dict | None:
        if req.get("onchain_id") is None or self.chain is None or not self.chain.connected():
            return None
        return self.chain.request(req["escrow"], int(req["onchain_id"]))

    def _now(self) -> int:
        """Time as the escrow sees it. On a local chain the clock can be moved, so wall time is wrong."""
        if self.chain is not None and self.chain.connected():
            return self.chain.block_time()
        return int(time.time())

    def _pact(self, rid: str) -> Pact | None:
        doc = self.db.get("pact", rid)
        return Pact.model_validate({k: v for k, v in doc.items() if k in Pact.model_fields}) if doc else None

    def _save_pact(self, rid: str, pact: Pact) -> None:
        self.db.put("pact", rid, pact.model_dump(mode="json"), request_id=rid, status=pact.status)

    def _findings(self, rid: str) -> list[dict]:
        return self.db.list("finding", request_id=rid)

    def _refresh(self, req: dict, onchain: dict | None) -> dict:
        """Copy who-is-who and the phase from the escrow into the stored request."""
        if onchain is None:
            return req
        state = onchain["state"]
        controller = state["controller"] if int(state["controller"], 16) else None
        patch = {"requester": state["requester"], "controller": controller, "controller_verified": bool(controller),
                 "claimant": state["claimant"] if int(state["claimant"], 16) else req.get("claimant")}
        if any(req.get(k) != v for k, v in patch.items()) or req.get("status") != onchain["phase"]:
            req = self._save_req({**req, **patch}, onchain["phase"])
        return req

    def _escrow_kind(self) -> str:
        """Which escrow new requests use. A request lives in exactly one, and its proofs are bound
        to it: the mock-verifier escrow is local-only and marks everything in it a demonstration."""
        dep = self._chain().dep
        if self.proof_mode == "groth16":
            return "groth16"
        if self.proof_mode == "mock":
            return "mock"
        mode, _ = self.zk.resolve_mode("auto", dep.chain_id)
        return "groth16" if mode == "groth16" else "mock"

    def _proof_mode_for(self, req: dict) -> str:
        """A proof is bound to the escrow it is addressed to, and each escrow accepts one kind:
        the mock-verifier escrow only mock seals, the Groth16 escrow only real proofs. So the mode
        follows the request's escrow; the operator setting can only switch proving off."""
        if self.proof_mode == "execute":
            return "execute"
        return "mock" if req.get("escrow_kind") == "mock" else "groth16"

    # ================================================================== configuration
    def config(self) -> dict:
        """Everything the web app needs to talk to the chain. Public."""
        out: dict[str, Any] = {"chain": None, "chain_problem": None, "tier_names": TIER_NAMES,
                               "default_tier_bps": DEFAULT_TIER_BPS,
                               "fixtures": [{"id": f"fixture:{f.id}", "title": f.title, "description": f.description,
                                             "setup_contract": f.setup_contract, "target_contract": f.target_contract,
                                             "invariants": f.invariants} for f in FIXTURES.values()],
                               "prover": env_summary(self.zk.prover), "proof_mode": self.proof_mode}
        try:
            out["llm"] = LLMSettings.from_env().describe()
        except Exception as e:
            out["llm"] = {"configured": False, "error": str(e)}
        ch = self.chain
        if ch is None or not ch.connected():
            return out
        try:
            ch.sync_events()
        except ChainError as e:
            if e.code == "chain_reset":      # say why the pages are empty instead of showing stale requests
                out["chain_problem"] = str(e)
                return out
        dep, kind = ch.dep, self._escrow_kind()
        usdc = dep.address("MockUSDC")
        vkey = self.zk.prover.vkey().get("programVKey") if self.zk.prover.available else None
        out["chain"] = {
            "chain_id": dep.chain_id, "local": dep.is_local, "rpc_url": dep.rpc_url if dep.is_local else None,
            "escrow": dep.escrow_for(kind), "escrow_kind": kind,
            "escrows": {k: dep.escrow_for(k) for k in ("mock", "groth16")},
            "tokens": [ch.token_info(usdc)] if usdc else [], "native": ch.token_info(ZERO_ADDRESS),
            "abi": ch.abi, "block_time": ch.block_time(), "operator": ch.operator(), "arbiter": ch.arbiter(),
            "can_sign": ch.can_sign(),
            "program_vkey_matches": vkey is not None and ch.program_vkey(dep.escrow_for(kind)) == vkey.lower(),
            "demo_target": dep.address("DemoCommunityVault"),
            # Development accounts of the local node, so the app can offer them as wallets. Local only.
            "dev_accounts": dep.roles if dep.is_local else None,
        }
        return out

    # ================================================================== requests
    def create_request(self, user: Session, body: NewRequest, demo: bool | None = None) -> dict:
        """`demo`: opened from the web app in Demo mode (see `server/mode.py`); a fixture always is."""
        ch = self._chain()
        dep, kind = ch.dep, self._escrow_kind()
        escrow = dep.escrow_for(kind)
        if body.repo.startswith("fixture:") and body.repo.split(":", 1)[1] not in FIXTURES:
            raise MarketError(f"unknown fixture; available: {[f'fixture:{k}' for k in FIXTURES]}")
        fixture = FIXTURES.get(body.repo.split(":", 1)[1]) if body.repo.startswith("fixture:") else None
        if body.token == "usdc":
            token = dep.address("MockUSDC")
            if token is None:
                raise MarketError("this deployment has no USDC token; choose the native token")
        elif body.token == "native":
            token = ZERO_ADDRESS
        else:
            token = body.token
        try:
            info = ch.token_info(token)
            unit = Decimal(10) ** info["decimals"]
            goal, minimum = int(Decimal(body.goal) * unit), int(Decimal(body.min_donation) * unit)
            target = to_checksum_address(body.target or ZERO_ADDRESS)
        except (InvalidOperation, ValueError) as e:
            raise MarketError(f"invalid amount or address: {e}") from e
        except Exception as e:
            raise MarketError(f"the token could not be read: {e}") from e
        if goal <= 0 or not 0 < minimum <= goal:
            raise MarketError("the goal must be positive and the minimum donation between 0 and the goal")
        if any(b < a for a, b in zip(body.tier_bps, body.tier_bps[1:])) or max(body.tier_bps) > 10_000:
            raise MarketError("tier rewards must not decrease from informational to critical, and stay within 100%")
        if body.leftover not in ("refund_pro_rata", "fix_bounty"):
            raise MarketError("leftover must be refund_pro_rata or fix_bounty")
        now = ch.block_time()
        windows = [int(d * DAY) for d in (body.start_window_days, body.ack_window_days, body.disclosure_delay_days,
                                          body.challenge_window_days)]
        funding_deadline = now + int(body.funding_days * DAY)
        commit = body.commit or (fixture.id if fixture else "")
        terms = {
            "repoCommit": "0x" + keccak(text=f"{body.repo}@{commit}").hex(),
            "target": target, "targetChainId": body.target_chain_id or dep.chain_id, "token": token,
            "goal": str(goal), "minDonation": str(minimum), "fundingDeadline": funding_deadline,
            # Room for the whole normal path, plus a margin for remediation before anyone can force settlement.
            "lockDeadline": funding_deadline + sum(windows) + 30 * DAY,
            "startWindow": windows[0], "ackWindow": windows[1], "disclosureDelay": windows[2],
            "challengeWindow": windows[3], "baseFeeBps": body.base_fee_bps, "tierBps": body.tier_bps,
            "leftover": 0 if body.leftover == "refund_pro_rata" else 1,
        }
        rid = new_id()
        req = {
            "id": rid, "title": body.title, "description": body.description, "repo": body.repo, "commit": commit,
            "target": target, "target_chain_id": terms["targetChainId"], "audit_type": body.audit_type,
            "fixture": fixture.id if fixture else None, "demo": bool(fixture or demo),
            "setup_contract": body.setup_contract or (fixture.setup_contract if fixture else ""),
            "target_contract": body.target_contract or (fixture.target_contract if fixture else ""),
            "chain_id": dep.chain_id, "escrow": escrow, "escrow_kind": kind, "onchain_id": None, "create_tx": None,
            "requester": user.address, "controller": None, "controller_verified": False, "claimant": None,
            "proposed_terms": terms, "token": info,
            "disclosure": {"require_fix_before_disclosure": body.require_fix_before_disclosure,
                           "publish_technical_report": body.publish_technical_report},
            "llm_consent": {"source": False, "exploit": False}, "deployments": [],
            "audit": {"status": "idle", "job": None}, "external": False,
        }
        self._save_req(req, "draft")
        return {"id": rid, "escrow": escrow, "chain_id": dep.chain_id, "metadata_uri": METADATA_PREFIX + rid,
                "terms": terms, "token": info}

    def confirm_request(self, user: Session, rid: str, tx_hash: str) -> dict:
        """Link a draft to the request its creator just opened on-chain."""
        req, ch = self._req(rid), self._chain()
        if req["requester"].lower() != user.key:
            raise PermissionDenied("only the requester can confirm this request")
        try:
            receipt = ch.w3.eth.get_transaction_receipt(tx_hash)
        except Exception as e:
            raise MarketError("that transaction was not found on the chain") from e
        for raw in receipt["logs"]:
            if raw["address"].lower() != req["escrow"].lower():
                continue
            ev = ch._decode(ch.escrow(req["escrow"]), raw)
            if ev and ev["name"] == "RequestCreated" and ev["args"]["metadataURI"] == METADATA_PREFIX + rid \
                    and ev["args"]["requester"].lower() == user.key:
                req = self._save_req({**req, "onchain_id": int(ev["onchain_id"]), "create_tx": ev["tx"]}, "OPEN")
                self.sync()
                return self.request_view(rid, user)
        raise MarketError("that transaction did not create this request")

    def _public(self, req: dict, onchain: dict | None) -> dict:
        """The public card of a request. Constant-shape with respect to the audit's findings."""
        pact = self._pact(req["id"])
        terms = onchain["terms"] if onchain else req.get("proposed_terms")
        funding = onchain["funding"] if onchain else {"collected": "0", "goal": (terms or {}).get("goal", "0"),
                                                      "bps": 0, "remaining": (terms or {}).get("goal", "0")}
        phase = disclosure.public_phase(onchain)
        return {
            "id": req["id"], "title": req["title"], "description": req.get("description", ""),
            "repo": req["repo"], "commit": req.get("commit"), "target": req.get("target"),
            "target_chain_id": req.get("target_chain_id"), "target_contract": req.get("target_contract"),
            "audit_type": req.get("audit_type"), "chain_id": req["chain_id"], "escrow": req["escrow"],
            "escrow_kind": req.get("escrow_kind"), "demonstration": req.get("escrow_kind") == "mock",
            "onchain_id": req.get("onchain_id"), "draft": req.get("onchain_id") is None,
            "requester": req.get("requester"), "controller_verified": bool(onchain and int(onchain["state"]["controller"], 16)),
            "token": req.get("token"), "terms": terms, "funding": funding,
            "phase": phase.value, "phase_label": disclosure.PHASE_LABELS[phase],
            "chain_phase": onchain["phase"] if onchain else None,
            "commitments": disclosure.commitments(onchain),
            "pact": pact.public() if pact and pact.approved else None,
            "disclosure": req.get("disclosure"), "block_time": onchain["block_time"] if onchain else None,
            "created_at": req.get("created_at"), "external": bool(req.get("external")),
            "demo": bool(req.get("fixture") or req.get("demo")),
        }

    def list_requests(self) -> list[dict]:
        self.sync(quiet=True)
        if self.config().get("chain_problem"):
            return []
        out = []
        for req in self.db.list("request"):
            if req.get("onchain_id") is None:
                continue      # a draft exists only for its creator until it is opened on-chain
            try:
                onchain = self._onchain(req)
            except Exception:
                onchain = None
            card = self._public(req, onchain)
            if onchain is not None:
                card["sponsors"] = sorted({e["args"]["sponsor"] for e in self.db.chain_events(
                    req["chain_id"], req["escrow"], str(req["onchain_id"]), ["Sponsored", "MatchingOpened"])})
            out.append(card)
        return sorted(out, key=lambda r: r["created_at"] or "", reverse=True)

    def contributions(self, req: dict) -> dict:
        """Donations and sponsor contributions, from the escrow's event log."""
        if req.get("onchain_id") is None:
            return {"donations": [], "sponsors": [], "matching": None}
        evs = self.db.chain_events(req["chain_id"], req["escrow"], str(req["onchain_id"]),
                                   ["Donated", "Sponsored", "MatchingOpened", "Refunded"])
        donations = [{"from": e["args"]["from"], "amount": str(e["args"]["amount"]), "matched": str(e["args"]["matched"]),
                      "at": e["block_time"], "tx": e["tx"]} for e in evs if e["name"] == "Donated"]
        sponsors = [{"sponsor": e["args"]["sponsor"], "amount": str(e["args"]["amount"]), "kind": "fixed",
                     "at": e["block_time"], "tx": e["tx"]} for e in evs if e["name"] == "Sponsored"]
        matching = [e for e in evs if e["name"] == "MatchingOpened"]
        return {"donations": donations[::-1], "sponsors": sponsors[::-1],
                "matching": {"sponsor": matching[-1]["args"]["sponsor"], "pool": str(matching[-1]["args"]["pool"]),
                             "per_address_cap": str(matching[-1]["args"]["perAddressCap"])} if matching else None,
                "refunds": [{"to": e["args"]["to"], "amount": str(e["args"]["amount"]), "tx": e["tx"]}
                            for e in evs if e["name"] == "Refunded"]}

    def request_view(self, rid: str, user: Session | None = None) -> dict:
        self.sync(quiet=True)
        req = self.visible(rid, user)
        onchain = self._onchain(req)
        req = self._refresh(req, onchain)
        view = self._public(req, onchain)
        evs = self.db.chain_events(req["chain_id"], req["escrow"], str(req["onchain_id"])) \
            if req.get("onchain_id") is not None else []
        view.update(self.contributions(req))
        view["timeline"] = disclosure.timeline(onchain, evs)
        view["disclosed"] = self._disclosed(req, onchain)
        view["settlement"] = self._settlement(req, onchain)
        roles = self.perms.roles(user.address, req) if user else set()
        view["viewer"] = {"address": user.address if user else None, "roles": sorted(r.value for r in roles),
                          "contribution": self.chain.contribution(req["escrow"], req["onchain_id"], user.address)
                          if user and onchain else None,
                          "is_draft_owner": bool(user and view["draft"] and req["requester"].lower() == user.key)}
        view["actions"] = self._actions(req, onchain, roles, user)
        if view["viewer"]["is_draft_owner"]:   # so the creator can finish opening it on-chain
            view["pending_create"] = {"metadata_uri": METADATA_PREFIX + rid, "terms": req["proposed_terms"]}
        return view

    def _actions(self, req: dict, onchain: dict | None, roles: set[Role], user: Session | None) -> list[dict]:
        """What this viewer can do now. Advisory: every action is re-authorized when it is attempted."""
        acts: list[dict] = []
        phase = ChainPhase[onchain["phase"]] if onchain else None

        def add(id: str, label: str, by: str = "wallet") -> None:
            acts.append({"id": id, "label": label, "by": by})

        if onchain is None:
            return acts
        now, state, terms = onchain["block_time"], onchain["state"], onchain["terms"]
        if phase == ChainPhase.OPEN and now <= int(terms["fundingDeadline"]):
            add("donate", "Donate")
            add("sponsor", "Sponsor")
        if phase in (ChainPhase.OPEN, ChainPhase.FUNDED) and not int(state["controller"], 16) and user:
            add("verify_controller", "Verify as project controller", "backend")
        if Role.CONTROLLER in roles:
            if phase in (ChainPhase.OPEN, ChainPhase.FUNDED) and not state["pactRegistered"]:
                add("register_pact", "Register the audit scope")
            if phase == ChainPhase.DELIVERED:
                add("acknowledge", "Acknowledge the report")
        if Role.OPERATOR in roles:
            if phase == ChainPhase.FUNDED and state["pactRegistered"] and int(state["controller"], 16):
                add("start_audit", "Start the audit", "backend")
            if phase in (ChainPhase.ACKNOWLEDGED, ChainPhase.DISCLOSED) and now >= int(state["disclosureAt"] or 0):
                add("disclose", "Publish approved findings", "backend")
                add("settle", "Settle the request", "backend")
        if phase in (ChainPhase.OPEN, ChainPhase.FUNDED) and (
                now > int(terms["fundingDeadline"]) + (int(terms["startWindow"]) if phase == ChainPhase.FUNDED else 0)):
            add("mark_failed", "Mark as failed")
        if phase in (ChainPhase.FAILED, ChainPhase.SETTLED) and user:
            add("claim_refund", "Claim refund")
        if roles & {Role.CONTROLLER, Role.OPERATOR}:
            add("open_controller", "Open the controller dashboard", "link")
        return acts

    # ================================================================== chain events
    def sync(self, quiet: bool = False) -> int:
        """Index new escrow events and react to them. Called by the watcher and before reads."""
        if self.chain is None:
            return 0
        if not self._sync_lock.acquire(blocking=False):
            return 0
        try:
            if not self.chain.connected():
                return 0
            fresh = self.chain.sync_events()
            for escrow in self.chain.dep.escrows:
                for ev in self.db.unhandled_events(self.chain.dep.chain_id, escrow):
                    try:
                        self._handle(ev)
                    except Exception:
                        log.exception("event %s of request %s could not be handled", ev["name"], ev["onchain_id"])
                    self.db.mark_handled(ev["chain_id"], ev["tx"], ev["log_index"])
            return len(fresh)
        except Exception:
            if not quiet:
                raise
            log.debug("event sync failed", exc_info=True)
            return 0
        finally:
            self._sync_lock.release()

    def _by_onchain(self, escrow: str, onchain_id: str) -> dict | None:
        return next((r for r in self.db.list("request") if r.get("onchain_id") is not None
                     and str(r["onchain_id"]) == str(onchain_id) and r["escrow"].lower() == escrow.lower()), None)

    def _handle(self, ev: dict) -> None:
        name, args = ev["name"], ev["args"]
        req = self._by_onchain(ev["escrow"], ev["onchain_id"]) if ev.get("onchain_id") else None
        if name == "RequestCreated" and req is None:
            uri = str(args.get("metadataURI") or "")
            draft = self.db.get("request", uri[len(METADATA_PREFIX):]) if uri.startswith(METADATA_PREFIX) else None
            if draft is not None and draft.get("onchain_id") is None \
                    and draft["requester"].lower() == args["requester"].lower():
                req = self._save_req({**draft, "onchain_id": int(ev["onchain_id"]), "create_tx": ev["tx"]}, "OPEN")
            else:
                req = self._import_external(ev)
        if req is None:
            return
        onchain = self._onchain(req)
        req = self._refresh(req, onchain)
        if name == "PactRegistered":
            self._adopt_registered_pact(req, onchain, ev["tx"])
        if name == "Funded" or (name in ("PactRegistered", "ControllerVerified")
                                and onchain and onchain["phase"] == "FUNDED"):
            self._maybe_start(req, onchain)

    def _import_external(self, ev: dict) -> dict:
        """A request opened directly on the escrow (for example by `scripts/local/seed.sh`)."""
        ch, args = self.chain, ev["args"]
        kind = ch.dep.escrow_kind(ev["escrow"]) or "mock"
        demo = (ch.dep.address("DemoCommunityVault") or "").lower()
        fixture = FIXTURES["demo-vault"] if demo and args["target"].lower() == demo else None
        rid = f"x{kind[0]}{ev['onchain_id']}"
        req = {
            "id": rid, "title": (fixture.title if fixture else "Audit request") + f" #{ev['onchain_id']}",
            "description": f"Opened directly on the escrow ({args.get('metadataURI') or 'no metadata'}).",
            "repo": f"fixture:{fixture.id}" if fixture else str(args.get("metadataURI") or ""),
            "commit": fixture.id if fixture else "", "target": args["target"], "target_chain_id": ch.dep.chain_id,
            "audit_type": "zk-invariant", "fixture": fixture.id if fixture else None,
            "setup_contract": fixture.setup_contract if fixture else "",
            "target_contract": fixture.target_contract if fixture else "",
            "chain_id": ch.dep.chain_id, "escrow": ev["escrow"], "escrow_kind": kind,
            "onchain_id": int(ev["onchain_id"]), "create_tx": ev["tx"], "requester": args["requester"],
            "controller": None, "controller_verified": False, "claimant": None, "proposed_terms": None,
            "token": ch.token_info(args["token"]),
            "disclosure": {"require_fix_before_disclosure": True, "publish_technical_report": False},
            "llm_consent": {"source": False, "exploit": False}, "deployments": [],
            "audit": {"status": "idle", "job": None}, "external": True,
        }
        return self._save_req(req, "OPEN")

    def _adopt_registered_pact(self, req: dict, onchain: dict | None, tx: str) -> None:
        """Mark our pact registered once the escrow holds the same hashes. For a fixture request
        whose pact was registered elsewhere, rebuild the documented pact and adopt it if it matches."""
        pact = self._pact(req["id"])
        if pact is None and req.get("fixture"):
            try:
                pact = self._build_pact(req, PactIn())
            except (PactError, ZkError, SourceError, OSError) as e:
                log.warning("could not rebuild the pact of %s: %s", req["id"], e)
                return
        if pact is None or onchain is None:
            return
        if pactlib.check_registered(pact, onchain):
            return
        self._save_pact(req["id"], pact.model_copy(update={"status": "registered", "registered_tx": tx,
                                                           "signer": pact.signer or onchain["state"]["controller"]}))

    def _maybe_start(self, req: dict, onchain: dict | None) -> None:
        if not self.auto_start or onchain is None or onchain["phase"] != "FUNDED":
            return
        state, pact = onchain["state"], self._pact(req["id"])
        if not int(state["controller"], 16) or not state["pactRegistered"] or pact is None \
                or pact.status != "registered" or not self.chain.can_sign():
            return
        try:
            self.start_audit(None, req["id"])
        except Exception as e:
            log.warning("could not start the audit of %s automatically: %s", req["id"], e)

    # ================================================================== controller verification
    def controller_challenge(self, user: Session, rid: str) -> dict:
        return self.controllers.challenge(self.visible(rid, user), user.address)

    def controller_submit(self, user: Session, rid: str, method: str, signature: str | None = None,
                          address: str | None = None, note: str = "") -> dict:
        """Add one piece of evidence. `operator_attested` is the only method that acts on someone
        else's address, and only an operator can use it."""
        req = self.visible(rid, user)
        operator = None
        if method == "operator_attested":
            self.perms.require(user.address, req, Role.OPERATOR)
            operator, subject = user.address, address
            if not subject:
                raise MarketError("name the controller address to attest")
        else:
            subject = user.address
        try:
            view = self.controllers.submit(req, subject, method, signature=signature, operator=operator, note=note)
        except VerificationError as e:
            raise MarketError(str(e)) from e
        if view["status"] == "verified" and not view["onchain_tx"] and req.get("onchain_id") is not None \
                and self.chain is not None and self.chain.can_sign():
            # Only now does the operator name the controller on-chain. That value grants access.
            try:
                tx = self._chain().set_controller(req["escrow"], req["onchain_id"], subject)
            except ChainError as e:
                view["onchain_error"] = str(e)
            else:
                self.controllers.mark_onchain(view["id"], tx["tx"])
                view["onchain_tx"] = tx["tx"]
                self.sync(quiet=True)
        return view

    def controller_status(self, user: Session, rid: str) -> dict:
        req = self.visible(rid, user)
        rec = self.controllers.record(req, user.address)
        return {"record": self.controllers.view(req, rec) if rec else None,
                "controller": req.get("controller"), "verified": bool(req.get("controller_verified"))}

    # ================================================================== pact
    def _fixture_artifacts(self, req: dict) -> tuple[dict, dict]:
        from breachzero.aiagent.sources import WorkingCopy

        snapshot = self._snapshot(req)
        copy = WorkingCopy.create(snapshot, self.state_dir / "pact-builds" / req["id"])
        ok, out = copy.build()
        if not ok:
            raise PactError(f"the repository does not compile: {out[-400:]}")
        setup = copy.artifact(req["setup_contract"])
        target = copy.artifact(req["target_contract"]) if req.get("target_contract") else {"abi": []}
        docs = {}
        hits = sorted((copy.path / "out").glob(f"*/{req['setup_contract']}.json"))
        if hits:
            docs = pactlib.read_artifact(hits[0])["docs"]
        return {**setup, "docs": docs}, target

    def _snapshot(self, req: dict) -> RepoSnapshot:
        return load_snapshot(req["repo"], req.get("commit") or None, setup_contract=req.get("setup_contract", ""),
                             target_contract=req.get("target_contract", ""), scratch=self.state_dir / "repos")

    def _build_pact(self, req: dict, body: PactIn) -> Pact:
        env = pactlib.default_environment()
        fixture = FIXTURES.get(req.get("fixture") or "")
        if body.setup_initcode:
            setup = {"initcode": body.setup_initcode, "abi": body.setup_abi or [], "docs": {}}
            target = {"abi": body.target_abi or []}
        else:
            if not req.get("setup_contract"):
                raise PactError("name the setup contract of this repository, or upload its compiled artifact")
            setup, target = self._fixture_artifacts(req)
        invariants = body.invariants or (fixture.invariants if fixture else None)
        if not invariants:
            raise PactError("list the invariants and their tiers, in pact order")
        pact, _ = pactlib.prepare(
            self.zk.prover, setup_contract=req.get("setup_contract") or "Setup", setup_initcode=setup["initcode"],
            setup_abi=setup["abi"], invariants=invariants, setup_value=body.setup_value or env["setup_value"],
            attacker_budget=body.attacker_budget or env["attacker_budget"],
            block_environment=body.block_environment or env["block_environment"], limits=body.limits or env["limits"],
            target_contract=req.get("target_contract") or "", target_abi=target["abi"], invariant_docs=setup["docs"])
        return pact

    def pact_prepare(self, user: Session, rid: str, body: PactIn) -> dict:
        """Build the scope pact for the controller to review. Nothing is approved by this call."""
        req = self._req(rid)
        self.perms.require(user.address, req, Role.CONTROLLER, Role.OPERATOR)
        existing = self._pact(rid)
        if existing is not None and existing.status == "registered":
            raise MarketError("the pact is registered on-chain and can no longer change", 409)
        try:
            pact = self._build_pact(req, body)
        except (PactError, ZkError, SourceError) as e:
            raise MarketError(str(e)) from e
        self._save_pact(rid, pact)
        return self.pact_view(user, rid)

    def pact_view(self, user: Session | None, rid: str) -> dict:
        req, pact = self.visible(rid, user), self._pact(rid)
        privileged = bool(user) and bool(self.perms.roles(user.address, req) & {Role.CONTROLLER, Role.OPERATOR})
        if pact is not None and not pact.approved and not privileged:
            pact = None
        if pact is None:
            fixture = FIXTURES.get(req.get("fixture") or "")
            return {"pact": None, "suggested_invariants": fixture.invariants if fixture else None,
                    "defaults": pactlib.default_environment()}
        onchain = self._onchain(req)
        out = {"pact": pact.public(), "defaults": pactlib.default_environment(),
               "onchain_matches": (not pactlib.check_registered(pact, onchain)) if onchain else None}
        if req.get("onchain_id") is not None:
            out["typed_data"] = pactlib.typed_data(pact, chain_id=req["chain_id"], escrow=req["escrow"],
                                                   onchain_id=req["onchain_id"],
                                                   repo_commit=(onchain or {}).get("terms", {}).get("repoCommit")
                                                   or req["proposed_terms"]["repoCommit"])
            # Arguments of AuditEscrow.registerPact, for the controller's wallet.
            out["register_args"] = {"id": req["onchain_id"], "setupHash": pact.setup_hash,
                                    "targetCodeHash": pact.target_code_hash,
                                    "specs": [{"selector": s.selector, "tier": s.tier} for s in pact.invariants]}
        return out

    def pact_sign(self, user: Session, rid: str, signature: str) -> dict:
        """The controller's EIP-712 approval of the scope, kept as evidence."""
        req = self._req(rid)
        self.perms.require(user.address, req, Role.CONTROLLER)
        pact = self._pact(rid)
        if pact is None:
            raise MarketError("prepare the pact first")
        typed = self.pact_view(user, rid).get("typed_data")
        if typed is None:
            raise MarketError("the request is not on-chain yet")
        try:
            signer = pactlib.recover_signer(typed, signature)
        except PactError as e:
            raise MarketError(str(e)) from e
        if signer != user.key:
            ok = self._chain().is_valid_signature(user.address, pactlib.typed_digest(typed),
                                                  bytes.fromhex(signature.removeprefix("0x")))   # contract wallet
            if not ok:
                raise MarketError("the scope was not signed by the verified controller")
        if pact.status != "registered":
            pact = pact.model_copy(update={"status": "signed"})
        self._save_pact(rid, pact.model_copy(update={"signer": user.address, "signature": signature,
                                                     "signed_at": utcnow()}))
        return self.pact_view(user, rid)

    def pact_confirm(self, user: Session, rid: str) -> dict:
        """After the controller's `registerPact` transaction: check the escrow holds our hashes."""
        req = self._req(rid)
        self.perms.require(user.address, req, Role.CONTROLLER, Role.OPERATOR)
        self.sync(quiet=True)
        pact, onchain = self._pact(rid), self._onchain(req)
        if pact is None or onchain is None:
            raise MarketError("there is no pact, or the request is not on-chain")
        problems = pactlib.check_registered(pact, onchain)
        if problems:
            raise MarketError("the escrow does not hold this pact: " + "; ".join(problems), 409)
        if pact.status != "registered":
            self._save_pact(rid, pact.model_copy(update={"status": "registered"}))
            self._maybe_start(req, onchain)
        return self.pact_view(user, rid)

    def set_llm_consent(self, user: Session, rid: str, source: bool, exploit: bool) -> dict:
        """The controller's decision on what a hosted model may see. Off until they say otherwise."""
        req = self._req(rid)
        self.perms.require(user.address, req, Role.CONTROLLER)
        consent = {"source": bool(source), "exploit": bool(exploit), "by": user.address, "at": utcnow()}
        self._save_req({**req, "llm_consent": consent})
        return consent

    # ================================================================== audit and agent
    def start_audit(self, user: Session | None, rid: str, *, wait: bool = False) -> dict:
        """Start the audit of a funded request: `startAudit` on-chain, then the audit job."""
        req = self._req(rid)
        if user is not None:
            self.perms.require(user.address, req, Role.OPERATOR)
        ch = self._chain()
        onchain, pact = self._onchain(req), self._pact(rid)
        if onchain is None:
            raise MarketError("the request is not on-chain")
        if pact is None or pactlib.check_registered(pact, onchain):
            raise MarketError("the scope pact is not registered on-chain, or differs from the one on record", 409)
        if onchain["phase"] == "FUNDED":
            claimant = req.get("claimant") or os.environ.get("BREACHZERO_CLAIMANT") or \
                ch.dep.roles.get("claimant") or ch.operator()
            try:
                ch.start_audit(req["escrow"], req["onchain_id"], claimant)
            except ChainError as e:
                raise MarketError(str(e), 409) from e
            onchain = self._onchain(req)
        elif onchain["phase"] != "AUDITING":
            raise MarketError(f"an audit cannot start in phase {onchain['phase']}", 409)
        req = self._refresh(req, onchain)
        job_id, created = self.jobs.submit("audit", f"audit:{rid}", lambda job: self._audit_job(rid, job),
                                           request_id=rid, wait=wait)
        self._save_req({**self._req(rid), "audit": {"status": "running", "job": job_id}})
        return {"job": job_id, "started": created}

    def _audit_job(self, rid: str, job_id: str) -> dict:
        req = self._req(rid)
        events.emit("audit.started", request=rid, repo=req["repo"])
        snapshot = self._snapshot(req)
        known = {f["source_key"] for f in self._findings(rid)}
        added = 0
        for item in self._collect_findings(req, snapshot):
            if item.source + ":" + item.id in known:
                continue
            self._new_finding(rid, item)
            added += 1
        events.emit("audit.findings", request=rid, count=len(self._findings(rid)), added=added)
        results = []
        for f in self._findings(rid):
            if f.get("agent_status") != "finished":
                results.append(self._agent_run(rid, f["id"]))
        delivery = self._deliver(rid)
        self._save_req({**self._req(rid), "audit": {"status": "done", "job": job_id}})
        events.emit("audit.delivered", request=rid, tx=delivery.get("tx"))
        return {"findings": len(self._findings(rid)), "delivered": delivery}

    def _collect_findings(self, req: dict, snapshot: RepoSnapshot) -> list[FindingInput]:
        """Findings for the agent: the existing audit pipeline's, then a fixture's documented ones."""
        import json

        out: list[FindingInput] = []
        mode = self.pipeline_mode
        if mode == "ai" and not DataPolicy.build(provider_external=True, consent=req.get("llm_consent")).allows("source"):
            # The AI auditor reads the source through its own model provider. Without the operator
            # switch and the controller's consent it does not run; the tool-only pipeline does.
            events.emit("audit.pipeline_downgraded", reason="no consent to share source with a model provider")
            mode = "tools"
        if mode in ("tools", "ai"):
            try:
                out += self._pipeline_findings(req, snapshot, mode)
            except Exception as e:  # the pipeline is an input source; its failure does not stop the audit
                log.warning("audit pipeline failed for %s: %s", req["id"], e)
                events.emit("audit.pipeline_failed", error=f"{type(e).__name__}: {e}"[:300])
        fixture = FIXTURES.get(req.get("fixture") or "")
        if fixture and fixture.findings and (ROOT / fixture.findings).is_file():
            covered = {a for f in out for a in f.affected}
            for raw in json.loads((ROOT / fixture.findings).read_text()):
                item = FindingInput.model_validate(raw)
                if not covered & set(item.affected):
                    out.append(item)
        return out

    def _pipeline_findings(self, req: dict, snapshot: RepoSnapshot, mode: str) -> list[FindingInput]:
        """Run the existing audit pipeline on the snapshot, in a directory the public run list
        never scans, and turn what it found into agent inputs."""
        from breachzero.pipeline import AuditConfig, AuditPipeline

        src = self.state_dir / "audit-src" / req["id"]
        src.mkdir(parents=True, exist_ok=True)
        paths = []
        for rel, text in snapshot.files.items():
            p = src / Path(rel).name
            p.write_text(text)
            paths.append(p)
        acc = AuditConfig.load_acceptance(ROOT / "config/acceptance.yaml")
        acc["max_iterations"] = 1
        acc["fuzzing"]["budget_seconds"], acc["mythril"]["timeout_seconds"] = 10, 30
        pipeline = AuditPipeline(AuditConfig(contracts=paths, use_ai=mode == "ai", acceptance=acc,
                                             runs_dir=self.state_dir / "audits"))
        events.emit("audit.pipeline", run=pipeline.run_id, mode=mode)
        try:
            report = pipeline.run()
        finally:
            findings = list(pipeline.eng.findings.values())
            tool_findings = list(pipeline.eng.tool_findings.values())
            # The pipeline keeps its evidence bundle (report, transcripts, tests) in clear on disk.
            # What matters goes into the vault below; the folder does not outlive the import.
            shutil.rmtree(pipeline.run_dir, ignore_errors=True)
        source = f"pipeline:{pipeline.run_id}"
        out = [FindingInput.from_finding(f, source) for f in findings
               if f.status.value in ("confirmed", "suspected")]
        for tf in tool_findings:
            if tf.severity == "High" and tf.triage != "false_positive" and not tf.linked_finding:
                where = [str(x) for x in (tf.detail.get("locations") or [])][:4]
                out.append(FindingInput(id=tf.id, title=f"{tf.tool}: {tf.title}", severity="high", category="other",
                                        affected=where, description=str(tf.detail.get("description") or tf.title)[:1500],
                                        source=source + ":tool"))
        return out

    def _new_finding(self, rid: str, item: FindingInput) -> str:
        fid = new_id("f-")
        doc = {"source": item.source, "source_key": f"{item.source}:{item.id}", "track": None,
               "zk_status": ZkStatus.NOT_STARTED.value, "fix_status": FixStatus.NONE.value, "agent_status": "new",
               "stage": None, "tier": None, "invariant_id": None, "exploit_commitment": None, "in_tree": False,
               "attested": False, "disclosure_approved": False, "disclosed": False, "disclosed_at": None,
               "public": None, "proof_ref": None, "attestations": [], "needs_review": 0, "fix_review": None}
        self.db.put("finding", fid, doc, request_id=rid, status="new",
                    secret={"input": item.model_dump(mode="json"), "state": None, "private": None})
        return fid

    def add_finding(self, user: Session, rid: str, item: FindingInput) -> dict:
        """An operator hands the agent an existing finding. It does not have to be rediscovered."""
        req = self._req(rid)
        self.perms.require(user.address, req, Role.OPERATOR)
        return {"id": self._new_finding(rid, item.model_copy(update={"source": item.source or "operator"}))}

    def run_agent(self, user: Session, rid: str, fid: str, *, wait: bool = False) -> dict:
        req = self._req(rid)
        self.perms.require(user.address, req, Role.OPERATOR)
        if self.db.get("finding", fid) is None or self.db.get("finding", fid)["request_id"] != rid:
            raise MarketError("finding not found", 404)
        job_id, created = self.jobs.submit("agent", f"agent:{fid}", lambda job: self._agent_run(rid, fid),
                                           request_id=rid, meta={"finding": fid}, wait=wait)
        return {"job": job_id, "started": created}

    def _agent_run(self, rid: str, fid: str) -> dict:
        """Run (or resume) the finding agent. Everything it produces is stored encrypted."""
        req, pact = self._req(rid), self._pact(rid)
        if pact is None:
            raise MarketError("the request has no pact")
        secret = self.db.secret("finding", fid)
        item = FindingInput.model_validate(secret["input"])
        resume = secret.get("state") and secret["state"].get("status") != "finished"
        state = AgentState.model_validate(secret["state"]) if resume else \
            AgentState(run_id=new_id("run-"), finding_id=fid)
        private = PrivateBundle.model_validate(secret["private"]) if resume and secret.get("private") else PrivateBundle()
        state.status, state.error = "running", None
        ledger = UsageLedger()
        provider = self.provider(ledger)
        onchain = self._onchain(req)
        ch = self.chain
        claimant = (onchain or {}).get("state", {}).get("claimant") or req.get("claimant") or ZERO_ADDRESS

        def save() -> None:
            self._save_finding(rid, fid, item, state, private)

        ctx = RunContext(
            state=state, private=private, finding=item, pact=pact,
            binding=Binding(onchain_id=int(req["onchain_id"] or 0), chain_id=req["chain_id"], escrow=req["escrow"],
                            claimant=claimant),
            repo=self._snapshot(req), workdir=self.state_dir / "work" / fid, zk=self.zk,
            policy=DataPolicy.build(provider_external=provider.external, consent=req.get("llm_consent")),
            provider=provider, proof_mode=self._proof_mode_for(req), onchain=onchain, allowed_chains=allowed_chains(),
            escrows=ch.dep.escrows if ch else [req["escrow"]],
            onchain_vkey=ch.program_vkey(req["escrow"]) if ch and ch.connected() else None, save=save)
        events.emit("agent.started", finding=fid, provider=provider.name, model=provider.settings.model_for("audit"),
                    data_policy=ctx.policy.describe())
        try:
            FindingAgent(ctx).run()
        finally:
            save()
            # The patch and the regression test are in the vault now; the working copies are not kept.
            shutil.rmtree(ctx.workdir, ignore_errors=True)
        events.emit("agent.finished", finding=fid, status=state.status, zk_status=state.zk_status.value,
                    fix_status=state.remediation.status.value, needs_review=len(state.human_review))
        return {"finding": fid, "status": state.status, "zk_status": state.zk_status.value}

    def _save_finding(self, rid: str, fid: str, item: FindingInput, state: AgentState, private: PrivateBundle) -> None:
        old = self.db.get("finding", fid) or {}
        public = (state.zk or {}).get("public") or {}
        keep = {k: old.get(k) for k in ("in_tree", "attested", "disclosure_approved", "disclosed", "disclosed_at",
                                        "public", "proof_ref", "attestations", "fix_review", "merkle_proof",
                                        "fix_waived", "registry_key")}
        fix = state.remediation.status.value
        if old.get("fix_status") in (FixStatus.CONTROLLER_APPROVED.value, FixStatus.DEPLOYED.value,
                                     FixStatus.VERIFIED_ACROSS_DEPLOYMENTS.value, FixStatus.REJECTED.value):
            fix = old["fix_status"]            # a person's decision is not overwritten by a re-run
        doc = {**keep, "source": item.source, "source_key": f"{item.source}:{item.id}",
               "track": state.track.value if state.track else None, "zk_status": state.zk_status.value,
               "fix_status": fix, "agent_status": state.status, "stage": state.stage,
               "tier": (state.invariant or {}).get("tier"), "invariant_id": (state.invariant or {}).get("id"),
               "exploit_commitment": public.get("exploit_commitment"), "finding_leaf": public.get("finding_leaf"),
               "needs_review": len(state.human_review),
               "new_target_code_hash": state.remediation.new_target_code_hash}
        self.db.put("finding", fid, doc, request_id=rid, status=state.status,
                    secret={"input": item.model_dump(mode="json"), "state": state.model_dump(mode="json"),
                            "private": private.model_dump(mode="json")})

    def _deliver(self, rid: str) -> dict:
        """Build the report and the findings tree and commit them on-chain. Identical procedure
        for a clean audit: same tree size, same commitments, same transaction."""
        req, ch = self._req(rid), self._chain()
        packages, proven, run = [], [], {"request": rid, "findings": [], "prover": self.zk.prover.vkey()}
        docs = self._findings(rid)
        for f in docs:
            secret = self.db.secret("finding", f["id"])
            state = secret.get("state") or {}
            if state.get("report"):
                packages.append(state["report"])
            run["findings"].append({"id": f["id"], "run": state.get("run_id"), "llm": state.get("llm"),
                                    "zk_status": f["zk_status"]})
            if f["zk_status"] in (ZkStatus.PROOF_VERIFIED.value, ZkStatus.MOCK_VERIFIED.value) and f["exploit_commitment"]:
                proven.append(f)
        tree = self.zk.prover.findings_tree([(f["exploit_commitment"], f["invariant_id"]) for f in proven])
        by_commitment = {e["exploitCommitment"].lower(): e for e in tree["findings"]}
        for f in docs:
            entry = by_commitment.get((f.get("exploit_commitment") or "").lower())
            doc = {k: v for k, v in f.items() if k not in ("id", "request_id", "status", "created_at", "updated_at")}
            self.db.put("finding", f["id"], {**doc, "in_tree": entry is not None,
                                             "merkle_proof": entry["proof"] if entry else None},
                        request_id=rid, status=f["status"])
        report = reports.build(req, packages, run_record=run)
        tx = ch.commit_report(req["escrow"], req["onchain_id"], report["commitment"], tree["root"], report["run_hash"])
        self.db.put("report", rid, {"summary_hash": report["summary_hash"], "technical_hash": report["technical_hash"],
                                    "commitment": report["commitment"], "findings_root": tree["root"],
                                    "run_hash": report["run_hash"], "committed_tx": tx["tx"], "revealed": False,
                                    "revealed_tx": None, "summary": None},
                    request_id=rid, status="committed",
                    secret={"summary": report["summary"], "technical": report["technical"], "salt": report["salt"],
                            "tree": tree})
        self.sync(quiet=True)
        return {"tx": tx["tx"], "commitment": report["commitment"], "findings_root": tree["root"]}

    # ================================================================== private views
    def _private(self, user: Session, rid: str) -> dict:
        req = self._req(rid)
        req = self._refresh(req, self._onchain(req))
        if not self.perms.can_view_private(user.address, req):
            raise PermissionDenied("the private report is available to the verified project controller only")
        return req

    def private_findings(self, user: Session, rid: str) -> dict:
        req = self._private(user, rid)
        onchain, now = self._onchain(req), self._now()
        out = []
        for f in self._findings(rid):
            secret = self.db.secret("finding", f["id"]) or {}
            item, state = secret.get("input") or {}, secret.get("state") or {}
            out.append({
                "id": f["id"], "title": item.get("title"), "audit_severity": item.get("severity"),
                "category": item.get("category"), "affected": item.get("affected"), "source": f["source"],
                "track": f["track"], "zk_status": f["zk_status"], "fix_status": f["fix_status"],
                "tier": f["tier"], "tier_name": TIER_NAMES[f["tier"]] if f["tier"] is not None else None,
                "agent_status": f["agent_status"], "stage": f["stage"], "needs_review": f["needs_review"],
                "demonstration": f["zk_status"] == ZkStatus.MOCK_VERIFIED.value,
                "disclosure_approved": f["disclosure_approved"], "disclosed": f["disclosed"], "in_tree": f["in_tree"],
                "requirements": disclosure.requirements(f, req, onchain, now),
                "summary": (state.get("report") or {}).get("summary"),
            })
        out.sort(key=lambda f: (-(f["tier"] if f["tier"] is not None else -1), f["title"] or ""))   # most severe first
        return {"request": rid, "phase": disclosure.private_phase(onchain, self._findings(rid), now).value,
                "findings": out, "jobs": self.jobs.list(rid), "llm_consent": req.get("llm_consent"),
                "audit": req.get("audit")}

    def private_finding(self, user: Session, rid: str, fid: str) -> dict:
        """The full private record of one finding. The witness (salt, encoded calldata) stays in
        the vault even here: the controller sees the plan and the results, not the proof inputs."""
        req = self._private(user, rid)
        f = self.db.get("finding", fid)
        if f is None or f["request_id"] != rid:
            raise MarketError("finding not found", 404)
        secret = self.db.secret("finding", fid) or {}
        private = secret.get("private") or {}
        return {"id": fid, "index": {k: f.get(k) for k in ("track", "zk_status", "fix_status", "tier", "in_tree",
                                                           "disclosure_approved", "disclosed", "fix_review",
                                                           "attested", "attestations", "proof_ref")},
                "input": secret.get("input"), "state": secret.get("state"),
                "scenario_plan": private.get("plan"), "patch": private.get("patch"),
                "regression_test": private.get("regression_test"),
                "requirements": disclosure.requirements(f, req, self._onchain(req), self._now())}

    def private_report(self, user: Session, rid: str) -> dict:
        self._private(user, rid)
        doc = self.db.get("report", rid)
        if doc is None:
            raise MarketError("no report has been delivered yet", 404)
        secret = self.db.secret("report", rid)
        return {"commitment": doc["commitment"], "findings_root": doc["findings_root"], "run_hash": doc["run_hash"],
                "summary_hash": doc["summary_hash"], "technical_hash": doc["technical_hash"],
                "committed_tx": doc["committed_tx"], "revealed": doc["revealed"],
                "summary": secret["summary"], "technical": secret["technical"]}

    # ================================================================== fix lifecycle
    def _finding_for(self, user: Session, rid: str, fid: str, *roles: Role) -> tuple[dict, dict]:
        req = self._req(rid)
        req = self._refresh(req, self._onchain(req))
        self.perms.require(user.address, req, *roles)
        f = self.db.get("finding", fid)
        if f is None or f["request_id"] != rid:
            raise MarketError("finding not found", 404)
        return req, f

    def _patch_finding(self, f: dict, **changes) -> dict:
        doc = {k: v for k, v in {**f, **changes}.items() if k not in ("id", "request_id", "status", "created_at",
                                                                      "updated_at")}
        self.db.put("finding", f["id"], doc, request_id=f["request_id"], status=f["status"])
        return self.db.get("finding", f["id"])

    def review_fix(self, user: Session, rid: str, fid: str, approve: bool, note: str = "") -> dict:
        """The controller's decision on a proposed patch. Nothing is deployed by approving."""
        _req, f = self._finding_for(user, rid, fid, Role.CONTROLLER)
        if f["fix_status"] not in (FixStatus.PROPOSED.value, FixStatus.LOCALLY_TESTED.value):
            raise MarketError(f"there is no fix awaiting review (status: {f['fix_status']})", 409)
        status = FixStatus.CONTROLLER_APPROVED if approve else FixStatus.REJECTED
        f = self._patch_finding(f, fix_status=status.value, fix_review={
            "by": user.address, "at": utcnow(), "approved": approve, "note": note[:1000],
            "tested": f["fix_status"] == FixStatus.LOCALLY_TESTED.value})
        return {"fix_status": f["fix_status"], "fix_review": f["fix_review"]}

    def mark_deployed(self, user: Session, rid: str, fid: str, chain_id: int, address: str, tx: str = "") -> dict:
        """The controller reports that they deployed the fix. BreachZero never deploys it."""
        req, f = self._finding_for(user, rid, fid, Role.CONTROLLER)
        if f["fix_status"] not in (FixStatus.CONTROLLER_APPROVED.value, FixStatus.DEPLOYED.value):
            raise MarketError("approve the fix before reporting it as deployed", 409)
        deployments = [d for d in req.get("deployments") or []
                       if (d["chain_id"], d["address"].lower()) != (chain_id, address.lower())]
        deployments.append({"chain_id": int(chain_id), "address": to_checksum_address(address), "tx": tx,
                            "reported_by": user.address, "at": utcnow()})
        self._save_req({**req, "deployments": deployments})
        f = self._patch_finding(f, fix_status=FixStatus.DEPLOYED.value)
        return {"fix_status": f["fix_status"], "deployments": deployments}

    def verify_deployments(self, user: Session, rid: str, fid: str) -> dict:
        """Compare the bytecode at every registered deployment with the fixed build."""
        req, f = self._finding_for(user, rid, fid, Role.CONTROLLER, Role.OPERATOR)
        expected, ch = f.get("new_target_code_hash"), self._chain()
        if not expected:
            raise MarketError("there is no locally built fix to compare against", 409)
        checks = []
        for d in req.get("deployments") or []:
            if d["chain_id"] != ch.dep.chain_id:
                checks.append({**d, "ok": False, "detail": f"no RPC configured for chain {d['chain_id']}"})
                continue
            got = ch.code_hash(d["address"])
            checks.append({**d, "ok": got == expected.lower(), "code_hash": got,
                           "detail": "bytecode matches the fixed build" if got == expected.lower()
                           else "bytecode differs from the fixed build"})
        ok = bool(checks) and all(c["ok"] for c in checks)
        if ok and f["fix_status"] == FixStatus.DEPLOYED.value:
            f = self._patch_finding(f, fix_status=FixStatus.VERIFIED_ACROSS_DEPLOYMENTS.value)
        return {"fix_status": f["fix_status"], "expected_code_hash": expected, "deployments": checks, "all_match": ok}

    def approve_disclosure(self, user: Session, rid: str, fid: str, approve: bool = True,
                           waive_fix: bool = False) -> dict:
        """The controller approves publishing one finding. `waive_fix` records their decision to
        publish it without a deployed fix (an accepted risk)."""
        _req, f = self._finding_for(user, rid, fid, Role.CONTROLLER)
        changes: dict = {"disclosure_approved": bool(approve)}
        if waive_fix:
            changes["fix_waived"] = {"by": user.address, "at": utcnow()}
        f = self._patch_finding(f, **changes)
        return {"disclosure_approved": f["disclosure_approved"], "fix_waived": f.get("fix_waived")}

    def attest_finding(self, user: Session, rid: str, fid: str, note: str = "") -> dict:
        """An operator vouches for a finding that has no ZK proof. It is published as *attested*."""
        _req, f = self._finding_for(user, rid, fid, Role.OPERATOR)
        if f["track"] == FindingTrack.ZK.value and f["zk_status"] in (ZkStatus.PROOF_VERIFIED.value,
                                                                      ZkStatus.MOCK_VERIFIED.value):
            raise MarketError("this finding is proven through the ZK workflow and needs no attestation", 409)
        f = self._patch_finding(f, attested={"by": user.address, "at": utcnow(), "note": note[:1000]},
                                track=FindingTrack.ATTESTED.value, tier=None, invariant_id=None,
                                exploit_commitment=None, in_tree=False)
        return {"attested": f["attested"]}

    # ================================================================== disclosure
    def _attestations(self) -> attest.AttestationBackend:
        if self._attest_backend is None:
            operator = self.chain.operator() if self.chain and self.chain.connected() else ZERO_ADDRESS
            self._attest_backend = attest.backend_from_env(self.db, operator)
        return self._attest_backend

    def disclosure_status(self, user: Session, rid: str) -> dict:
        req = self._private(user, rid)
        onchain, now = self._onchain(req), self._now()
        findings = self._findings(rid)
        return {"phase": disclosure.private_phase(onchain, findings, now).value, "now": now,
                "disclosure_at": int((onchain or {}).get("state", {}).get("disclosureAt") or 0) or None,
                "findings": [{"id": f["id"], "disclosed": f["disclosed"],
                              "requirements": disclosure.requirements(f, req, onchain, now)} for f in findings],
                "report_revealed": bool((self.db.get("report", rid) or {}).get("revealed"))}

    def disclose(self, user: Session, rid: str) -> dict:
        """Publish every finding whose disclosure requirements are all met, and reveal the report
        summary once every finding is publishable. Each step is checked against the requirements
        here; there is no way to publish around them."""
        req = self._req(rid)
        self.perms.require(user.address, req, Role.OPERATOR, Role.CONTROLLER)
        ch = self._chain()
        onchain, now = self._onchain(req), self._now()
        report_doc = self.db.get("report", rid)
        if onchain is None or report_doc is None:
            raise MarketError("there is no delivered report to disclose", 409)
        published, skipped = [], []
        for f in self._findings(rid):
            if f["disclosed"]:
                continue
            reqs = disclosure.requirements(f, req, onchain, now)
            if not all(r["met"] for r in reqs):
                skipped.append({"id": f["id"], "unmet": [r["name"] for r in reqs if not r["met"]]})
                continue
            secret = self.db.secret("finding", f["id"]) or {}
            package = (secret.get("state") or {}).get("report") or {}
            artifact = (secret.get("private") or {}).get("artifact")
            proof_ref, tx = None, None
            if f["track"] == FindingTrack.ZK.value:
                if artifact["mode"] == "mock" and req.get("escrow_kind") != "mock":
                    skipped.append({"id": f["id"], "unmet": ["a mock artifact cannot be submitted to this escrow"]})
                    continue
                try:
                    tx = ch.submit_finding(req["escrow"], req["onchain_id"], artifact["publicValues"],
                                           artifact["proof"], f["merkle_proof"])
                except ChainError as e:
                    skipped.append({"id": f["id"], "unmet": [str(e)]})
                    continue
                proof_ref = {"artifact": artifact, "merkle_proof": f["merkle_proof"], "tx": tx["tx"],
                             "exploit_commitment": f["exploit_commitment"], "finding_leaf": f.get("finding_leaf")}
            key = attest.finding_key(rid, f["id"], f.get("exploit_commitment"))
            verification = attest.verification_code(f["zk_status"], f["track"] or "attested")
            fields = {"chainId": req["chain_id"], "escrow": req["escrow"], "requestId": req["onchain_id"],
                      "findingKey": key, "tier": f["tier"] or 0, "verification": verification,
                      "reportSummaryHash": report_doc["summary_hash"]}
            try:
                att = self._attestations().attest(
                    data=attest.encode_data(chain_id=req["chain_id"], escrow=req["escrow"], onchain_id=req["onchain_id"],
                                            finding_key=key, tier=f["tier"] or 0, verification=verification,
                                            summary_hash=report_doc["summary_hash"]),
                    recipient=req.get("target") or ZERO_ADDRESS, fields=fields)
                attestations = [*(f.get("attestations") or []), att]
            except Exception as e:  # EAS is an index, not the source of truth: a failure does not block disclosure
                log.warning("attestation failed for %s: %s", f["id"], e)
                attestations = f.get("attestations") or []
            public = dict(package.get("public_summary") or {})
            if f["track"] != FindingTrack.ZK.value:
                # A tier is the pact's value for an invariant a proof showed to be violated. An
                # attested finding has no such proof, so it is published without one, whatever a
                # model suggested along the way.
                public.update(track=FindingTrack.ATTESTED.value, tier=None, tier_name=None, invariant=None,
                              verification_status=ZkStatus.NOT_STARTED.value, demonstration=False,
                              verification_label="Attested by an operator (no ZK proof)")
            self._patch_finding(f, disclosed=True, disclosed_at=utcnow(), public=public,
                                proof_ref=proof_ref, attestations=attestations, registry_key=key)
            published.append({"id": f["id"], "tx": tx["tx"] if tx else None, "key": key})
        reveal = self._reveal(req, report_doc)
        self.sync(quiet=True)
        return {"published": published, "skipped": skipped, "report": reveal}

    def _reveal(self, req: dict, report_doc: dict) -> dict:
        """Open the report commitment once nothing in the summary is still under embargo."""
        if report_doc["revealed"]:
            return {"revealed": True, "tx": report_doc["revealed_tx"]}
        onchain, now = self._onchain(req), self._now()
        if any(not f["disclosed"] for f in self._findings(req["id"])):
            return {"revealed": False, "reason": "some findings are not disclosed yet"}
        if now < int(onchain["state"]["disclosureAt"] or 0) or onchain["phase"] not in ("ACKNOWLEDGED", "DISCLOSED",
                                                                                      "SETTLED"):
            return {"revealed": False, "reason": "the disclosure date has not been reached"}
        ch, secret = self._chain(), self.db.secret("report", req["id"])
        try:
            tx = ch.reveal_report(req["escrow"], req["onchain_id"], report_doc["summary_hash"],
                                  report_doc["technical_hash"], secret["salt"])
        except ChainError as e:
            return {"revealed": False, "reason": str(e)}
        doc = {k: v for k, v in report_doc.items() if k not in ("id", "request_id", "status", "created_at", "updated_at")}
        publish_technical = bool((req.get("disclosure") or {}).get("publish_technical_report"))
        self.db.put("report", req["id"], {**doc, "revealed": True, "revealed_tx": tx["tx"],
                                          "summary": secret["summary"], "salt": secret["salt"],
                                          "technical": secret["technical"] if publish_technical else None},
                    request_id=req["id"], status="revealed")
        # Where the summary can be fetched. Written on-chain by the operator, so it is the
        # operator's configured address: a URL built from the request would let whoever triggers
        # disclosure choose what the escrow points readers to.
        base_url = (os.environ.get("BREACHZERO_PUBLIC_URL") or "").strip().rstrip("/")
        if base_url:
            try:
                ch.publish_report_uri(req["escrow"], req["onchain_id"],
                                      f"{base_url}/api/market/reports/{req['id']}/summary")
            except (ChainError, AttributeError) as e:
                log.info("report URI not published: %s", e)
        return {"revealed": True, "tx": tx["tx"]}

    def _disclosed(self, req: dict, onchain: dict | None) -> dict | None:
        """The public record of a disclosed request. None while under embargo, for every audit."""
        if not disclosure.is_disclosed(onchain) and not (self.db.get("report", req["id"]) or {}).get("revealed"):
            return None
        registry = {f["key"]: f for f in (self.chain.findings_of_request(req["escrow"], req["onchain_id"])
                                          if self.chain and onchain else [])}
        report = self.db.get("report", req["id"]) or {}
        revealed = bool(report.get("revealed"))
        return {
            "findings": [disclosure.public_finding(f, registry.get((f.get("exploit_commitment") or "").lower()))
                         for f in self._findings(req["id"]) if f["disclosed"]],
            "report": {"revealed": revealed, "summary": report.get("summary") if revealed else None,
                       "summary_hash": report.get("summary_hash") if revealed else None,
                       "technical_hash": report.get("technical_hash") if revealed else None,
                       "salt": report.get("salt") if revealed else None,
                       "commitment": report.get("commitment"), "tx": report.get("revealed_tx")},
        }

    def public_report(self, rid: str) -> dict:
        """The revealed report summary with everything needed to check it against the commitment."""
        report = self.db.get("report", rid)
        if report is None or not report.get("revealed"):
            raise MarketError("this report has not been disclosed", 404, "not_disclosed")
        check = reports.verify_reveal(report["summary"], report["technical_hash"], report["salt"], report["commitment"])
        return {"summary": report["summary"], "technical": report.get("technical"),
                "summary_hash": report["summary_hash"], "technical_hash": report["technical_hash"],
                "salt": report["salt"], "commitment": report["commitment"], "verification": check}

    def registry(self, target: str) -> dict:
        """The public registry for a target contract: disclosed findings only."""
        self.sync(quiet=True)
        try:
            target = to_checksum_address(target)
        except ValueError as e:
            raise MarketError("not a contract address") from e
        requests = [r for r in self.db.list("request") if (r.get("target") or "").lower() == target.lower()
                    and r.get("onchain_id") is not None]
        findings, cards = [], []
        for req in requests:
            onchain = self._onchain(req)
            cards.append({"id": req["id"], "title": req["title"], "onchain_id": req["onchain_id"], "commit": req.get("commit"),
                          "repo": req["repo"], "escrow": req["escrow"], "demonstration": req.get("escrow_kind") == "mock",
                          "phase": disclosure.public_phase(onchain).value,
                          "phase_label": disclosure.PHASE_LABELS[disclosure.public_phase(onchain)]})
            disclosed = self._disclosed(req, onchain)
            for f in (disclosed or {}).get("findings", []):
                findings.append({**f, "request": req["id"], "commit": req.get("commit")})
        return {"target": target, "requests": cards, "findings": findings}

    def verify_disclosed(self, rid: str, fid: str) -> dict:
        """Independent verification of a published finding: anyone may ask, nothing private is used."""
        req, f = self._req(rid), self.db.get("finding", fid)
        if f is None or f["request_id"] != rid or not f["disclosed"]:
            raise MarketError("this finding is not disclosed", 404, "not_disclosed")
        ref = f.get("proof_ref")
        if not ref:
            return {"verified": False, "track": "attested", "attestations": f.get("attestations") or [],
                    "note": "This finding was attested by an operator. It has no ZK proof to verify."}
        if not self._public_checks.acquire(timeout=10):
            raise MarketError("the verifier is busy; try again in a moment", 429, "busy")
        try:
            out = self.zk.verify_published(ref["artifact"], expected={
                "request_id": req["onchain_id"], "escrow": req["escrow"], "chain_id": req["chain_id"]})
        except ZkError as e:
            raise MarketError(f"the prover is not available ({e.code})", 503) from e
        finally:
            self._public_checks.release()
        out["merkle"] = None
        report = self.db.get("report", rid) or {}
        if ref.get("merkle_proof") and report.get("findings_root"):
            from breachzero.marketplace import prooftypes as P

            out["merkle"] = P.merkle_root(ref["finding_leaf"], ref["merkle_proof"]) == report["findings_root"].lower()
        if self.chain is not None and self.chain.connected():
            ok, detail = self.chain.verify_proof_onchain(req["escrow"], ref["artifact"]["publicValues"],
                                                         ref["artifact"]["proof"])
            out["onchain_verifier"] = {"accepted": ok, "detail": detail}
        out["artifact"] = ref["artifact"]
        return out

    def verify_artifact(self, artifact: dict) -> dict:
        """Verify an artifact a visitor uploads. Each check starts a prover process, so only a
        couple run at once."""
        if not self._public_checks.acquire(timeout=10):
            raise MarketError("the verifier is busy; try again in a moment", 429, "busy")
        try:
            return self.zk.verify_published(artifact)
        except ZkError as e:
            raise MarketError(f"the prover is not available ({e.code})", 503) from e
        except (KeyError, TypeError, ValueError) as e:
            raise MarketError(f"not a proof artifact ({type(e).__name__})") from e
        finally:
            self._public_checks.release()

    # ================================================================== settlement
    def _settlement(self, req: dict, onchain: dict | None) -> dict | None:
        """Rewards and refunds as the escrow reports them."""
        if onchain is None or onchain["phase"] not in ("DISCLOSED", "SETTLED", "FAILED"):
            return None
        s = onchain["state"]
        return {"phase": onchain["phase"], "collected": str(s["collected"]), "base_fee": str(s["baseFee"]),
                "base_fee_paid": bool(s["baseFeePaid"]), "reward_budget": str(s["rewardBudget"]),
                "leftover": str(s["leftover"]), "paid_out": str(s["paidOut"]),
                "pending_findings": int(s["pendingFindings"]),
                "findings": self.chain.findings_of_request(req["escrow"], req["onchain_id"])}

    def finalize(self, rid: str) -> dict:
        """Finalize every finding whose challenge window is over. Anyone may trigger this."""
        req, ch = self._req(rid), self._chain()
        now, done, waiting = ch.block_time(), [], []
        for f in ch.findings_of_request(req["escrow"], req["onchain_id"]):
            if f["status"] != "pending":
                continue
            if now <= f["challenge_end"]:
                waiting.append({"key": f["key"], "challenge_end": f["challenge_end"]})
                continue
            done.append({"key": f["key"], **ch.finalize_finding(req["escrow"], req["onchain_id"], f["key"])})
        return {"finalized": done, "waiting": waiting}

    def settle(self, user: Session, rid: str) -> dict:
        req = self._req(rid)
        self.perms.require(user.address, req, Role.OPERATOR)
        try:
            tx = self._chain().settle(req["escrow"], req["onchain_id"])
        except ChainError as e:
            raise MarketError(str(e), 409) from e
        self.sync(quiet=True)
        return {"tx": tx["tx"], "settlement": self._settlement(req, self._onchain(req))}

    def withdraw_rewards(self, rid: str) -> dict:
        """Trigger the payout of every finalized, unpaid reward. The money goes to the claimant
        committed in each proof, whoever calls this."""
        req, ch = self._req(rid), self._chain()
        paid = []
        for f in ch.findings_of_request(req["escrow"], req["onchain_id"]):
            if f["status"] == "finalized" and not f["paid"]:
                try:
                    paid.append({"key": f["key"], **ch.withdraw_reward(req["escrow"], req["onchain_id"], f["key"])})
                except ChainError as e:
                    raise MarketError(str(e), 409) from e
        # The base fee is a pull payment too: anyone may release it to the treasury once the
        # report is acknowledged. It is part of "pay out what the escrow owes".
        base_fee = None
        onchain = self._onchain(req)
        if onchain and not onchain["state"]["baseFeePaid"] and onchain["phase"] in ("ACKNOWLEDGED", "DISCLOSED", "SETTLED"):
            try:
                base_fee = ch.release_base_fee(req["escrow"], req["onchain_id"])
            except ChainError as e:
                base_fee = {"error": str(e)}
        self.sync(quiet=True)
        return {"paid": paid, "base_fee": base_fee, "settlement": self._settlement(req, self._onchain(req))}

    # ================================================================== jobs and development helpers
    def job_view(self, user: Session, job_id: str) -> dict:
        job = self.jobs.get(job_id)
        if job is None:
            raise MarketError("job not found", 404)
        self._private(user, job["request_id"])
        return job

    def time_travel(self, user: Session, seconds: int) -> dict:
        """Move the local development chain's clock forward (embargo and challenge windows)."""
        if Role.OPERATOR not in self.perms.global_roles(user.address):
            raise PermissionDenied("only an operator can move the local clock")
        try:
            now = self._chain().time_travel(int(seconds))
        except ChainError as e:
            raise MarketError(str(e), 409) from e
        return {"block_time": now}

    def start_watcher(self, interval: float = 3.0) -> threading.Event:
        """Poll the escrow's events in the background. Returns an event that stops the thread."""
        stop = threading.Event()

        def loop():
            while not stop.wait(interval):
                self.sync(quiet=True)

        threading.Thread(target=loop, name="market-watcher", daemon=True).start()
        return stop


def jsonable_view(obj: Any) -> Any:
    return jsonable(obj)
