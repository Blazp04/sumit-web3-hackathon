"""Phased disclosure: what the public may see, and when.

    FUNDING -> FUNDED -> AUDIT_IN_PROGRESS -> REPORT_COMMITTED -> ACKNOWLEDGED
            -> REMEDIATION -> DISCLOSURE_READY -> DISCLOSED -> SETTLED        (or FAILED)

A public statement such as "this contract has a critical bug" is itself a risk while the
contract is unpatched. So until disclosure the public view of a request is *constant-shape*: the
same fields, in the same form, whether the audit found nothing or ten issues. It carries the
neutral phase and the on-chain commitments (report commitment, findings root of a tree that is
always padded to the same size, run hash) and nothing derived from the findings: no counts, no
titles, no severities, no "remediation in progress" hint.

That is why two phases exist only in the private view. REMEDIATION and DISCLOSURE_READY describe
what is happening to findings; to the public both look like ACKNOWLEDGED until disclosure opens.

A finding becomes public only when `requirements` are all met. They are checked here, in one
place, and the publishing code calls nothing else to decide.
"""

from __future__ import annotations

from breachzero.marketplace.models import (TIER_NAMES, ChainPhase, DisclosurePhase, FindingTrack, FixStatus,
                                           ZkStatus)

# Phases the public is allowed to distinguish. Private-only phases collapse onto ACKNOWLEDGED.
_PUBLIC_COLLAPSE = {DisclosurePhase.REMEDIATION: DisclosurePhase.ACKNOWLEDGED,
                    DisclosurePhase.DISCLOSURE_READY: DisclosurePhase.ACKNOWLEDGED}
_FROM_CHAIN = {
    ChainPhase.OPEN: DisclosurePhase.FUNDING, ChainPhase.FUNDED: DisclosurePhase.FUNDED,
    ChainPhase.AUDITING: DisclosurePhase.AUDIT_IN_PROGRESS, ChainPhase.DELIVERED: DisclosurePhase.REPORT_COMMITTED,
    ChainPhase.ACKNOWLEDGED: DisclosurePhase.ACKNOWLEDGED, ChainPhase.DISCLOSED: DisclosurePhase.DISCLOSED,
    ChainPhase.SETTLED: DisclosurePhase.SETTLED, ChainPhase.FAILED: DisclosurePhase.FAILED,
}
PUBLISHABLE_ZK = {ZkStatus.PROOF_VERIFIED, ZkStatus.MOCK_VERIFIED}
FIX_DONE = {FixStatus.DEPLOYED, FixStatus.VERIFIED_ACROSS_DEPLOYMENTS}
PHASE_LABELS = {
    DisclosurePhase.FUNDING: "Collecting funds", DisclosurePhase.FUNDED: "Funded, audit not started",
    DisclosurePhase.AUDIT_IN_PROGRESS: "Audit in progress", DisclosurePhase.REPORT_COMMITTED: "Report delivered",
    DisclosurePhase.ACKNOWLEDGED: "Report acknowledged, under embargo", DisclosurePhase.REMEDIATION: "Remediation",
    DisclosurePhase.DISCLOSURE_READY: "Ready for disclosure", DisclosurePhase.DISCLOSED: "Disclosed",
    DisclosurePhase.SETTLED: "Settled", DisclosurePhase.FAILED: "Failed, refunds available",
}


def private_phase(onchain: dict | None, findings: list[dict], now: int) -> DisclosurePhase:
    """The phase as the controller and operators see it."""
    if onchain is None:
        return DisclosurePhase.FUNDING
    phase = _FROM_CHAIN[ChainPhase[onchain["phase"]]]
    if phase != DisclosurePhase.ACKNOWLEDGED:
        return phase
    open_fix = any(f.get("fix_status") not in (FixStatus.NONE.value, *[s.value for s in FIX_DONE])
                   and not f.get("disclosed") for f in findings)
    if now >= int(onchain["state"]["disclosureAt"] or 0) and not open_fix:
        return DisclosurePhase.DISCLOSURE_READY
    return DisclosurePhase.REMEDIATION if findings else DisclosurePhase.ACKNOWLEDGED


def public_phase(onchain: dict | None) -> DisclosurePhase:
    """The phase anyone may see: a function of the chain alone, never of the findings."""
    if onchain is None:
        return DisclosurePhase.FUNDING
    phase = _FROM_CHAIN[ChainPhase[onchain["phase"]]]
    return _PUBLIC_COLLAPSE.get(phase, phase)


def is_disclosed(onchain: dict | None) -> bool:
    return onchain is not None and ChainPhase[onchain["phase"]] in (ChainPhase.DISCLOSED, ChainPhase.SETTLED)


def timeline(onchain: dict | None, events: list[dict]) -> list[dict]:
    """Public timeline built from escrow events only."""
    steps = [("RequestCreated", "Request opened"), ("ControllerVerified", "Project controller verified"),
             ("PactRegistered", "Audit scope registered"), ("Funded", "Funding goal reached"),
             ("AuditStarted", "Audit started"), ("ReportCommitted", "Report delivered (commitments only)"),
             ("Acknowledged", "Report acknowledged by the controller"), ("DisclosureOpened", "Disclosure opened"),
             ("ReportRevealed", "Report summary revealed"), ("Settled", "Settled"), ("RequestFailed", "Request failed")]
    seen = {e["name"]: e for e in events}
    out = [{"event": name, "label": label, "done": name in seen,
            "at": seen[name]["block_time"] if name in seen else None,
            "tx": seen[name]["tx"] if name in seen else None} for name, label in steps
           if name not in ("RequestFailed",) or name in seen]
    if onchain is not None:
        s, t = onchain["state"], onchain["terms"]
        out.append({"event": "deadlines", "label": "Deadlines", "done": False, "at": None, "tx": None,
                    "funding_deadline": int(t["fundingDeadline"]), "ack_deadline": int(s["ackDeadline"]) or None,
                    "disclosure_at": int(s["disclosureAt"]) or None, "lock_deadline": int(t["lockDeadline"])})
    return out


def commitments(onchain: dict | None) -> dict:
    """The constant-shape public artifact of a delivery. Identical in form for a clean audit."""
    zero = "0x" + "00" * 32
    s = (onchain or {}).get("state") or {}
    delivered = bool(s) and int(str(s.get("reportCommitment") or zero), 16) != 0
    return {"delivered": delivered,
            "report_commitment": s.get("reportCommitment") if delivered else None,
            "findings_root": s.get("findingsRoot") if delivered else None,
            "run_hash": s.get("runHash") if delivered else None,
            "findings_tree_size": 32 if delivered else None,
            "report_revealed": bool(s.get("reportRevealed"))}


def requirements(finding: dict, request: dict, onchain: dict | None, now: int) -> list[dict]:
    """Everything that must hold before one finding may be published. All of it, for every finding."""
    out: list[dict] = []

    def need(name: str, met: bool, detail: str) -> None:
        out.append({"name": name, "met": bool(met), "detail": detail})

    state = (onchain or {}).get("state") or {}
    phase = ChainPhase[onchain["phase"]] if onchain else ChainPhase.NONE
    disclosure_at = int(state.get("disclosureAt") or 0)
    need("report_acknowledged", phase in (ChainPhase.ACKNOWLEDGED, ChainPhase.DISCLOSED, ChainPhase.SETTLED),
         "the controller acknowledged the private report (or the acknowledgement window lapsed)")
    need("embargo_elapsed", bool(disclosure_at) and now >= disclosure_at,
         f"the on-chain disclosure date ({disclosure_at or 'not set'}) has passed")
    track = finding.get("track") or FindingTrack.ATTESTED.value
    if track == FindingTrack.ZK.value:
        zk = ZkStatus(finding.get("zk_status") or ZkStatus.NOT_STARTED.value)
        need("verified", zk in PUBLISHABLE_ZK, f"verification status is {zk.value}")
        need("in_committed_tree", bool(finding.get("in_tree")), "the finding is a leaf of the committed findings tree")
    else:
        need("attested", bool(finding.get("attested")), "an operator attested this finding")
    fix = FixStatus(finding.get("fix_status") or FixStatus.NONE.value)
    target_deployed = bool(request.get("target")) and int(str(request.get("target") or "0x0"), 16) != 0
    lock_passed = onchain is not None and now >= int(onchain["terms"]["lockDeadline"])
    policy = (request.get("disclosure") or {}).get("require_fix_before_disclosure", True)
    if target_deployed and policy:
        # A controller may decide not to fix something (an accepted design trade-off). That is
        # their recorded decision, per finding; it is never assumed.
        need("fix_deployed", fix in FIX_DONE or lock_passed or bool(finding.get("fix_waived")),
             "the fix is deployed on the audited target, or the controller recorded that this finding will "
             "not be fixed (or the request's lock deadline has passed)")
    need("controller_approved", bool(finding.get("disclosure_approved")) or lock_passed,
         "the project controller approved disclosure of this finding (or the lock deadline has passed)")
    return out


def can_disclose(finding: dict, request: dict, onchain: dict | None, now: int) -> bool:
    return all(r["met"] for r in requirements(finding, request, onchain, now))


def public_finding(finding: dict, onchain_entry: dict | None) -> dict:
    """What the registry shows for a disclosed finding. Built from the approved public summary
    and the chain; never from the private package."""
    pub = finding.get("public") or {}
    zk = finding.get("zk_status")
    return {
        "id": finding["id"], "title": pub.get("title"), "category": pub.get("category"),
        "affected": pub.get("affected") or [], "track": finding.get("track"),
        "tier": pub.get("tier"), "tier_name": TIER_NAMES[pub["tier"]] if pub.get("tier") is not None else None,
        "invariant": pub.get("invariant"),
        "verification_status": zk, "verification_label": pub.get("verification_label"),
        # A mock artifact is a demonstration and is labelled as one wherever it appears.
        "demonstration": zk == ZkStatus.MOCK_VERIFIED.value,
        "cryptographic": zk == ZkStatus.PROOF_VERIFIED.value,
        "fix_status": finding.get("fix_status"),
        "proof": finding.get("proof_ref"), "attestations": finding.get("attestations") or [],
        "onchain": onchain_entry, "disclosed_at": finding.get("disclosed_at"),
    }
