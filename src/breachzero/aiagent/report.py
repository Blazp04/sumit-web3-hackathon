"""The structured finding package the agent hands to the project controller.

Everything in it is copied from what the workflow established: the tier comes from the pact, the
verification status from the prover's results. The one model-written part is the summary
paragraph, and its wording about verification is checked against the status before it is kept.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from breachzero.marketplace.models import TIER_NAMES, FindingTrack, FixStatus, ZkStatus

if TYPE_CHECKING:
    from breachzero.aiagent.tools import RunContext

VERIFICATION_LABELS = {
    ZkStatus.PROOF_VERIFIED: "Groth16 proof verified",
    ZkStatus.MOCK_VERIFIED: "Demonstration only: mock artifact, not a cryptographic proof",
    ZkStatus.PROOF_GENERATED: "Proof generated, not verified yet",
    ZkStatus.PROOF_FAILED: "Proof verification failed",
    ZkStatus.PROVING: "Proof generation in progress",
    ZkStatus.EXECUTION_PASSED: "Scenario executed locally, no proof generated",
    ZkStatus.EXECUTION_REJECTED: "Scenario did not demonstrate the invariant violation",
    ZkStatus.SCENARIO_PREPARED: "Scenario prepared, not executed",
    ZkStatus.REQUIRES_HUMAN_REVIEW: "Needs human review",
    ZkStatus.NOT_STARTED: "Not verified through the ZK workflow",
}
FIX_LABELS = {
    FixStatus.NONE: "No fix proposed", FixStatus.PROPOSED: "Fix proposed, not fully tested",
    FixStatus.LOCALLY_TESTED: "Fix tested locally", FixStatus.CONTROLLER_APPROVED: "Fix approved by the controller",
    FixStatus.DEPLOYED: "Fix reported as deployed",
    FixStatus.VERIFIED_ACROSS_DEPLOYMENTS: "Fix verified on every registered deployment",
    FixStatus.REJECTED: "Fix rejected by the controller",
}


def verification_label(status: ZkStatus | str) -> str:
    return VERIFICATION_LABELS[ZkStatus(status)]


def build_package(ctx: "RunContext") -> dict:
    s, f = ctx.state, ctx.finding
    zk = s.zk or {}
    verification = {
        "status": s.zk_status.value, "label": verification_label(s.zk_status),
        "mode": zk.get("mode"), "cryptographic": bool(zk.get("cryptographic")),
        "demonstration": bool(zk.get("demonstration")), "note": zk.get("note", ""),
        "invariant_before": zk.get("invariant_before"), "invariant_after": zk.get("invariant_after"),
        "checks": zk.get("checks") or [],
        "public": {k: (zk.get("public") or {}).get(k) for k in
                   ("exploit_commitment", "finding_leaf", "invariant_id", "setup_hash", "invariants_hash",
                    "target_code_hash", "program_vkey", "proof_system")},
    }
    tier = s.invariant["tier"] if s.invariant else None
    return {
        "finding": {"id": f.id, "title": f.title, "audit_severity": f.severity, "category": f.category,
                    "affected": f.affected, "source": f.source},
        "analysis": s.analysis.model_dump() if s.analysis else None,
        "mapping": s.mapping.model_dump(mode="json") if s.mapping else None,
        "track": s.track.value if s.track else None,
        "invariant": s.invariant,
        "tier": tier, "tier_name": TIER_NAMES[tier] if tier is not None else None,
        "verification": verification,
        "remediation": s.remediation.model_dump(mode="json"),
        "fix_label": FIX_LABELS[s.remediation.status],
        "human_review": list(s.human_review),
        "data_policy": s.data_policy,
        # What may be shown publicly once the disclosure policy allows it. No reproduction detail.
        "public_summary": {
            "title": f.title, "category": f.category, "affected": f.affected,
            "track": s.track.value if s.track else FindingTrack.ATTESTED.value,
            "tier": tier, "tier_name": TIER_NAMES[tier] if tier is not None else None,
            "invariant": (s.invariant or {}).get("name"),
            "verification_status": s.zk_status.value, "verification_label": verification_label(s.zk_status),
            "demonstration": bool(zk.get("demonstration")), "fix_status": s.remediation.status.value,
        },
    }


def template_summary(package: dict) -> str:
    """The summary used when no model writes one (or its text fails the wording check)."""
    f, v, r = package["finding"], package["verification"], package["remediation"]
    parts = [f"{f['title']} ({f['category']}) affects {', '.join(f['affected']) or 'the audited contract'}."]
    if package["invariant"]:
        parts.append(f"It maps to the registered invariant {package['invariant']['name']} "
                     f"(tier: {package['tier_name']}).")
    else:
        parts.append("No registered invariant expresses it, so it follows the attested path.")
    parts.append(f"Verification: {v['label']}.")
    parts.append(f"Remediation: {package['fix_label'].lower()}." + (
        f" Open points: {'; '.join(r['problems'][:3])}." if r["problems"] else ""))
    if package["human_review"]:
        parts.append("Needs human review: " + "; ".join(package["human_review"][:3]) + ".")
    return " ".join(parts)


_PROOF_WORDS = ("proof", "proven", "proves", "zero-knowledge", "zero knowledge", "zk-", "groth16", "cryptograph",
                "snark")
_OVERCLAIMS = ("is secure", "is now secure", "fully secure", "are secure", "no vulnerabilities remain",
               "no other vulnerabilities", "guaranteed", "universally", "cannot be exploited", "is safe to")


def summary_is_honest(text: str, status: ZkStatus) -> bool:
    """A model-written summary may not claim more than the verification status supports. The rule is
    deliberately blunt: unless a real proof was verified, the summary may only mention proofs at all
    when it also says, in so many words, that this was a demonstration or that there is no proof.
    The authoritative status line is added by the workflow either way."""
    t = text.lower()
    if any(p in t for p in _OVERCLAIMS):
        return False
    if status == ZkStatus.PROOF_VERIFIED:
        return True
    mentions_proof = any(w in t for w in _PROOF_WORDS)
    if status == ZkStatus.MOCK_VERIFIED:
        disclaims = any(p in t for p in ("demonstration", "mock", "not a cryptographic", "not cryptographic"))
        overstates = any(p in t for p in ("groth16 proof verified", "verified groth16", "cryptographically proven",
                                          "zero-knowledge proof confirms", "zk proof confirms", "proof confirms"))
        return disclaims and not overstates
    if not mentions_proof:
        return True
    return any(p in t for p in ("no proof", "not proven", "without a proof", "unproven", "not verified",
                                "could not be verified", "no zero-knowledge"))
