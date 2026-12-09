"""Audit reports: two parts, one commitment, encrypted at rest.

A delivered report has a *summary* (what may become public at disclosure: findings by title,
tier and verification status) and a *technical* part (root causes, reproduction steps, patches:
for the project controller only). At delivery nothing but a commitment goes on-chain:

    reportCommitment = keccak256(abi.encode(summaryHash, technicalHash, salt))

which lets the summary be revealed later without the technical part, and lets anyone check a
revealed summary against the commitment. A clean audit produces the same shape with an empty
findings list, so the public delivery is indistinguishable.

Both parts are stored only through the vault. Hashes are taken over a canonical JSON encoding.
"""

from __future__ import annotations

import json
import secrets

from breachzero.marketplace import prooftypes as P
from breachzero.marketplace.models import TIER_NAMES
from breachzero.models import utcnow

LIMITATIONS = [
    "An audit shows the presence of the issues it found, not the absence of others.",
    "Findings proven through the ZK workflow are proven against the registered setup and invariants only.",
    "A mock proof artifact is a demonstration for local integration and is not a cryptographic proof.",
    "A fix marked as locally tested was tested in an isolated working copy, not on a deployed contract.",
]


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def content_hash(obj) -> str:
    return P.keccak_hex(canonical(obj))


def build(request: dict, packages: list[dict], *, run_record: dict) -> dict:
    """Assemble summary, technical part, hashes, salt and commitment for a request's findings.
    `packages` are the agent's finding packages (see `aiagent.report.build_package`)."""
    by_tier = {name: 0 for name in TIER_NAMES}
    public_findings = []
    for p in packages:
        pub = p["public_summary"]
        if pub.get("tier_name"):
            by_tier[pub["tier_name"]] += 1
        public_findings.append({"id": p["finding"]["id"], **pub})
    summary = {
        "schema": "breachzero.report.summary/1",
        "request": request["id"], "onchain_id": request.get("onchain_id"), "escrow": request.get("escrow"),
        "chain_id": request.get("chain_id"), "repository": request.get("repo"), "commit": request.get("commit"),
        "target": request.get("target"), "generated_at": utcnow(),
        "findings_total": len(packages), "findings_by_tier": by_tier,
        "findings_attested": sum(1 for p in packages if p["public_summary"]["track"] != "zk"),
        "findings": public_findings, "limitations": LIMITATIONS,
    }
    technical = {
        "schema": "breachzero.report.technical/1", "request": request["id"], "generated_at": summary["generated_at"],
        "findings": [{k: p.get(k) for k in ("finding", "analysis", "mapping", "invariant", "tier_name", "verification",
                                            "remediation", "human_review", "summary")} for p in packages],
        "run": run_record,
    }
    # Everything in a clean audit's run record is public knowledge (request id, prover build), so
    # an unsalted hash of it could be recomputed by anyone and compared with the on-chain runHash:
    # a mismatch would say "this audit had findings". The nonce makes the hash hiding; it is kept
    # in the technical report, so the hash can still be opened.
    run_record = {**run_record, "nonce": secrets.token_hex(32)}
    technical["run"] = run_record
    salt = "0x" + secrets.token_bytes(32).hex()
    summary_hash, technical_hash = content_hash(summary), content_hash(technical)
    return {"summary": summary, "technical": technical, "summary_hash": summary_hash, "technical_hash": technical_hash,
            "salt": salt, "commitment": P.report_commitment(summary_hash, technical_hash, salt),
            "run_hash": content_hash(run_record)}


def verify_reveal(summary: dict, technical_hash: str, salt: str, commitment: str) -> dict:
    """Check a revealed summary against the on-chain commitment (anyone can do this)."""
    summary_hash = content_hash(summary)
    ok = P.report_commitment(summary_hash, technical_hash, salt) == commitment.lower()
    return {"summary_hash": summary_hash, "matches_commitment": ok}
