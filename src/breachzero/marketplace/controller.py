"""Project controller verification.

Anyone can open a funding request for a public repository. The private report, however, goes
only to someone who has shown they control the project. This module collects that evidence and
keeps it.

MVP policy (`decide`): a controller is verified when

    repository evidence   the repository's default branch contains `.breachzero.json` naming this
                          request, the challenge nonce and the controller's address. (Not the audited
                          commit: the nonce is issued after that commit exists, so the file can only
                          be added later. What it shows is write access to the repository now.)
      AND
    a signature           the same address signed the challenge (EIP-191 `personal_sign`,
                          EIP-712 typed data, or EIP-1271 for a contract wallet)

or when an operator attests the controller after a manual check (the only route for a repository
that cannot carry a file, such as the built-in demonstration fixture). An operator attestation
still needs the controller's signature. Sourcify verification of the target contract is recorded
as supporting evidence but never suffices alone.

Every attempt is stored with its method, outcome and evidence. Only after `decide` passes does
the operator send `setController` on-chain, and only that on-chain value grants access.
"""

from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path

import httpx
from eth_account import Account
from eth_account.messages import encode_defunct, encode_typed_data
from eth_utils import keccak, to_checksum_address

from breachzero.aiagent.sources import SourceError, _repo_roots
from breachzero.marketplace.chain import ChainService
from breachzero.marketplace.db import MarketStore, new_id
from breachzero.models import utcnow

CONFIG_FILE = ".breachzero.json"
SIGNATURE_METHODS = {"signed_message", "eip712", "eip1271"}
METHODS = ["repo_file", "signed_message", "eip712", "eip1271", "sourcify", "operator_attested"]
_GITHUB = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")


class VerificationError(ValueError):
    pass


def challenge_message(request: dict, address: str, nonce: str) -> str:
    return ("BreachZero controller verification\n"
            f"Request: {request['id']}\n"
            f"Repository: {request['repo']}@{request.get('commit') or 'unpinned'}\n"
            f"Controller: {to_checksum_address(address)}\n"
            f"Nonce: {nonce}")


def challenge_typed_data(request: dict, address: str, nonce: str) -> dict:
    return {
        "types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                                   {"name": "chainId", "type": "uint256"}],
                  "ControllerClaim": [{"name": "request", "type": "string"}, {"name": "repository", "type": "string"},
                                      {"name": "controller", "type": "address"}, {"name": "nonce", "type": "string"}]},
        "primaryType": "ControllerClaim",
        "domain": {"name": "BreachZero Controller Verification", "version": "1", "chainId": int(request["chain_id"])},
        "message": {"request": request["id"], "repository": f"{request['repo']}@{request.get('commit') or 'unpinned'}",
                    "controller": to_checksum_address(address), "nonce": nonce},
    }


def expected_file(request: dict, address: str, nonce: str) -> dict:
    return {"breachzero": {"request": request["id"], "nonce": nonce, "controller": to_checksum_address(address)}}


def decide(methods: list[dict]) -> bool:
    ok = {m["method"] for m in methods if m["ok"]}
    return bool(ok & SIGNATURE_METHODS) and bool(ok & {"repo_file", "operator_attested"})


class ControllerService:
    def __init__(self, db: MarketStore, chain: ChainService | None, http: httpx.Client | None = None):
        self.db, self.chain = db, chain
        self._http = http

    # ------------------------------------------------------------------ challenge
    def record(self, request: dict, address: str) -> dict | None:
        return next((v for v in self.db.list("verification", request_id=request["id"])
                     if v["address"].lower() == address.lower()), None)

    def challenge(self, request: dict, address: str) -> dict:
        """Issue (or return) the challenge for this address. The nonce ties file and signature to
        this request, so evidence from another request cannot be replayed."""
        rec = self.record(request, address)
        if rec is None:
            rec = {"id": new_id("v-"), "address": to_checksum_address(address), "nonce": secrets.token_hex(16),
                   "methods": [], "onchain_tx": None, "verified_at": None}
            self.db.put("verification", rec["id"], rec, request_id=request["id"], status="pending")
            rec = self.db.get("verification", rec["id"])
        return self.view(request, rec)

    def view(self, request: dict, rec: dict) -> dict:
        return {"id": rec["id"], "address": rec["address"], "status": rec["status"], "nonce": rec["nonce"],
                "methods": rec["methods"], "verified_at": rec.get("verified_at"), "onchain_tx": rec.get("onchain_tx"),
                "config_file": CONFIG_FILE, "config_content": expected_file(request, rec["address"], rec["nonce"]),
                "message": challenge_message(request, rec["address"], rec["nonce"]),
                "typed_data": challenge_typed_data(request, rec["address"], rec["nonce"]),
                "policy": "repository file (or operator attestation) and a signature from the controller",
                "available_methods": METHODS}

    # ------------------------------------------------------------------ evidence
    def _signed_message(self, request: dict, rec: dict, signature: str) -> tuple[bool, str, dict]:
        message = challenge_message(request, rec["address"], rec["nonce"])
        try:
            signer = Account.recover_message(encode_defunct(text=message), signature=signature)
        except Exception as e:
            return False, f"not a valid signature: {type(e).__name__}", {}
        ok = signer.lower() == rec["address"].lower()
        return ok, "signed by the controller" if ok else f"signed by {signer}, not by the controller", \
            {"message": message, "signature": signature, "signer": signer}

    def _eip712(self, request: dict, rec: dict, signature: str) -> tuple[bool, str, dict]:
        typed = challenge_typed_data(request, rec["address"], rec["nonce"])
        try:
            signer = Account.recover_message(encode_typed_data(full_message=typed), signature=signature)
        except Exception as e:
            return False, f"not a valid EIP-712 signature: {type(e).__name__}", {}
        ok = signer.lower() == rec["address"].lower()
        return ok, "typed data signed by the controller" if ok else f"signed by {signer}", \
            {"typed_data": typed, "signature": signature, "signer": signer}

    def _eip1271(self, request: dict, rec: dict, signature: str) -> tuple[bool, str, dict]:
        if self.chain is None or not self.chain.connected():
            return False, "no chain connection to query the contract wallet", {}
        message = challenge_message(request, rec["address"], rec["nonce"])
        signable = encode_defunct(text=message)
        digest = keccak(b"\x19" + signable.version + signable.header + signable.body)
        try:
            ok = self.chain.is_valid_signature(rec["address"], digest, bytes.fromhex(signature.removeprefix("0x")))
        except ValueError:
            return False, "the signature is not hex", {}
        return ok, "accepted by the contract wallet (EIP-1271)" if ok else "the contract wallet rejected it", \
            {"message": message, "signature": signature, "digest": "0x" + digest.hex()}

    def _read_config(self, request: dict) -> tuple[str | None, str]:
        """The repository's `.breachzero.json` at the audited commit, and where it was read from."""
        repo = str(request["repo"])
        m = _GITHUB.match(repo)
        if m:
            if (os.environ.get("BREACHZERO_ALLOW_GIT") or "").lower() not in {"1", "true", "yes"}:
                raise VerificationError("reading repositories over the network is disabled (BREACHZERO_ALLOW_GIT)")
            # Owner and repository come from the anchored pattern above; the ref is the constant HEAD.
            # Nothing a requester typed (a commit, a branch) is spliced into this URL.
            url = f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/HEAD/{CONFIG_FILE}"
            client = self._http or httpx.Client(timeout=15, follow_redirects=False)
            res = client.get(url)
            return (res.text if res.status_code == 200 else None), url
        if repo.startswith("fixture:"):
            raise VerificationError("a built-in fixture has no repository to place a file in; an operator must "
                                    "attest the controller")
        base = Path(repo).resolve()
        if not base.is_dir() or not any(base.is_relative_to(r) for r in _repo_roots()):
            raise VerificationError("the repository is not readable from this backend")
        path = base / CONFIG_FILE
        if path.is_symlink() or (path.exists() and not path.resolve().is_relative_to(base)):
            raise VerificationError(f"{CONFIG_FILE} must be a regular file inside the repository")
        return (path.read_text() if path.is_file() else None), str(path)

    def _repo_file(self, request: dict, rec: dict) -> tuple[bool, str, dict]:
        try:
            text, where = self._read_config(request)
        except (VerificationError, SourceError, httpx.HTTPError) as e:
            return False, str(e), {}
        if text is None:
            return False, f"{CONFIG_FILE} was not found at {where}", {"location": where}
        try:
            got = (json.loads(text) or {}).get("breachzero") or {}
        except json.JSONDecodeError:
            return False, f"{CONFIG_FILE} is not valid JSON", {"location": where}
        want = expected_file(request, rec["address"], rec["nonce"])["breachzero"]
        mismatched = [k for k in want if str(got.get(k, "")).lower() != str(want[k]).lower()]
        ok = not mismatched
        return ok, (f"{CONFIG_FILE} names this request, nonce and controller" if ok
                    else f"{CONFIG_FILE} does not match: {mismatched}"), \
            {"location": where, "content_sha256": __import__("hashlib").sha256(text.encode()).hexdigest()}

    def _sourcify(self, request: dict) -> tuple[bool, str, dict]:
        target, chain_id = request.get("target") or "", request.get("target_chain_id")
        if not target or int(target, 16) == 0:
            return False, "the request has no deployed target contract", {}
        if (os.environ.get("BREACHZERO_SOURCIFY") or "").lower() not in {"1", "true", "yes"}:
            return False, "Sourcify lookups are disabled (BREACHZERO_SOURCIFY)", {}
        url = f"https://sourcify.dev/server/v2/contract/{chain_id}/{to_checksum_address(target)}"
        try:
            res = (self._http or httpx.Client(timeout=15)).get(url)
        except httpx.HTTPError as e:
            return False, f"Sourcify could not be reached: {type(e).__name__}", {"url": url}
        match = (res.json().get("match") if res.status_code == 200 else None)
        ok = match in ("match", "exact_match")
        return ok, f"Sourcify: {match or 'not verified'}", {"url": url, "match": match}

    # ------------------------------------------------------------------ verify
    def submit(self, request: dict, address: str, method: str, *, signature: str | None = None,
               operator: str | None = None, note: str = "") -> dict:
        """Check one piece of evidence and store the outcome. Returns the updated record view."""
        if method not in METHODS:
            raise VerificationError(f"unknown method {method!r}; use one of {METHODS}")
        rec = self.record(request, address)
        if rec is None:
            raise VerificationError("request a challenge first")
        if method in SIGNATURE_METHODS and not signature:
            raise VerificationError(f"{method} needs a signature")
        if method == "signed_message":
            ok, detail, evidence = self._signed_message(request, rec, signature)
        elif method == "eip712":
            ok, detail, evidence = self._eip712(request, rec, signature)
        elif method == "eip1271":
            ok, detail, evidence = self._eip1271(request, rec, signature)
        elif method == "repo_file":
            ok, detail, evidence = self._repo_file(request, rec)
        elif method == "sourcify":
            ok, detail, evidence = self._sourcify(request)
        else:
            if not operator:
                raise VerificationError("only an operator can attest a controller")
            ok, detail, evidence = True, "attested by a BreachZero operator after manual review", \
                {"operator": to_checksum_address(operator), "note": note[:500]}
        entry = {"method": method, "ok": ok, "detail": detail, "evidence": evidence, "at": utcnow()}
        rec["methods"] = [m for m in rec["methods"] if m["method"] != method] + [entry]
        verified = decide(rec["methods"])
        if verified and not rec.get("verified_at"):
            rec["verified_at"] = utcnow()
        self.db.put("verification", rec["id"], {k: rec[k] for k in ("address", "nonce", "methods", "onchain_tx",
                                                                    "verified_at")},
                    request_id=request["id"], status="verified" if verified else "pending")
        return self.view(request, self.db.get("verification", rec["id"]))

    def mark_onchain(self, rec_id: str, tx: str) -> None:
        rec = self.db.get("verification", rec_id)
        self.db.put("verification", rec_id, {**{k: rec[k] for k in ("address", "nonce", "methods", "verified_at")},
                                             "onchain_tx": tx}, request_id=rec["request_id"], status=rec["status"])
