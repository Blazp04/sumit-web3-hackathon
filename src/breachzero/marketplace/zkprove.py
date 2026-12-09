"""The only door to the ZK proving system: a controlled wrapper around the `bzprove` CLI.

BreachZero does not generate or verify proofs in Python. This module

1. takes a validated, structured `ProofRequest`,
2. serialises it in the `bzprove` JSON schema into a private scratch directory,
3. runs the CLI with a fixed argument list (no shell), a stripped environment, a timeout and
   resource limits,
4. parses the single JSON document the CLI prints,
5. hands the artifacts back to the caller (who stores them encrypted) and removes the scratch files,
6. asks for verification in a *separate* `bzprove verify` process and re-derives every public
   value with the independent Python implementation in `prooftypes`,
7. returns an explicit `ZkStatus`.

A status is only ever derived from these results. In particular `PROOF_VERIFIED` requires a
Groth16 artifact that the verifier accepted as cryptographic; a mock artifact can at best reach
`MOCK_VERIFIED`, which every consumer must present as a demonstration.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from breachzero.marketplace import prooftypes as P
from breachzero.marketplace.models import LOCAL_CHAIN_ID, ProofRequest, ZkStatus
from breachzero.sandbox.workspace import ROOT

log = logging.getLogger("breachzero.zk")

ProofMode = Literal["mock", "groth16"]
Engine = Literal["sp1", "sp1-only", "native"]

EXIT_REJECTED, EXIT_INPUT, EXIT_ENVIRONMENT = 1, 2, 3
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
# Nothing the prover needs comes from these; they must not reach a child process.
_STRIP = ("AI_", "ANTHROPIC", "OPENROUTER", "OPENAI", "DEEPSEEK", "BREACHZERO_", "DATABASE_URL", "PRIVATE_KEY",
          "MNEMONIC", "ETH_RPC", "RPC_", "ETHERSCAN", "AWS_", "GITHUB_TOKEN", "ALCHEMY", "INFURA", "NETWORK_PRIVATE_KEY")


class ZkError(Exception):
    """A CLI failure, with the CLI's own stable error code when it reported one."""

    def __init__(self, code: str, message: str, *, kind: str = "internal", exit_code: int | None = None,
                 details: dict | None = None):
        super().__init__(f"{message} ({code})")
        self.code, self.message, self.kind, self.exit_code, self.details = code, message, kind, exit_code, details

    def to_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "kind": self.kind}


class Check(BaseModel):
    name: str
    passed: bool
    detail: str = ""


class PactReport(BaseModel):
    """What `bzprove pact` says about a setup: its hashes and every invariant's initial value."""

    setup_hash: str
    invariants_hash: str
    target_code_hash: str
    setup_address: str
    target_address: str
    all_invariants_hold: bool
    invariants: list[dict]


class ZkOutcome(BaseModel):
    """Result of one execution or proving job. `public` fields are safe once the finding is
    disclosed; `witness`, `metrics` and `diagnostics` are private and are stored encrypted."""

    status: ZkStatus
    requested_mode: str                                # execute | mock | groth16
    mode: str                                          # what actually ran
    cryptographic: bool = False
    demonstration: bool = False                        # True for mock artifacts
    note: str = ""
    error: dict | None = None
    invariant_before: str | None = None
    invariant_after: str | None = None
    public: dict = Field(default_factory=dict)         # decoded public values, finding leaf, vkey
    artifact: dict | None = None                       # the proof artifact (goes on-chain at disclosure)
    verification: dict | None = None                   # the CLI's verification record
    checks: list[Check] = Field(default_factory=list)  # independent checks made by this backend
    witness: dict | None = Field(default=None, repr=False)
    metrics: dict | None = Field(default=None, repr=False)
    diagnostics: dict | None = Field(default=None, repr=False)
    duration_ms: int = 0

    def public_view(self) -> dict:
        """Everything except the private witness and execution metadata."""
        return self.model_dump(mode="json", exclude={"witness", "metrics", "diagnostics"})

    @property
    def verified(self) -> bool:
        return self.status in (ZkStatus.PROOF_VERIFIED, ZkStatus.MOCK_VERIFIED)


def _limits(cpu_seconds: int | None):
    """preexec hook: no core dumps, bounded file size, and a CPU ceiling for short commands."""
    def apply():  # pragma: no cover  (runs in the child)
        import resource

        for name, value in (("RLIMIT_CORE", 0), ("RLIMIT_FSIZE", 512 * 1024 * 1024),
                            ("RLIMIT_CPU", cpu_seconds)):
            if value is None:
                continue
            try:
                resource.setrlimit(getattr(resource, name), (value, value))
            except (ValueError, OSError):
                pass  # the platform refuses this limit; the wall-clock timeout still applies
        mem = os.environ.get("BZPROVE_MAX_MEMORY_MB")
        if mem and mem.isdigit():
            try:
                resource.setrlimit(resource.RLIMIT_AS, (int(mem) << 20, int(mem) << 20))
            except (ValueError, OSError):
                pass
    return apply


class ZkProver:
    """Runs `bzprove`. One instance is shared by the whole backend."""

    def __init__(self, binary: str | Path | None = None, scratch: Path | None = None,
                 timeout_s: int = 180, prove_timeout_s: int = 7200):
        self.binary = Path(binary or os.environ.get("BZPROVE_BIN") or ROOT / "zk/target/release/bzprove")
        self.scratch = Path(scratch or os.environ.get("BZPROVE_SCRATCH") or ROOT / "runs" / "market" / "zk-scratch")
        self.timeout_s = int(os.environ.get("BZPROVE_TIMEOUT") or timeout_s)
        self.prove_timeout_s = int(os.environ.get("BZPROVE_PROVE_TIMEOUT") or prove_timeout_s)
        self._heavy = threading.Semaphore(1)  # one proving job at a time: it wants all the memory
        self._vkey: tuple[float, dict] | None = None

    # ------------------------------------------------------------------ process
    @property
    def available(self) -> bool:
        return self.binary.is_file() and os.access(self.binary, os.X_OK)

    def _env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(_STRIP)}
        env["NO_COLOR"] = "1"
        return env

    def _workdir(self) -> Path:
        self.scratch.mkdir(parents=True, exist_ok=True)
        os.chmod(self.scratch, 0o700)
        return Path(tempfile.mkdtemp(prefix="job-", dir=self.scratch))

    @staticmethod
    def _write(path: Path, data: dict) -> Path:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # private: may hold the witness
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh)
        return path

    def _run(self, args: list[str], cwd: Path, *, timeout: int | None = None, cpu_limit: bool = True) -> dict:
        """Run one subcommand and return its JSON document. Raises ZkError unless the CLI succeeded."""
        if not self.available:
            raise ZkError("E_PROVER_NOT_BUILT", f"bzprove was not found at {self.binary}; build it with "
                          "`cargo build --release` in zk/ or set BZPROVE_BIN", kind="environment")
        timeout = timeout or self.timeout_s
        t0 = time.monotonic()
        try:
            proc = subprocess.run([str(self.binary), *args], cwd=cwd, capture_output=True, timeout=timeout,
                                  env=self._env(), stdin=subprocess.DEVNULL,
                                  preexec_fn=_limits(timeout * 32 if cpu_limit else None))
        except subprocess.TimeoutExpired as e:
            raise ZkError("E_TIMEOUT", f"bzprove {args[0]} did not finish within {timeout}s",
                          kind="environment") from e
        except OSError as e:
            raise ZkError("E_PROVER_NOT_BUILT", f"bzprove could not be started: {e}", kind="environment") from e
        log.info("bzprove %s exit=%s in %.1fs", args[0], proc.returncode, time.monotonic() - t0)
        out = proc.stdout[:MAX_OUTPUT_BYTES].decode(errors="replace").strip()
        try:
            doc = json.loads(out)
        except json.JSONDecodeError as e:
            raise ZkError("E_BAD_OUTPUT", f"bzprove {args[0]} did not print a JSON document "
                          f"(exit {proc.returncode})", exit_code=proc.returncode) from e
        if proc.returncode != 0 or not isinstance(doc, dict) or doc.get("success") is False:
            err = (doc.get("error") if isinstance(doc, dict) else None) or {}
            kind = {EXIT_REJECTED: "rejected", EXIT_INPUT: "input", EXIT_ENVIRONMENT: "environment"}.get(
                proc.returncode, "internal")
            raise ZkError(str(err.get("code") or "E_UNKNOWN"), str(err.get("message") or "bzprove failed"),
                          kind=kind, exit_code=proc.returncode, details=err.get("details"))
        return doc

    # ------------------------------------------------------------------ read-only commands
    def vkey(self) -> dict:
        """Verification key of the guest program this binary was built with. Cached per build:
        the key changes whenever the guest changes, so it is never hardcoded anywhere."""
        mtime = self.binary.stat().st_mtime if self.available else 0.0
        if self._vkey is None or self._vkey[0] != mtime:
            work = self._workdir()
            try:
                self._vkey = (mtime, self._run(["vkey"], work))
            finally:
                shutil.rmtree(work, ignore_errors=True)
        return self._vkey[1]

    def environment(self) -> dict:
        work = self._workdir()
        try:
            return self._run(["env"], work, timeout=60)["environment"]
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def pact(self, request: ProofRequest) -> PactReport:
        """Setup-only run: hashes, addresses and the initial value of every registered invariant."""
        work = self._workdir()
        try:
            try:
                doc = self._run(["pact", "--input", str(self._write(work / "request.json",
                                                                    request.statement().wire()))], work)
            except ZkError as e:
                if e.code == "E_INVARIANT_NOT_INITIALLY_TRUE" and e.details:
                    doc = e.details  # still a full report: the caller decides what to do with it
                else:
                    raise
            return PactReport(setup_hash=doc["setupHash"], invariants_hash=doc["invariantsHash"],
                              target_code_hash=doc["targetCodeHash"], setup_address=doc["setupAddress"],
                              target_address=doc["targetAddress"], all_invariants_hold=doc["allInvariantsHold"],
                              invariants=doc["invariants"])
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def findings_tree(self, findings: list[tuple[str, int]], size: int = 32) -> dict:
        """Fixed-size findings tree padded with random leaves. The returned document includes every
        leaf and is PRIVATE until disclosure (it reveals which leaves are real findings)."""
        work = self._workdir()
        try:
            args = ["findings-tree", "--size", str(size), "--output", str(work / "tree.json")]
            for commitment, invariant_id in findings:
                args += ["--finding", f"{commitment}:{invariant_id}"]
            self._run(args, work)
            return json.loads((work / "tree.json").read_text())
        finally:
            shutil.rmtree(work, ignore_errors=True)

    # ------------------------------------------------------------------ execution and proving
    def execute(self, request: ProofRequest, engine: Engine = "sp1") -> dict:
        """`bzprove execute`: run the scenario, no proof. Returns the CLI document."""
        work = self._workdir()
        try:
            return self._run(["execute", "--input", str(self._write(work / "request.json", request.wire())),
                              "--engine", engine], work)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def prove(self, request: ProofRequest, mode: ProofMode) -> tuple[dict, dict | None, dict | None]:
        """`bzprove prove`: returns (artifact, witness, metrics). Witness and metrics are private."""
        work = self._workdir()
        try:
            with self._heavy:
                self._run(["prove", "--mode", mode, "--input", str(self._write(work / "request.json", request.wire())),
                           "--output", "proof.json", "--witness-out", "witness.json", "--metrics-out", "metrics.json"],
                          work, timeout=self.prove_timeout_s if mode == "groth16" else self.timeout_s,
                          cpu_limit=mode != "groth16")

            def read(name: str) -> dict | None:
                p = work / name
                return json.loads(p.read_text()) if p.exists() else None

            artifact = read("proof.json")
            if artifact is None:
                raise ZkError("E_BAD_OUTPUT", "bzprove prove reported success but wrote no artifact")
            return artifact, read("witness.json"), read("metrics.json")
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def verify(self, artifact: dict, *, allow_mock: bool) -> dict:
        """`bzprove verify` in its own process. Returns the verification record; a rejected proof
        comes back as a record with `verified: false`, not as an exception."""
        work = self._workdir()
        try:
            args = ["verify", "--input", str(self._write(work / "proof.json", artifact)),
                    "--output", str(work / "verification.json")]
            if allow_mock:
                args.append("--allow-mock")
            try:
                self._run(args, work, timeout=self.timeout_s)
            except ZkError as e:
                if e.kind != "rejected":
                    raise
            record = work / "verification.json"
            if not record.exists():
                raise ZkError("E_BAD_OUTPUT", "bzprove verify wrote no verification record")
            return json.loads(record.read_text())
        finally:
            shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------------------- independent checks
def check_public_values(request: ProofRequest, public_values: str, *, expected_target_code_hash: str | None,
                        salt: str | None = None) -> tuple[list[Check], dict]:
    """Re-derive the public statement from the request and compare it with what the prover
    committed. Nothing here is taken from the CLI on trust."""
    checks: list[Check] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append(Check(name=name, passed=bool(ok), detail=detail))

    try:
        pv = P.decode_public_values(public_values)
    except ValueError as e:
        add("public_values_decode", False, str(e))
        return checks, {}
    add("public_values_decode", True, "288 bytes, canonical ABI encoding")
    add("binding", (pv.chain_id, pv.escrow, pv.request_id, pv.claimant)
        == (request.chain_id, request.escrow, int(request.request_id), request.claimant),
        f"chain {pv.chain_id}, escrow {pv.escrow}, request {pv.request_id}, claimant {pv.claimant}")
    add("setup_hash", pv.setup_hash == P.setup_hash(request), pv.setup_hash)
    add("invariants_hash", pv.invariants_hash == P.invariants_hash(request.invariant.specs), pv.invariants_hash)
    add("invariant_id", pv.invariant_id == request.invariant.id and pv.invariant_id < len(request.invariant.specs),
        str(pv.invariant_id))
    if expected_target_code_hash is not None:
        add("target_code_hash", pv.target_code_hash == expected_target_code_hash.lower(), pv.target_code_hash)
    salt = salt or (request.scenario.salt if request.scenario else None)
    if request.scenario is not None and salt:
        add("exploit_commitment",
            pv.exploit_commitment == P.scenario_commitment(salt, request.scenario.transactions),
            pv.exploit_commitment)
    else:
        add("exploit_commitment", False, "no stored scenario and salt to open the commitment with")
    leaf = P.finding_leaf(pv.exploit_commitment, pv.invariant_id)
    return checks, {**pv.model_dump(), "finding_leaf": leaf, "public_values": public_values.lower()}


def check_artifact(artifact: dict, vkey: dict, *, onchain_vkey: str | None = None) -> list[Check]:
    """Shape of the proof bytes: a mock seal and a Groth16 proof must never be confused."""
    checks: list[Check] = []
    mode, proof = artifact.get("mode"), str(artifact.get("proof") or "0x")
    program_vkey = str(artifact.get("programVKey") or "").lower()
    checks.append(Check(name="program_vkey", passed=program_vkey == str(vkey.get("programVKey", "")).lower(),
                        detail=program_vkey))
    if onchain_vkey:
        checks.append(Check(name="escrow_program_vkey", passed=program_vkey == onchain_vkey.lower(),
                            detail=f"escrow expects {onchain_vkey.lower()}"))
    if mode == "mock":
        ok = (proof.lower() == P.mock_seal(program_vkey, artifact["publicValues"]) and P.is_mock_proof(proof)
              and artifact.get("cryptographic") is False)
        checks.append(Check(name="mock_seal", passed=ok, detail="integrity-only seal, not a proof"))
    elif mode == "groth16":
        selector = str(vkey.get("groth16VerifierSelector") or "").lower()
        ok = (len(P.b(proof)) == P.GROTH16_PROOF_LENGTH and not P.is_mock_proof(proof)
              and proof.lower().startswith(selector) and bool(selector) and artifact.get("cryptographic") is True)
        checks.append(Check(name="groth16_shape", passed=ok,
                            detail=f"{len(P.b(proof))} bytes, verifier selector {proof[:10]}"))
    else:
        checks.append(Check(name="proof_mode", passed=False, detail=f"unknown mode {mode!r}"))
    return checks


# --------------------------------------------------------------------------- service
class ZkService:
    """The proving workflow for one finding, expressed as explicit statuses."""

    def __init__(self, prover: ZkProver | None = None):
        self.prover = prover or ZkProver()

    def resolve_mode(self, requested: str, chain_id: int) -> tuple[str | None, str]:
        """Which proof mode will run, and why. `auto` picks Groth16 when this machine can produce
        it and otherwise a mock on the local chain only; the choice is recorded with the result.
        A mock is never used for a non-local escrow."""
        requested = (requested or "auto").lower()
        if requested == "execute":
            return None, "proof generation was not requested"
        if requested == "mock":
            if chain_id != LOCAL_CHAIN_ID:
                return None, "mock artifacts are only accepted on the local chain 31337"
            return "mock", "mock artifact requested (demonstration only, not a proof)"
        env = self.prover.environment()
        if env.get("groth16Feasible"):
            return "groth16", "this machine meets the requirements for a local SP1 Groth16 proof"
        blockers = "; ".join(env.get("blockers") or []) or "unknown"
        if requested == "groth16":
            return None, f"a Groth16 proof was requested but cannot be produced here: {blockers}"
        if chain_id != LOCAL_CHAIN_ID:
            return None, f"Groth16 proving is not available here ({blockers}) and mocks are local-only"
        return "mock", f"Groth16 proving is not available on this machine ({blockers}); produced a labelled mock"

    def execute(self, request: ProofRequest, *, expected_target_code_hash: str | None,
                engine: Engine = "sp1") -> ZkOutcome:
        """Execute mode: does the scenario take the registered invariant from true to false?"""
        t0 = time.monotonic()
        try:
            doc = self.prover.execute(request, engine)
        except ZkError as e:
            status = ZkStatus.REQUIRES_HUMAN_REVIEW if e.kind in ("environment", "internal") \
                else ZkStatus.EXECUTION_REJECTED
            d = e.details or {}
            return ZkOutcome(status=status, requested_mode="execute", mode="execute", error=e.to_dict(),
                             invariant_before=d.get("invariantBefore"), invariant_after=d.get("invariantAfter"),
                             note=e.message, duration_ms=int((time.monotonic() - t0) * 1000))
        checks, public = check_public_values(request, doc["publicValues"],
                                             expected_target_code_hash=expected_target_code_hash)
        ok = all(c.passed for c in checks) and doc.get("statementHolds") is True
        return ZkOutcome(
            status=ZkStatus.EXECUTION_PASSED if ok else ZkStatus.REQUIRES_HUMAN_REVIEW,
            requested_mode="execute", mode="execute", checks=checks, public=public,
            invariant_before=doc.get("invariantBefore"), invariant_after=doc.get("invariantAfter"),
            diagnostics=doc.get("diagnostics"),
            note="" if ok else "the prover's public values do not match the registered pact",
            duration_ms=int((time.monotonic() - t0) * 1000))

    def prove(self, request: ProofRequest, requested_mode: str) -> ZkOutcome:
        """Generate a proof artifact. On success the status is PROOF_GENERATED: an artifact exists,
        nothing has been verified yet. Requires a salted scenario."""
        t0 = time.monotonic()

        def done(**kw) -> ZkOutcome:
            return ZkOutcome(requested_mode=requested_mode, duration_ms=int((time.monotonic() - t0) * 1000), **kw)

        if request.scenario is None or not request.scenario.salt:
            return done(status=ZkStatus.REQUIRES_HUMAN_REVIEW, mode="none",
                        error={"code": "E_MISSING_SALT", "message": "the scenario has no salt", "kind": "input"})
        try:
            mode, why = self.resolve_mode(requested_mode, request.chain_id)
        except ZkError as e:
            return done(status=ZkStatus.REQUIRES_HUMAN_REVIEW, mode="none", error=e.to_dict(), note=e.message)
        if mode is None:
            # Not a failure of the finding: the proof simply was not produced.
            return done(status=ZkStatus.EXECUTION_PASSED if requested_mode == "execute"
                        else ZkStatus.REQUIRES_HUMAN_REVIEW, mode="none", note=why)
        try:
            artifact, witness, metrics = self.prover.prove(request, mode)  # type: ignore[arg-type]
        except ZkError as e:
            status = ZkStatus.EXECUTION_REJECTED if e.kind == "rejected" else (
                ZkStatus.PROOF_FAILED if e.code == "E_PROVING_FAILED" else ZkStatus.REQUIRES_HUMAN_REVIEW)
            return done(status=status, mode=mode, error=e.to_dict(), note=f"{why}. {e.message}")
        return done(status=ZkStatus.PROOF_GENERATED, mode=mode, demonstration=(mode == "mock"), artifact=artifact,
                    witness=witness, metrics=metrics, note=why)

    def verify(self, request: ProofRequest, generated: ZkOutcome, *, expected_target_code_hash: str | None,
               onchain_vkey: str | None = None) -> ZkOutcome:
        """Verify a generated artifact: a separate `bzprove verify` process, plus this backend's own
        re-derivation of every public value. The only place PROOF_VERIFIED / MOCK_VERIFIED is set."""
        t0 = time.monotonic()
        if generated.status != ZkStatus.PROOF_GENERATED or generated.artifact is None:
            return generated
        artifact, mode = generated.artifact, generated.mode
        base = generated.model_dump(exclude={"status", "checks", "public", "verification", "cryptographic",
                                             "demonstration", "note", "error", "duration_ms"})

        def done(**kw) -> ZkOutcome:
            return ZkOutcome(**{**base, "duration_ms": generated.duration_ms + int((time.monotonic() - t0) * 1000),
                                **kw})

        checks, public = check_public_values(request, artifact["publicValues"],
                                             expected_target_code_hash=expected_target_code_hash)
        try:
            vkey = self.prover.vkey()
            checks += check_artifact(artifact, vkey, onchain_vkey=onchain_vkey)
            record = self.prover.verify(artifact, allow_mock=(mode == "mock"))
        except ZkError as e:
            return done(status=ZkStatus.PROOF_FAILED, checks=checks, public=public, error=e.to_dict(),
                        note=f"verification could not run: {e.message}")
        cryptographic = record.get("verified") is True and record.get("cryptographic") is True \
            and record.get("mode") == "groth16"
        checks.append(Check(name="cli_verification", passed=record.get("verified") is True
                            and record.get("mode") == mode and (cryptographic or mode == "mock"),
                            detail=str(record.get("verifier") or record.get("error"))))
        public = {**public, "program_vkey": artifact.get("programVKey"), "proof_system": artifact.get("proofSystem"),
                  "sp1_version": artifact.get("sp1Version"), "circuit_version": artifact.get("circuitVersion")}
        if not all(c.passed for c in checks):
            failed = ", ".join(c.name for c in checks if not c.passed)
            return done(status=ZkStatus.PROOF_FAILED, verification=record, checks=checks, public=public,
                        note=f"failed checks: {failed}")
        if mode == "groth16" and cryptographic:
            return done(status=ZkStatus.PROOF_VERIFIED, cryptographic=True, demonstration=False, verification=record,
                        checks=checks, public=public, note=generated.note)
        return done(status=ZkStatus.MOCK_VERIFIED, cryptographic=False, demonstration=True, verification=record,
                    checks=checks, public=public, note=generated.note)

    def prove_and_verify(self, request: ProofRequest, requested_mode: str, *, expected_target_code_hash: str | None,
                         onchain_vkey: str | None = None) -> ZkOutcome:
        return self.verify(request, self.prove(request, requested_mode),
                           expected_target_code_hash=expected_target_code_hash, onchain_vkey=onchain_vkey)

    def verify_published(self, artifact: dict, *, expected: dict | None = None) -> dict:
        """Verify an artifact someone hands us (the public "check this finding" endpoint). No
        witness is involved: only the proof against its public values, plus optional expected
        statement fields from the on-chain pact."""
        checks: list[Check] = []
        try:
            pv = P.decode_public_values(str(artifact.get("publicValues") or ""))
            checks.append(Check(name="public_values_decode", passed=True))
        except ValueError as e:
            return {"verified": False, "cryptographic": False, "mode": artifact.get("mode"),
                    "checks": [Check(name="public_values_decode", passed=False, detail=str(e)).model_dump()]}
        for key, value in (expected or {}).items():
            got = getattr(pv, key, None)
            checks.append(Check(name=f"expected_{key}", passed=str(got).lower() == str(value).lower(), detail=str(got)))
        mode = artifact.get("mode")
        if mode == "mock":
            # Anyone can compute a mock seal for any public values. It is only ever meaningful as a
            # demonstration on the local development chain, so one that names another chain fails.
            checks.append(Check(name="mock_local_only", passed=pv.chain_id == LOCAL_CHAIN_ID,
                                detail=f"chain {pv.chain_id}"))
        checks += check_artifact(artifact, self.prover.vkey())
        record = self.prover.verify(artifact, allow_mock=(mode == "mock"))
        checks.append(Check(name="cli_verification", passed=record.get("verified") is True,
                            detail=str(record.get("verifier") or record.get("error"))))
        ok = all(c.passed for c in checks)
        cryptographic = ok and mode == "groth16" and record.get("cryptographic") is True
        return {"verified": ok, "cryptographic": cryptographic, "mode": mode,
                "status": (ZkStatus.PROOF_VERIFIED if cryptographic else ZkStatus.MOCK_VERIFIED if ok
                           else ZkStatus.PROOF_FAILED).value,
                "demonstration": ok and not cryptographic,
                "meaning": ("A Groth16 proof of the statement in the public values." if cryptographic else
                            "A mock artifact: an integrity check for local demonstrations. It proves nothing "
                            "and anyone can produce one." if ok else "Verification failed."),
                "public": {**pv.model_dump(), "finding_leaf": P.finding_leaf(pv.exploit_commitment, pv.invariant_id)},
                "checks": [c.model_dump() for c in checks]}


_ENV_CACHE: dict[str, tuple[float, dict]] = {}


def env_summary(prover: ZkProver, ttl: float = 60.0) -> dict[str, Any]:
    """Prover status for the settings page. Never raises. Cached briefly: it is served to anonymous
    visitors, and each fresh answer starts a process."""
    key = str(prover.binary)
    hit = _ENV_CACHE.get(key)
    if hit and time.monotonic() - hit[0] < ttl:
        return hit[1]
    out = _env_summary(prover)
    _ENV_CACHE[key] = (time.monotonic(), out)
    return out


def _env_summary(prover: ZkProver) -> dict[str, Any]:
    if not prover.available:
        return {"available": False, "binary": prover.binary.name, "groth16_feasible": False,
                "blockers": ["bzprove is not built"]}
    try:
        env, vkey = prover.environment(), prover.vkey()
        return {"available": True, "binary": prover.binary.name, "program_vkey": vkey.get("programVKey"),
                "sp1_version": vkey.get("sp1Version"), "circuit_version": vkey.get("circuitVersion"),
                "groth16_feasible": bool(env.get("groth16Feasible")), "blockers": env.get("blockers") or []}
    except ZkError as e:
        return {"available": False, "binary": prover.binary.name, "groth16_feasible": False,
                "blockers": [e.code]}
