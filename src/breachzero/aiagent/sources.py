"""The repository under audit, as a read-only snapshot and as isolated working copies.

A snapshot is the set of Solidity sources at one commit. Working copies are private Foundry
projects built from a snapshot: the agent compiles, patches and tests there and nowhere else.
Nothing is ever written back to the original repository, and nothing is deployed.

The working copy is compiled with the same compiler settings as the audited build, so its
bytecode can be compared with the pact (`targetCodeHash` depends on those settings).
"""

from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

from pydantic import BaseModel, Field

from breachzero.models import TestOutcome
from breachzero.policy import check_agent_solidity
from breachzero.sandbox.workspace import ROOT, VENDOR
from breachzero.tools import foundry
from breachzero.tools.base import sandbox_env

CONTRACTS = ROOT / "contracts"
_COMPILER_KEYS = ("solc_version", "evm_version", "optimizer", "optimizer_runs", "via_ir", "bytecode_hash",
                  "cbor_metadata")
_GIT_URL = re.compile(r"^https://(github\.com|gitlab\.com)/[\w.-]+/[\w.-]+?(\.git)?/?$")
_SOL_PATH = re.compile(r"^[\w./-]+\.sol$")
MAX_FILE_BYTES = 400_000


class SourceError(ValueError):
    pass


class Fixture(BaseModel):
    """A demonstration target that ships with the repository."""

    id: str
    title: str
    description: str
    sources: dict[str, str]                 # workspace-relative path -> repository path
    setup_contract: str
    target_contract: str
    foundry_profile: str                    # foundry.toml whose compiler settings produced the audited build
    invariants: list[dict]                  # the documented pact order and tiers
    findings: str | None = None             # seed findings (JSON) for runs without an AI auditor


FIXTURES = {
    "demo-vault": Fixture(
        id="demo-vault", title="DemoCommunityVault",
        description="Community savings vault with two deliberate, documented defects. Controlled test fixture.",
        sources={"src/DemoCommunityVault.sol": "contracts/src/demo/DemoCommunityVault.sol",
                 "src/DemoVaultSetup.sol": "contracts/src/demo/DemoVaultSetup.sol"},
        setup_contract="DemoVaultSetup", target_contract="DemoCommunityVault",
        foundry_profile="contracts/foundry.toml",
        invariants=[{"name": "inv_solvent", "tier": 4}, {"name": "inv_feeRecipientUnchanged", "tier": 3},
                    {"name": "inv_feeWithinBounds", "tier": 2}],
        findings="examples/market/demo-vault.findings.json"),
}


class RepoSnapshot(BaseModel):
    repo: str                               # fixture:<id> | local path | https git URL
    commit: str | None = None
    files: dict[str, str] = Field(default_factory=dict)       # src/... -> source
    tests: dict[str, str] = Field(default_factory=dict)       # test/... -> source
    setup_contract: str = ""
    target_contract: str = ""
    compiler: dict = Field(default_factory=dict)

    def file_of(self, contract: str) -> str | None:
        pat = re.compile(rf"\b(?:contract|library|abstract\s+contract)\s+{re.escape(contract)}\b")
        return next((path for path, text in self.files.items() if pat.search(text)), None)

    def outline(self) -> list[dict]:
        """Contracts and their function signatures, without bodies."""
        out = []
        decl = re.compile(r"^[ \t]*(?:abstract[ \t]+)?(contract|library|interface)[ \t]+(\w+)[^{;]*\{", re.MULTILINE)
        for path, text in sorted(self.files.items()):
            code = re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.DOTALL)   # declarations, not prose
            found = list(decl.finditer(code))
            for i, m in enumerate(found):
                body = code[m.end(): found[i + 1].start() if i + 1 < len(found) else len(code)]
                fns = [re.sub(r"\s+", " ", f.strip()) for f in
                       re.findall(r"function\s+\w+\s*\([^)]*\)[^{;]*", body)]
                out.append({"name": m.group(2), "kind": m.group(1), "file": path, "functions": fns[:60]})
        return out


def compiler_settings(profile: Path) -> dict:
    data = tomllib.loads(Path(profile).read_text()).get("profile", {}).get("default", {})
    return {k: data[k] for k in _COMPILER_KEYS if k in data}


def _repo_roots() -> list[Path]:
    """Directories a local repository path may live under."""
    raw = os.environ.get("BREACHZERO_REPO_ROOTS")
    roots = [Path(p) for p in raw.split(os.pathsep) if p] if raw else [ROOT / "examples", ROOT / "runs" / "market" / "repos"]
    return [r.resolve() for r in roots]


def _read_tree(base: Path, sub: str, dest_prefix: str) -> dict[str, str]:
    out: dict[str, str] = {}
    root = base / sub
    if not root.is_dir():
        return out
    real_base = base.resolve()
    for p in sorted(root.rglob("*.sol")):
        # A repository is untrusted input. A link named *.sol pointing at a key file would be read,
        # compiled, and echoed back in a compiler error, so links are never followed.
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(real_base):
            continue
        if p.stat().st_size > MAX_FILE_BYTES or any(part in {"lib", "node_modules", "out", "cache"} for part in p.parts):
            continue
        out[f"{dest_prefix}/{p.relative_to(root).as_posix()}"] = p.read_text(errors="replace")
    return out


def load_snapshot(repo: str, commit: str | None = None, *, setup_contract: str = "", target_contract: str = "",
                  scratch: Path | None = None) -> RepoSnapshot:
    """Read a repository's Solidity sources. `fixture:<id>`, a local directory under an allowed
    root, or (when `BREACHZERO_ALLOW_GIT=true`) a public GitHub/GitLab URL at a pinned commit."""
    if repo.startswith("fixture:"):
        fx = FIXTURES.get(repo.split(":", 1)[1])
        if fx is None:
            raise SourceError(f"unknown fixture {repo!r}; known: {sorted(FIXTURES)}")
        return RepoSnapshot(repo=repo, commit=commit, files={dst: (ROOT / src).read_text() for dst, src in fx.sources.items()},
                            setup_contract=fx.setup_contract, target_contract=fx.target_contract,
                            compiler=compiler_settings(ROOT / fx.foundry_profile))
    if repo.startswith("https://"):
        base = _clone(repo, commit, scratch)
    else:
        base = Path(repo).resolve()
        if not base.is_dir() or not any(base.is_relative_to(r) for r in _repo_roots()):
            raise SourceError("a local repository must be a directory under an allowed root "
                              "(BREACHZERO_REPO_ROOTS)")
    files = _read_tree(base, "src", "src") or _read_tree(base, "contracts", "src")
    if not files:
        raise SourceError("no Solidity sources found under src/ or contracts/")
    profile = base / "foundry.toml"
    return RepoSnapshot(repo=repo, commit=commit, files=files, tests=_read_tree(base, "test", "test"),
                        setup_contract=setup_contract, target_contract=target_contract,
                        compiler=compiler_settings(profile) if profile.is_file() else {})


def _clone(url: str, commit: str | None, scratch: Path | None) -> Path:
    if (os.environ.get("BREACHZERO_ALLOW_GIT") or "").lower() not in {"1", "true", "yes"}:
        raise SourceError("fetching repositories over the network is disabled (set BREACHZERO_ALLOW_GIT=true)")
    if not _GIT_URL.match(url):
        raise SourceError("only public https://github.com/<owner>/<repo> or gitlab.com URLs are accepted")
    if not commit or not re.fullmatch(r"[0-9a-f]{7,40}", commit):
        raise SourceError("a repository URL needs a commit hash to pin the audited version")
    dest = Path(scratch or ROOT / "runs" / "market" / "repos") / re.sub(r"[^\w.-]", "_", url.split("//", 1)[1]) / commit
    if dest.is_dir():
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    env = {**sandbox_env(), "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    for cmd in (["git", "init", "-q", str(dest)], ["git", "-C", str(dest), "fetch", "-q", "--depth", "1", url, commit],
                ["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"]):
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env)
        if res.returncode != 0:
            shutil.rmtree(dest, ignore_errors=True)
            raise SourceError(f"could not fetch {url}@{commit}: {res.stderr.strip()[:200]}")
    return dest


# --------------------------------------------------------------------------- working copies
def _foundry_toml(compiler: dict) -> str:
    def val(v) -> str:
        return json.dumps(v) if isinstance(v, (str, bool)) else str(v)

    lines = ["# Generated by BreachZero. Isolated working copy: no FFI, no RPC endpoints, read-only fs cheatcodes.",
             "[profile.default]", 'src = "src"', 'test = "test"', 'out = "out"', 'libs = ["lib"]', "ffi = false",
             'fs_permissions = [{ access = "read", path = "./src" }, { access = "read", path = "./test" }]',
             'remappings = ["forge-std/=lib/forge-std/src/", '
             '"@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/"]']
    lines += [f"{k} = {val(v)}" for k, v in compiler.items()]
    lines += ["", "[fuzz]", "runs = 128", 'seed = "0x5eed"', "", "[lint]", "lint_on_build = false", ""]
    return "\n".join(lines)


class WorkingCopy:
    """A private Foundry project. All agent writes go through `write`, which enforces the rules."""

    def __init__(self, path: Path, skipped_tests: list[str] | None = None):
        self.path = Path(path)
        # Repository tests left out because they use cheatcodes that reach outside the sandbox.
        self.skipped_tests = list(skipped_tests or [])

    @classmethod
    def create(cls, snapshot: RepoSnapshot, path: Path) -> "WorkingCopy":
        path = Path(path)
        if path.exists():
            shutil.rmtree(path)
        for d in ("src", "test/security", "lib"):
            (path / d).mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o700)
        (path / "foundry.toml").write_text(_foundry_toml(snapshot.compiler))
        for lib in ("forge-std", "openzeppelin-contracts"):
            (path / "lib" / lib).symlink_to(VENDOR / lib, target_is_directory=True)
        skipped = []
        for rel, text in {**snapshot.files, **snapshot.tests}.items():
            # The project's own tests run here, so they get the same policy scan as agent-written
            # code: one that reads the environment or the network is left out, not executed.
            if rel in snapshot.tests and check_agent_solidity(text):
                skipped.append(rel)
                continue
            target = path / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        return cls(path, skipped)

    def clone(self, path: Path) -> "WorkingCopy":
        """A copy of this project (sources and tests; build output is left behind)."""
        path = Path(path)
        if path.exists():
            shutil.rmtree(path)
        shutil.copytree(self.path, path, symlinks=True, ignore=shutil.ignore_patterns("out", "cache"))
        return WorkingCopy(path, self.skipped_tests)

    def resolve(self, rel: str) -> Path:
        if not _SOL_PATH.match(rel) or ".." in Path(rel).parts:
            raise SourceError(f"{rel!r} is not a valid Solidity path")
        p = (self.path / rel).resolve()
        if not p.is_relative_to(self.path.resolve()) or p.is_relative_to((self.path / "lib").resolve()):
            raise SourceError(f"{rel!r} is outside the working copy")
        return p

    def read(self, rel: str) -> str:
        p = self.resolve(rel)
        if not p.is_file():
            raise SourceError(f"{rel} does not exist")
        return p.read_text(errors="replace")

    def write(self, rel: str, content: str, *, allowed_prefix: str, must_exist: bool, protected: set[str] = frozenset()) -> None:
        """Write agent-authored Solidity. Rejected unless it is under `allowed_prefix`, passes the
        sandbox policy scan, and does not touch a protected file."""
        # Every rule below is applied to the path the file system will actually use, not to the
        # string the caller sent: `src/./Setup.sol`, `src//Setup.sol` and (on a case-insensitive
        # disk) `src/setup.sol` all name the same file as `src/Setup.sol`.
        p = self.resolve(rel.lstrip("./"))
        rel = p.relative_to(self.path.resolve()).as_posix()
        if not rel.startswith(allowed_prefix):
            raise SourceError(f"writes are only allowed under {allowed_prefix}")
        for guarded in protected:
            q = (self.path / guarded).resolve()
            if p == q or rel.lower() == guarded.lower() or (p.exists() and q.exists() and os.path.samefile(p, q)):
                raise SourceError(f"{guarded} defines the audit scope (setup and invariants) and cannot be "
                                  "changed by a fix")
        if p.is_symlink():
            raise SourceError(f"{rel} is a link and cannot be written")
        if len(content.encode()) > MAX_FILE_BYTES:
            raise SourceError(f"{rel} is too large")
        problems = check_agent_solidity(content)
        if problems:
            raise SourceError("rejected by sandbox policy: " + "; ".join(problems))
        if must_exist and not p.is_file():
            raise SourceError(f"{rel} is not an existing source file; a fix replaces existing files")
        if not must_exist and p.exists():
            raise SourceError(f"{rel} already exists; choose a new file name")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)

    def build(self) -> tuple[bool, str]:
        tr, log = foundry.build(self.path)
        return tr.ok, log if not tr.ok else tr.summary

    def artifact(self, contract: str) -> dict:
        """Creation code and ABI of a built contract."""
        hits = sorted((self.path / "out").glob(f"*/{contract}.json"))
        if not hits:
            raise SourceError(f"{contract} was not built")
        data = json.loads(hits[0].read_text())
        code = (data.get("bytecode") or {}).get("object") or ""
        return {"initcode": code if code.startswith("0x") else "0x" + code, "abi": data.get("abi") or []}

    def test(self, match_path: str | None = None, match_test: str | None = None) -> tuple[list[TestOutcome], str]:
        tr, outcomes, log = foundry.test(self.path, match_path=match_path, match_test=match_test, timeout=300)
        return outcomes, f"{tr.summary}\n{log}"

    def diff(self, other: "WorkingCopy") -> list[dict]:
        """Unified diff of src/ from this copy to `other`."""
        out = []
        names = {p.relative_to(self.path).as_posix() for p in (self.path / "src").rglob("*.sol")} | \
                {p.relative_to(other.path).as_posix() for p in (other.path / "src").rglob("*.sol")}
        for name in sorted(names):
            a = (self.path / name).read_text().splitlines() if (self.path / name).exists() else []
            b = (other.path / name).read_text().splitlines() if (other.path / name).exists() else []
            lines = [l for l in difflib.unified_diff(a, b, name, name, lineterm="", n=3)
                     if not l.startswith(("+++", "---"))]
            if lines:
                out.append({"file": name, "lines": lines, "added": sum(l.startswith("+") for l in lines),
                            "removed": sum(l.startswith("-") for l in lines)})
        return out
