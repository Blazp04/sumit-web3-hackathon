"""Scope and authorization guardrails.

Two hard rules are enforced in code, not left to the language model:

1. Automated testing (deploying, sending transactions, running attack scenarios) may only
   target the local sandbox chain: a loopback RPC endpoint whose chain id is in the
   sandbox allow-list (Anvil's 31337 by default).
2. Any action that changes state on a non-sandbox chain (for example pausing a live
   contract in response to an alert) requires an explicit, unexpired authorization file
   naming the chain, contract and action, plus an interactive confirmation typed by a
   human operator. There is no flag that skips the confirmation.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml

SANDBOX_CHAIN_IDS = {31337}


class PolicyViolation(RuntimeError):
    """Raised when an action would leave the authorized scope."""


def is_loopback_url(url: str) -> bool:
    host = urlparse(url).hostname or ""
    if host in {"localhost"} or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def assert_sandbox_rpc(url: str, chain_id: int | None = None) -> None:
    if not is_loopback_url(url):
        raise PolicyViolation(
            f"Refusing to run automated testing against non-local RPC {url!r}. "
            "Testing is restricted to the local sandbox chain."
        )
    if chain_id is not None and chain_id not in SANDBOX_CHAIN_IDS:
        raise PolicyViolation(
            f"RPC {url!r} reports chain id {chain_id}, which is not a sandbox chain "
            f"({sorted(SANDBOX_CHAIN_IDS)})."
        )


# --------------------------------------------------------------------------------------
# Static guard for Solidity written by the AI agents
# --------------------------------------------------------------------------------------

# Cheatcodes that could reach outside the sandbox (shell, network, environment, files,
# broadcasting real transactions) are rejected before a file is written to disk.
_FORBIDDEN_CHEATCODES = [
    "ffi", "tryFfi", "setEnv", "envOr", "envAddress", "envUint", "envInt", "envBool",
    "envBytes32", "envBytes", "envString", "envExists", "rpc", "rpcUrl", "rpcUrls",
    "rpcUrlStructs", "createFork", "createSelectFork", "selectFork", "rollFork",
    "makePersistent", "transact", "broadcast", "startBroadcast", "stopBroadcast",
    "broadcastRawTransaction", "writeFile", "writeFileBinary", "writeLine", "writeJson",
    "writeToml", "removeFile", "removeDir", "createDir", "copyFile", "readFile",
    "readFileBinary", "readLine", "readDir", "fsMetadata", "projectRoot", "prompt",
    "promptSecret", "promptSecretUint", "promptAddress", "promptUint", "eth_getLogs",
    "httpGet", "httpPost", "keyExists", "parseJsonKeys", "unixTime", "sleep",
]
_CHEAT_RE = re.compile(r"\bvm\s*\.\s*(" + "|".join(map(re.escape, _FORBIDDEN_CHEATCODES)) + r")\s*\(")
_ASM_CHEAT_RE = re.compile(r"0x7109709ECfa91a80626fF3989D68f67F5b1DD12D", re.IGNORECASE)


def check_agent_solidity(source: str) -> list[str]:
    """Return a list of policy problems in agent-written Solidity (empty means OK)."""
    problems = []
    for m in _CHEAT_RE.finditer(source):
        problems.append(f"forbidden cheatcode vm.{m.group(1)}() (sandbox escape risk)")
    if _ASM_CHEAT_RE.search(source):
        problems.append("direct reference to the cheatcode address is not allowed")
    if re.search(r"https?://", source):
        problems.append("URLs are not allowed in sandbox test code")
    return problems


# --------------------------------------------------------------------------------------
# Live-action authorization
# --------------------------------------------------------------------------------------


@dataclass
class LiveAuthorization:
    authorized_by: str
    chain_id: int
    contracts: list[str]
    actions: list[str]
    expires_at: _dt.datetime
    reason: str = ""
    source: Path | None = None
    extra: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> "LiveAuthorization":
        p = Path(path)
        data = yaml.safe_load(p.read_text())
        required = {"authorized_by", "chain_id", "contracts", "actions", "expires_at"}
        missing = required - set(data or {})
        if missing:
            raise PolicyViolation(f"authorization file {p} is missing {sorted(missing)}")
        exp = data["expires_at"]
        if isinstance(exp, str):
            exp = _dt.datetime.fromisoformat(exp)
        if isinstance(exp, _dt.date) and not isinstance(exp, _dt.datetime):
            exp = _dt.datetime.combine(exp, _dt.time.max)
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=_dt.timezone.utc)
        return cls(
            authorized_by=str(data["authorized_by"]),
            chain_id=int(data["chain_id"]),
            contracts=[c.lower() for c in data["contracts"]],
            actions=list(data["actions"]),
            expires_at=exp,
            reason=str(data.get("reason", "")),
            source=p,
        )

    def permits(self, chain_id: int, contract: str, action: str) -> tuple[bool, str]:
        now = _dt.datetime.now(_dt.timezone.utc)
        if now > self.expires_at:
            return False, f"authorization expired at {self.expires_at.isoformat()}"
        if chain_id != self.chain_id:
            return False, f"authorization covers chain {self.chain_id}, not {chain_id}"
        if contract.lower() not in self.contracts:
            return False, f"contract {contract} is not listed in the authorization"
        if action not in self.actions:
            return False, f"action {action!r} is not listed in the authorization"
        return True, "ok"


def require_live_authorization(
    *,
    chain_id: int,
    contract: str,
    action: str,
    authorization: LiveAuthorization | None,
    confirm=input,
) -> None:
    """Gate for any state-changing action outside the sandbox.

    Raises PolicyViolation unless an authorization file permits the action AND a human
    types the confirmation phrase. ``confirm`` is injectable for tests only.
    """
    if chain_id in SANDBOX_CHAIN_IDS:
        return
    if authorization is None:
        raise PolicyViolation(
            f"Action {action!r} on live chain {chain_id} requires an authorization file "
            "(--authorization path.yaml). No action was taken."
        )
    ok, why = authorization.permits(chain_id, contract, action)
    if not ok:
        raise PolicyViolation(f"Live action refused: {why}. No action was taken.")
    phrase = f"AUTHORIZE {action} {contract[-6:].lower()}"
    answer = confirm(
        f"\nLIVE ACTION on chain {chain_id}: {action} on {contract}\n"
        f"Authorized by {authorization.authorized_by} ({authorization.reason}).\n"
        f"Type '{phrase}' to proceed: "
    )
    if answer.strip() != phrase:
        raise PolicyViolation("Operator confirmation did not match. No action was taken.")
