"""Process runner shared by every external tool adapter."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

from breachzero.models import ToolRun

# Environment passed to sandboxed tools: strip credentials and RPC settings so a tool
# cannot pick up a live endpoint or a real key from the operator's shell.
# BREACHZERO_ and AI_ cover the operator key, the vault key, the EAS key and the model provider's
# key: code compiled or tested here (a repository's own tests included) must not be able to read them.
_STRIP_ENV_PREFIXES = ("ETH_RPC", "RPC_", "PRIVATE_KEY", "MNEMONIC", "ETHERSCAN", "ANTHROPIC",
                       "AWS_", "GITHUB_TOKEN", "FOUNDRY_ETH_RPC", "ALCHEMY", "INFURA",
                       "BREACHZERO_", "AI_", "OPENROUTER", "OPENAI", "DEEPSEEK", "DATABASE_URL",
                       "NETWORK_PRIVATE_KEY", "SP1_PRIVATE", "PGPASSWORD")


def sandbox_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(_STRIP_ENV_PREFIXES)}
    env["FOUNDRY_FFI"] = "false"
    env["NO_COLOR"] = "1"
    env["FOUNDRY_DISABLE_NIGHTLY_WARNING"] = "1"
    if extra:
        env.update(extra)
    return env


def which(binary: str) -> str | None:
    found = shutil.which(binary)
    if found:
        return found
    for extra in (Path.home() / ".local/bin", Path.home() / ".foundry/bin", Path("/opt/homebrew/bin")):
        cand = extra / binary
        if cand.exists():
            return str(cand)
    return None


def tail(text: str, limit: int = 6000) -> str:
    if len(text) <= limit:
        return text
    return f"...[{len(text) - limit} chars truncated]...\n" + text[-limit:]


def run(tool: str, cmd: list[str], cwd: Path, timeout: int = 300,
        env: dict[str, str] | None = None) -> tuple[ToolRun, str, str]:
    """Run a command with a timeout and return (ToolRun, stdout, stderr)."""
    exe = which(cmd[0])
    if exe is None:
        tr = ToolRun(tool=tool, command=cmd, ok=False, available=False,
                     summary=f"{cmd[0]} is not installed")
        return tr, "", ""
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [exe, *cmd[1:]], cwd=cwd, capture_output=True, text=True,
            timeout=timeout, env=env or sandbox_env(),
        )
        out, err, code = proc.stdout, proc.stderr, proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode() if isinstance(e.stderr, bytes) else (e.stderr or "")
        code, timed_out = None, True
    tr = ToolRun(
        tool=tool, command=cmd, ok=(code == 0), exit_code=code,
        duration_s=round(time.monotonic() - t0, 2),
        summary="timed out" if timed_out else "",
        stdout_tail=tail(out + ("\n" + err if err else ""), 4000),
    )
    return tr, out, err
