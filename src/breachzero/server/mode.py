"""Demo mode and live mode: which of the server's records a page is shown.

The web app has a Demo mode switch. With it on, the pages show the demo: the sample contracts and
their scripted playbook, the sandbox drills, the firewall's development chain and the marketplace's
fixtures. With it off, they show production work only: contracts people uploaded, watches of real
chains, a firewall deployment on a real chain and audit requests for real repositories.

The browser sends the switch on every API call as the `X-BreachZero-Mode` header (`demo` or `live`).
A call without the header (the CLI, tests, scripts) sees everything, as before the switch existed.

Every record answers one question, "is this demo?":
- an audit run: a sample or the scripted playbook always is; otherwise the mode it was started in;
  a run from before the switch existed is demo when its contract is one of `examples/contracts/`.
- a monitoring session: a drill always is; otherwise the mode it was started in; before the switch,
  a watch of a sandbox chain was demo.
- a firewall drill: always (it deploys the demo contracts on a chain of its own).
- the attached firewall deployment: demo when it runs on a sandbox chain.
- a marketplace request: demo when its repository is a fixture, or when it was opened in demo mode.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from fastapi import Request

from breachzero.sandbox.workspace import ROOT

HEADER = "x-breachzero-mode"
EXAMPLE_CONTRACTS = frozenset(p.name for p in (ROOT / "examples/contracts").glob("*.sol"))


def requested(request: Request) -> bool | None:
    """True for demo mode, False for live mode, None when the caller did not say (sees everything)."""
    value = (request.headers.get(HEADER) or "").strip().lower()
    if value == "demo":
        return True
    if value in {"live", "production"}:
        return False
    return None


def run_is_demo(meta: dict) -> bool:
    if meta.get("sample") or meta.get("mode") == "scripted":
        return True
    if meta.get("demo") is not None:
        return bool(meta["demo"])
    return str(meta.get("target") or "") in EXAMPLE_CONTRACTS


def session_is_demo(meta: dict) -> bool:
    if meta.get("kind") in {"drill", "firewall-drill"}:
        return True
    if meta.get("demo") is not None:
        return bool(meta["demo"])
    return bool(meta.get("sandbox"))


def request_is_demo(card: dict) -> bool:
    if str(card.get("repo") or "").startswith("fixture:"):
        return True
    return bool(card.get("demo"))


def deployment_is_demo(deployment: dict | None) -> bool:
    return bool(deployment and deployment.get("sandbox"))


def only(items: Iterable[dict], demo: bool | None, is_demo: Callable[[dict], bool]) -> list[dict]:
    """The items of one mode, each marked with `demo`. `demo` None keeps them all."""
    out = []
    for item in items:
        flag = is_demo(item)
        if demo is None or flag == demo:
            out.append({**item, "demo": flag})
    return out
