"""Monitoring walkthrough on a local sandbox chain.

Deploys the demo CommunityVault to a fresh Anvil node, starts the BreachZero monitor, then
generates normal user traffic followed by several suspicious patterns. Everything happens
on the local chain (127.0.0.1, chain id 31337).

    .venv/bin/python examples/monitor_demo.py
"""

from __future__ import annotations

import collections
import datetime as dt

from rich.console import Console
from rich.table import Table

from breachzero import events
from breachzero.monitor.drill import run_drill
from breachzero.monitor.responder import Responder
from breachzero.sandbox.workspace import ROOT

console = Console()


def main() -> None:
    run_dir = ROOT / "runs" / f"monitor-demo-{dt.datetime.now():%Y%m%d-%H%M%S}"

    def narrate(type: str, data: dict) -> None:
        if type == "drill.step":
            console.print(f"[bold]{data.get('phase', '')}[/] • {data['label']}")

    def respond(mon, vault) -> None:
        console.rule("Incident response (sandbox, dry run)")
        console.print("On the sandbox chain the responder may act directly; on any live chain the same call "
                      "requires an authorization file plus an interactive operator confirmation.")
        Responder(mon.cfg.rpc).execute(vault, "pause()", dry_run=True)
        console.rule("Traffic")

    with events.capture(narrate):
        mon = run_drill(run_dir, on_ready=respond)

    by_det = collections.Counter((a.detector, a.severity.value) for a in mon.alerts)
    table = Table("detector", "severity", "alerts")
    for (d, s), n in sorted(by_det.items()):
        table.add_row(d, s, str(n))
    console.print(table)
    console.print(f"{len(mon.alerts)} alerts written to {run_dir / 'alerts.jsonl'}")


if __name__ == "__main__":
    main()
