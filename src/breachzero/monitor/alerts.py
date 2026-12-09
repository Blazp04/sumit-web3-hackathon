"""Alert sinks: console, JSONL file, optional webhook (Slack-compatible payload)."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

from rich.console import Console
from rich.panel import Panel

from breachzero.models import Alert, Severity

console = Console()
COLORS = {Severity.CRITICAL: "red", Severity.HIGH: "dark_orange", Severity.MEDIUM: "yellow",
          Severity.LOW: "green", Severity.INFO: "white"}


class AlertSink:
    def __init__(self, path: Path | None, webhook: str | None = None):
        self.path = path
        self.webhook = webhook

    def emit(self, a: Alert) -> None:
        body = (f"[b]{a.suspected_behavior}[/b]\n"
                f"contract {a.contract} · block {a.block_number} · risk {a.risk_score}/100 · detector {a.detector}\n"
                f"tx: {', '.join(a.transactions[:3])}\n"
                f"assessment: {a.risk_assessment}\n"
                f"actions: {'; '.join(a.recommended_actions)}"
                + (f"\nAI triage: {a.llm_triage}" if a.llm_triage else ""))
        console.print(Panel(body, title=f"[{COLORS[a.severity]}]{a.severity.value.upper()}[/] {a.title}",
                            border_style=COLORS[a.severity]))
        if self.path:
            with Path(self.path).open("a") as fh:
                fh.write(a.model_dump_json() + "\n")
        if self.webhook:
            payload = {"text": f"[{a.severity.value.upper()}] {a.title}\n{a.suspected_behavior}\n"
                               f"contract {a.contract} chain {a.chain_id} tx {', '.join(a.transactions[:3])} "
                               f"risk {a.risk_score}/100", "alert": json.loads(a.model_dump_json())}
            try:
                req = urllib.request.Request(self.webhook, data=json.dumps(payload).encode(),
                                             headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=10).read()
            except Exception as e:  # never let alert delivery kill the monitor
                console.print(f"[yellow]webhook delivery failed: {e}[/]")
