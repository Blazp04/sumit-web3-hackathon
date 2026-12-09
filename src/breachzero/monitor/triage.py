"""Optional AI triage of monitoring alerts (Claude, structured JSON output)."""

from __future__ import annotations

import json

from breachzero.models import Alert

SCHEMA = {
    "type": "object",
    "properties": {
        "likely_malicious": {"type": "boolean"},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        "assessment": {"type": "string"},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["likely_malicious", "confidence", "assessment", "recommended_actions"],
    "additionalProperties": False,
}

SYSTEM = ("You are an on-chain incident triage analyst. Given one alert produced by deterministic detectors "
          "watching a deployed smart contract, assess how likely it reflects malicious activity versus normal "
          "operations, explain the reasoning briefly using only the evidence provided, and list concrete defensive "
          "next steps for the contract's operators. Never recommend actions that touch third-party assets.")


class AlertTriage:
    def __init__(self, model: str = "claude-opus-5-5"):
        import anthropic

        self.client = anthropic.Anthropic()
        self.model = model

    def assess(self, alert: Alert) -> None:
        try:
            msg = self.client.beta.messages.create(
                model=self.model, max_tokens=4000, system=SYSTEM,
                messages=[{"role": "user", "content": json.dumps(json.loads(alert.model_dump_json()), indent=1)}],
                output_config={"effort": "low", "format": {"type": "json_schema", "schema": SCHEMA}},
                betas=["server-side-fallback-2026-07-01"], fallbacks="default",
            )
            if msg.stop_reason == "refusal":
                alert.llm_triage = "triage unavailable (model declined)"
                return
            text = next(b.text for b in msg.content if b.type == "text")
            data = json.loads(text)
            alert.llm_triage = (f"{'likely malicious' if data['likely_malicious'] else 'possibly benign'} "
                                f"({data['confidence']} confidence): {data['assessment']}")
            alert.recommended_actions = list(dict.fromkeys(alert.recommended_actions + data["recommended_actions"]))
        except Exception as e:
            alert.llm_triage = f"triage failed: {type(e).__name__}"
