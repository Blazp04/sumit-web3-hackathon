"""What may be sent to the configured LLM provider.

Findings about unpatched contracts are sensitive, and a hosted model is a third party. The
default is therefore the minimum a model needs to classify a finding: its title, category,
severity, the names of the affected functions, and the registered invariants (which are public).

Two things widen that, and both need an operator switch *and* the project controller's consent
recorded on the request:

* source code            AI_SEND_SOURCE_CONTEXT=true   + consent `source`
* exploit details        AI_SEND_EXPLOIT_CONTEXT=true  + consent `exploit`
  (the finding's description, reproduction steps, evidence, and per-step execution feedback)

A provider that runs on this machine (a loopback endpoint, or the scripted stand-in) is not a
third party, so neither restriction applies to it.

One category is never sent to any model, whatever the configuration: the private witness. That
is the scenario salt, the encoded transactions, proof bytes and prover metrics. The agent's
tools hand a model only the outcome of an execution, never these values, and `scrub` removes any
registered secret from outbound text as a last line of defence.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping

from pydantic import BaseModel

SOURCE, EXPLOIT = "source", "exploit"


def _flag(env: Mapping[str, str], key: str) -> bool:
    return (env.get(key) or "").strip().lower() in {"1", "true", "yes", "on"}


class DataPolicy(BaseModel):
    provider_external: bool
    operator_source: bool = False
    operator_exploit: bool = False
    consent_source: bool = False
    consent_exploit: bool = False

    @classmethod
    def build(cls, *, provider_external: bool, consent: Mapping[str, object] | None = None,
              env: Mapping[str, str] | None = None) -> "DataPolicy":
        env = os.environ if env is None else env
        consent = consent or {}
        return cls(provider_external=provider_external,
                   operator_source=_flag(env, "AI_SEND_SOURCE_CONTEXT"),
                   operator_exploit=_flag(env, "AI_SEND_EXPLOIT_CONTEXT"),
                   consent_source=bool(consent.get(SOURCE)), consent_exploit=bool(consent.get(EXPLOIT)))

    def allows(self, kind: str) -> bool:
        if not self.provider_external:
            return True
        if kind == SOURCE:
            return self.operator_source and self.consent_source
        if kind == EXPLOIT:
            return self.operator_exploit and self.consent_exploit
        return False

    def why_not(self, kind: str) -> str:
        if self.allows(kind):
            return ""
        op = self.operator_source if kind == SOURCE else self.operator_exploit
        co = self.consent_source if kind == SOURCE else self.consent_exploit
        var = "AI_SEND_SOURCE_CONTEXT" if kind == SOURCE else "AI_SEND_EXPLOIT_CONTEXT"
        missing = [m for m, ok in ((f"the operator setting {var}=true", op),
                                   (f"the controller's consent to share {kind} context", co)) if not ok]
        return f"sharing {kind} context with the hosted model needs " + " and ".join(missing)

    def describe(self) -> dict:
        return {"provider_external": self.provider_external, "source_context": self.allows(SOURCE),
                "exploit_context": self.allows(EXPLOIT), "witness": False,
                "notes": [n for n in (self.why_not(SOURCE), self.why_not(EXPLOIT)) if n]}


_HEX32 = re.compile(r"0x[0-9a-fA-F]{64}\b")


def scrub(text: str, secrets: set[str]) -> str:
    """Remove registered secrets (salts, encoded calldata, proof bytes) from outbound text."""
    if not text or not secrets:
        return text
    for secret in sorted(secrets, key=len, reverse=True):
        if secret and len(secret) >= 10:
            text = re.sub(re.escape(secret), "[redacted]", text, flags=re.IGNORECASE)
            bare = secret[2:] if secret.startswith("0x") else secret
            if len(bare) >= 16:
                text = re.sub(re.escape(bare), "[redacted]", text, flags=re.IGNORECASE)
    return text
