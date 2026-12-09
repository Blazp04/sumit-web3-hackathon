"""Cost estimates for the usage ledger.

Order of trust: a cost the provider reports itself (OpenRouter does), then the operator's
AI_PRICE_* settings, then the small table below. An unknown price stays unknown: the ledger
reports `None` and `cost_complete: false` rather than a made-up figure.
"""

from __future__ import annotations

from breachzero.llm.config import LLMSettings
from breachzero.llm.types import Usage

# USD per million tokens (input, output). Anthropic first-party list prices; other vendors'
# prices change too often to hardcode, so set AI_PRICE_INPUT_PER_MTOK / AI_PRICE_OUTPUT_PER_MTOK.
_TABLE: dict[str, tuple[float, float]] = {
    "claude-fable-5-2": (8.00, 40.00),
    "claude-opus-5-5": (4.00, 20.00),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-haiku-5-5": (0.10, 0.50),
}


def estimate(settings: LLMSettings, model: str, usage: Usage) -> float | None:
    if settings.price_input_per_mtok is not None and settings.price_output_per_mtok is not None:
        prices = (settings.price_input_per_mtok, settings.price_output_per_mtok)
    else:
        prices = _TABLE.get(model.split("/")[-1])
    if prices is None:
        return None
    return round((usage.input_tokens * prices[0] + usage.output_tokens * prices[1]) / 1_000_000, 6)
