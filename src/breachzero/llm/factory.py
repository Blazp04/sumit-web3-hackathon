"""Builds the configured provider. The only place that knows which adapters exist."""

from __future__ import annotations

from collections.abc import Callable

from breachzero.llm.base import LLMProvider, UsageLedger
from breachzero.llm.config import LLMSettings
from breachzero.llm.errors import ConfigurationError

Builder = Callable[[LLMSettings, UsageLedger | None], LLMProvider]


def _openai_compatible(settings: LLMSettings, ledger: UsageLedger | None) -> LLMProvider:
    from breachzero.llm.openai_compat import OpenAICompatibleProvider

    if not settings.model_for():
        raise ConfigurationError("AI_MODEL is required")
    return OpenAICompatibleProvider(settings, ledger)


def _anthropic(settings: LLMSettings, ledger: UsageLedger | None) -> LLMProvider:
    from breachzero.llm.anthropic_adapter import AnthropicProvider

    return AnthropicProvider(settings, ledger)


def _scripted(settings: LLMSettings, ledger: UsageLedger | None) -> LLMProvider:
    from breachzero.aiagent.scripted import demo_playbook
    from breachzero.llm.scripted import ScriptedProvider

    return ScriptedProvider(settings, ledger, playbook=demo_playbook())


_ADAPTERS: dict[str, Builder] = {
    "openai-compatible": _openai_compatible,
    "anthropic": _anthropic,
    "scripted": _scripted,
}


def register_adapter(name: str, builder: Builder) -> None:
    """Add a provider adapter without touching the agent (`AI_PROVIDER=<name>` then selects it)."""
    from breachzero.llm import config

    _ADAPTERS[name] = builder
    config._ALIASES.setdefault(name, name)


def build_provider(settings: LLMSettings | None = None, ledger: UsageLedger | None = None) -> LLMProvider:
    settings = settings or LLMSettings.from_env()
    builder = _ADAPTERS.get(settings.provider)
    if builder is None:
        raise ConfigurationError(f"no adapter for AI_PROVIDER={settings.provider!r}; known: {sorted(_ADAPTERS)}")
    return builder(settings, ledger)
