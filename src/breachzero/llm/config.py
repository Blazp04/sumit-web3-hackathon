"""LLM settings, read from AI_* environment variables.

Nothing here names a vendor: `AI_PROVIDER` picks an adapter, `AI_BASE_URL` / `AI_API_KEY` /
`AI_MODEL` point it somewhere. Switching from OpenRouter to DeepSeek, OpenAI or a self-hosted
endpoint is a change to those three values and nothing else.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from urllib.parse import urlparse

from pydantic import BaseModel, Field, SecretStr

from breachzero.llm.errors import ConfigurationError

TASKS = ("default", "audit", "remediation", "reporting")

# Spellings an operator might reasonably use for the generic adapter.
_ALIASES = {
    "openai-compatible": "openai-compatible", "openai_compatible": "openai-compatible",
    "openai": "openai-compatible", "openrouter": "openai-compatible", "deepseek": "openai-compatible",
    "anthropic": "anthropic", "claude": "anthropic",
    "scripted": "scripted", "offline": "scripted",
}
# Base URLs filled in when the operator names a vendor instead of the generic adapter.
_DEFAULT_BASE = {
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "deepseek": "https://api.deepseek.com/v1",
}


def _bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = env.get(key)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _opt_bool(env: Mapping[str, str], key: str) -> bool | None:
    raw = env.get(key)
    return None if raw is None or raw.strip() == "" else _bool(env, key, False)


def _num(env: Mapping[str, str], key: str, cast, default):
    raw = env.get(key)
    if raw is None or raw.strip() == "":
        return default
    try:
        return cast(raw)
    except ValueError as e:
        raise ConfigurationError(f"{key}={raw!r} is not a valid number") from e


def _json_obj(env: Mapping[str, str], key: str) -> dict:
    raw = env.get(key)
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ConfigurationError(f"{key} must be a JSON object") from e
    if not isinstance(value, dict):
        raise ConfigurationError(f"{key} must be a JSON object")
    return value


class LLMSettings(BaseModel):
    provider: str = "openai-compatible"
    vendor: str = ""                       # what the operator wrote in AI_PROVIDER, for display
    base_url: str | None = None
    api_key: SecretStr | None = None
    model: str = ""
    task_models: dict[str, str] = Field(default_factory=dict)
    temperature: float = 0.1
    max_tokens: int = 8192
    timeout: float = 120.0
    max_retries: int = 3
    enable_streaming: bool = True
    enable_tool_calling: bool = True
    enable_structured_output: bool = True
    # None = let the adapter decide; an explicit value overrides it either way.
    enable_json_schema: bool | None = None
    enable_vision: bool = False
    max_context_tokens: int | None = None
    extra_headers: dict[str, str] = Field(default_factory=dict)
    extra_body: dict = Field(default_factory=dict)
    price_input_per_mtok: float | None = None
    price_output_per_mtok: float | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "LLMSettings":
        env = os.environ if env is None else env
        vendor = (env.get("AI_PROVIDER") or "openai-compatible").strip().lower()
        if vendor not in _ALIASES:
            raise ConfigurationError(
                f"AI_PROVIDER={vendor!r} is not supported; use one of {sorted(set(_ALIASES.values()))}")
        provider = _ALIASES[vendor]
        key = (env.get("AI_API_KEY") or "").strip()
        task_models = {t: env[f"AI_MODEL_{t.upper()}"].strip() for t in TASKS
                       if (env.get(f"AI_MODEL_{t.upper()}") or "").strip()}
        return cls(
            provider=provider, vendor=vendor,
            base_url=(env.get("AI_BASE_URL") or "").strip().rstrip("/") or _DEFAULT_BASE.get(vendor),
            api_key=SecretStr(key) if key else None,
            model=(env.get("AI_MODEL") or "").strip(),
            task_models=task_models,
            temperature=_num(env, "AI_TEMPERATURE", float, 0.1),
            max_tokens=_num(env, "AI_MAX_TOKENS", int, 8192),
            timeout=_num(env, "AI_TIMEOUT", float, 120.0),
            max_retries=_num(env, "AI_MAX_RETRIES", int, 3),
            enable_streaming=_bool(env, "AI_ENABLE_STREAMING", True),
            enable_tool_calling=_bool(env, "AI_ENABLE_TOOL_CALLING", True),
            enable_structured_output=_bool(env, "AI_ENABLE_STRUCTURED_OUTPUT", True),
            enable_json_schema=_opt_bool(env, "AI_ENABLE_JSON_SCHEMA"),
            enable_vision=_bool(env, "AI_ENABLE_VISION", False),
            max_context_tokens=_num(env, "AI_MAX_CONTEXT_TOKENS", int, None),
            extra_headers={str(k): str(v) for k, v in _json_obj(env, "AI_EXTRA_HEADERS").items()},
            extra_body=_json_obj(env, "AI_EXTRA_BODY"),
            price_input_per_mtok=_num(env, "AI_PRICE_INPUT_PER_MTOK", float, None),
            price_output_per_mtok=_num(env, "AI_PRICE_OUTPUT_PER_MTOK", float, None),
        )

    def model_for(self, task: str = "default") -> str:
        """AI_MODEL_<TASK>, then AI_MODEL_DEFAULT, then AI_MODEL."""
        return self.task_models.get(task) or self.task_models.get("default") or self.model

    @property
    def configured(self) -> bool:
        """Whether a provider can be built at all (it may still fail at request time)."""
        if self.provider == "scripted":
            return True
        if self.provider == "anthropic":
            return bool(self.api_key or os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
        return bool(self.base_url and self.model_for() and (self.api_key or self.is_local))

    @property
    def is_local(self) -> bool:
        """The endpoint is on this machine, so requests do not leave it."""
        from breachzero.policy import is_loopback_url

        return bool(self.base_url) and is_loopback_url(self.base_url)

    def describe(self) -> dict:
        """Safe to show in the UI and in logs: no credentials."""
        host = urlparse(self.base_url).netloc if self.base_url else None
        # Adapters with a built-in default model: shown so the UI never displays an empty name.
        default = {"scripted": "scripted-playbook", "anthropic": "claude-opus-5-5"}.get(self.provider, "")
        return {"provider": self.provider, "vendor": self.vendor or self.provider, "endpoint": host,
                "model": self.model_for() or default,
                "task_models": {t: self.model_for(t) or default for t in TASKS},
                "configured": self.configured, "local": self.is_local,
                "streaming": self.enable_streaming, "tool_calling": self.enable_tool_calling,
                "structured_output": self.enable_structured_output}
