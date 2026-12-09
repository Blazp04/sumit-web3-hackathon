"""Adapter for the Anthropic Messages API, through the official SDK.

Differences from the chat-completions protocol that this adapter absorbs, so the agent does not
have to know about them:

* current Claude models reject `temperature` and forced tool use: sampling parameters are never
  sent, and `tool_choice="required"` is reported as unsupported instead of being downgraded;
* structured output uses `output_config.format` (server-enforced JSON schema);
* an assistant turn can contain thinking blocks that must be replayed unchanged, so the raw
  content of each answer travels in `Message.raw`;
* a safety refusal is a normal response (`stop_reason == "refusal"`), surfaced as `RefusalError`
  by the base class. Server-side fallbacks are requested where the model supports them.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator

from breachzero.llm.base import LLMProvider, UsageLedger
from breachzero.llm.config import LLMSettings
from breachzero.llm.errors import (AuthenticationError, ContextLengthError, LLMError, LLMTimeoutError,
                                   ModelNotFoundError, ProviderUnavailableError, RateLimitError,
                                   UnsupportedCapabilityError)
from breachzero.llm.types import Capabilities, CompletionRequest, LLMResponse, Message, StreamChunk, ToolCall, Usage

DEFAULT_MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"
# Models that accept the server-side `fallbacks` parameter.
_FALLBACK_MODELS = {"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"}
# Above this, a non-streaming request risks the HTTP timeout; the SDK stream helper is used instead.
_STREAM_ABOVE = 16000
_STOP = {"end_turn": "stop", "stop_sequence": "stop", "max_tokens": "length", "tool_use": "tool_calls",
         "refusal": "refusal", "pause_turn": "stop"}


def _get(block, key, default=None):
    return block.get(key, default) if isinstance(block, dict) else getattr(block, key, default)


class AnthropicProvider(LLMProvider):
    name = "anthropic"
    external = True

    def __init__(self, settings: LLMSettings, ledger: UsageLedger | None = None, client=None):
        import anthropic

        self._sdk = anthropic
        if client is None:
            kwargs: dict = {"timeout": settings.timeout, "max_retries": 0}  # retries live in LLMProvider
            if settings.api_key:
                kwargs["api_key"] = settings.api_key.get_secret_value()
            if settings.base_url:
                kwargs["base_url"] = settings.base_url
            client = anthropic.AsyncAnthropic(**kwargs)
        self._client = client
        self._fallbacks = (os.environ.get("AI_ANTHROPIC_FALLBACKS") or "default").strip().lower() != "off"
        if not settings.model:
            settings = settings.model_copy(update={"model": DEFAULT_MODEL})
        super().__init__(settings, ledger)

    def _declare_capabilities(self) -> Capabilities:
        return Capabilities(tool_calling=True, streaming=True, structured_output=True, json_schema=True,
                            sampling_params=False, vision=True, max_context_tokens=1_000_000,
                            max_output_tokens=128_000)

    async def aclose(self) -> None:
        await self._client.close()

    # ------------------------------------------------------------------ request
    @staticmethod
    def _wire(messages: list[Message]) -> tuple[str, list[dict]]:
        system = "\n\n".join(m.content for m in messages if m.role == "system" and m.content)
        out: list[dict] = []
        for m in messages:
            if m.role == "system":
                continue
            if m.role == "tool":
                block = {"type": "tool_result", "tool_use_id": m.tool_call_id, "content": m.content}
                if m.is_error:
                    block["is_error"] = True
                # All results of one assistant turn go back in a single user message.
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list) \
                        and out[-1]["content"] and out[-1]["content"][-1].get("type") == "tool_result":
                    out[-1]["content"].append(block)
                else:
                    out.append({"role": "user", "content": [block]})
            elif m.role == "assistant":
                if m.raw is not None:
                    out.append({"role": "assistant", "content": m.raw})  # unchanged, thinking blocks included
                else:
                    blocks: list[dict] = [{"type": "text", "text": m.content}] if m.content else []
                    blocks += [{"type": "tool_use", "id": c.id, "name": c.name, "input": c.arguments}
                               for c in m.tool_calls]
                    out.append({"role": "assistant", "content": blocks or m.content})
            else:
                out.append({"role": "user", "content": m.content})
        return system, out

    def _params(self, req: CompletionRequest) -> tuple[dict, bool]:
        """Request keyword arguments, and whether the beta endpoint is needed."""
        if req.tool_choice == "required":
            raise UnsupportedCapabilityError("forced tool use", provider=self.name, model=req.model,
                                             message="current Claude models reject forced tool use; ask for the "
                                                     "tool in the prompt or use a structured result instead")
        system, messages = self._wire(req.messages)
        params: dict = {"model": req.model, "max_tokens": req.max_tokens, "messages": messages}
        if system:
            params["system"] = system
        if req.tools:
            params["tools"] = [{"name": t.name, "description": t.description, "input_schema": t.parameters}
                               for t in req.tools]
            params["tool_choice"] = {"type": req.tool_choice}
        extra = dict(self.settings.extra_body)
        output_config = dict(extra.pop("output_config", {}) or {})
        if req.response_format and req.response_format["mode"] == "json_schema":
            output_config["format"] = {"type": "json_schema", "schema": req.response_format["schema"]}
        if output_config:
            params["output_config"] = output_config
        params.update(extra)
        beta = self._fallbacks and req.model in _FALLBACK_MODELS
        if beta:
            params.update(betas=[FALLBACK_BETA], fallbacks="default")
        return params, beta

    # ------------------------------------------------------------------ errors
    def _map(self, e: Exception) -> LLMError:
        sdk, kw = self._sdk, {"provider": self.name, "status": getattr(e, "status_code", None)}
        message = str(getattr(e, "message", "") or e)[:500]
        if isinstance(e, (sdk.AuthenticationError, sdk.PermissionDeniedError)):
            return AuthenticationError(f"Anthropic rejected the credentials: {message}", **kw)
        if isinstance(e, sdk.NotFoundError):
            return ModelNotFoundError(f"Anthropic does not serve this model: {message}", **kw)
        if isinstance(e, sdk.RateLimitError):
            retry = None
            try:
                retry = float(e.response.headers.get("retry-after"))
            except (TypeError, ValueError, AttributeError):
                pass
            return RateLimitError(f"rate limited: {message}", retry_after=retry, **kw)
        if isinstance(e, sdk.BadRequestError):
            if "too long" in message.lower() or "context" in message.lower():
                return ContextLengthError(f"the request exceeds the context window: {message}", **kw)
            return LLMError(f"Anthropic rejected the request: {message}", **kw)
        if isinstance(e, sdk.APITimeoutError):  # subclass of APIConnectionError: test it first
            return LLMTimeoutError(f"no answer within {self.settings.timeout:.0f}s", **kw)
        if isinstance(e, sdk.APIConnectionError):
            return ProviderUnavailableError("could not reach Anthropic", **kw)
        if isinstance(e, sdk.APIStatusError):
            if (e.status_code or 0) >= 500:
                return ProviderUnavailableError(f"Anthropic error {e.status_code}: {message}", **kw)
            return LLMError(f"Anthropic rejected the request ({e.status_code}): {message}", **kw)
        return LLMError(f"Anthropic call failed: {type(e).__name__}: {message}", **kw)

    # ------------------------------------------------------------------ response
    def _parse(self, msg) -> LLMResponse:
        content = list(msg.content or [])
        text = "".join(_get(b, "text", "") for b in content if _get(b, "type") == "text")
        calls = [ToolCall(id=_get(b, "id"), name=_get(b, "name"), arguments=dict(_get(b, "input") or {}))
                 for b in content if _get(b, "type") == "tool_use"]
        stop = msg.stop_reason or "end_turn"
        if stop == "refusal":
            details = getattr(msg, "stop_details", None)
            text = text or f"declined ({getattr(details, 'category', None) or 'policy'})"
        u = msg.usage
        return LLMResponse(
            text=text, tool_calls=calls, finish_reason=_STOP.get(stop, "stop"),
            usage=Usage(input_tokens=int(getattr(u, "input_tokens", 0) or 0),
                        output_tokens=int(getattr(u, "output_tokens", 0) or 0),
                        cached_input_tokens=int(getattr(u, "cache_read_input_tokens", 0) or 0)),
            provider=self.name, model=msg.model, request_id=getattr(msg, "_request_id", None), raw=content)

    async def _complete(self, req: CompletionRequest) -> LLMResponse:
        params, beta = self._params(req)
        api = self._client.beta.messages if beta else self._client.messages
        try:
            if req.max_tokens > _STREAM_ABOVE:
                async with api.stream(**params) as stream:
                    msg = await stream.get_final_message()
            else:
                msg = await api.create(**params)
        except self._sdk.APIError as e:
            raise self._map(e) from e
        return self._parse(msg)

    async def _stream(self, req: CompletionRequest) -> AsyncIterator[StreamChunk]:
        params, beta = self._params(req)
        api = self._client.beta.messages if beta else self._client.messages
        try:
            async with api.stream(**params) as stream:
                async for text in stream.text_stream:
                    yield StreamChunk(text=text)
                msg = await stream.get_final_message()
        except self._sdk.APIError as e:
            raise self._map(e) from e
        yield StreamChunk(response=self._parse(msg))
