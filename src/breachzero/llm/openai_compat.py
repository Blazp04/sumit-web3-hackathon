"""Adapter for any endpoint that speaks the OpenAI chat-completions protocol.

That covers OpenRouter, OpenAI, DeepSeek, Together, Groq, vLLM, Ollama, LM Studio and most
self-hosted gateways. The adapter is plain HTTP on purpose: there is no vendor SDK to pin, and
nothing in it knows which vendor is on the other end. Vendor quirks go into AI_EXTRA_HEADERS
and AI_EXTRA_BODY, not into this file.
"""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator

import httpx

from breachzero.llm.base import LLMProvider, UsageLedger
from breachzero.llm.config import LLMSettings
from breachzero.llm.errors import (AuthenticationError, ConfigurationError, ContextLengthError, LLMError,
                                   LLMTimeoutError, MalformedResponseError, ModelNotFoundError,
                                   ProviderUnavailableError, RateLimitError, ToolCallParseError)
from breachzero.llm.types import Capabilities, CompletionRequest, LLMResponse, Message, StreamChunk, ToolCall, Usage

_CONTEXT_HINTS = ("context length", "context_length", "maximum context", "too many tokens", "context window",
                  "prompt is too long", "reduce the length")
_MODEL_HINTS = ("model not found", "no such model", "does not exist", "not a valid model", "unknown model",
                "model_not_found", "no endpoints found", "invalid model")
_FINISH = {"stop": "stop", "length": "length", "tool_calls": "tool_calls", "function_call": "tool_calls",
           "content_filter": "content_filter", "end_turn": "stop"}


class OpenAICompatibleProvider(LLMProvider):
    name = "openai-compatible"

    def __init__(self, settings: LLMSettings, ledger: UsageLedger | None = None,
                 transport: httpx.AsyncBaseTransport | None = None):
        if not settings.base_url:
            raise ConfigurationError("AI_BASE_URL is required for the OpenAI-compatible adapter")
        if not settings.api_key and not settings.is_local:
            raise ConfigurationError("AI_API_KEY is required for a hosted endpoint")
        self.external = not settings.is_local
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        super().__init__(settings, ledger)

    def _declare_capabilities(self) -> Capabilities:
        # The protocol defines all of these; whether a given model honours them is the operator's
        # knowledge, expressed through AI_ENABLE_*. JSON-schema enforcement is opt-in because
        # many compatible servers accept the field and ignore it.
        return Capabilities(tool_calling=True, streaming=True, structured_output=True, json_schema=False,
                            sampling_params=True)

    # ------------------------------------------------------------------ transport
    def _http(self) -> httpx.AsyncClient:
        # One client per event loop: the agent runs each job in its own loop.
        if self._client is None or self._client.is_closed:
            headers = {"content-type": "application/json", **self.settings.extra_headers}
            if self.settings.api_key:
                headers["authorization"] = f"Bearer {self.settings.api_key.get_secret_value()}"
            self._client = httpx.AsyncClient(base_url=self.settings.base_url, headers=headers,
                                             timeout=httpx.Timeout(self.settings.timeout, connect=10.0),
                                             transport=self._transport)
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    # ------------------------------------------------------------------ request
    @staticmethod
    def _wire_messages(messages: list[Message]) -> list[dict]:
        out = []
        for m in messages:
            if m.role == "tool":
                out.append({"role": "tool", "tool_call_id": m.tool_call_id, "content": m.content})
            elif m.role == "assistant" and m.tool_calls:
                out.append({"role": "assistant", "content": m.content or None, "tool_calls": [
                    {"id": c.id, "type": "function",
                     "function": {"name": c.name, "arguments": json.dumps(c.arguments)}} for c in m.tool_calls]})
            else:
                out.append({"role": m.role, "content": m.content})
        return out

    def _payload(self, req: CompletionRequest, stream: bool) -> dict:
        body: dict = {"model": req.model, "messages": self._wire_messages(req.messages),
                      "max_tokens": req.max_tokens}
        if req.temperature is not None:
            body["temperature"] = req.temperature
        if req.tools:
            body["tools"] = [{"type": "function", "function": {"name": t.name, "description": t.description,
                                                               "parameters": t.parameters}} for t in req.tools]
            body["tool_choice"] = req.tool_choice
        fmt = req.response_format
        if fmt and fmt["mode"] == "json_schema":
            body["response_format"] = {"type": "json_schema", "json_schema": {
                "name": fmt["name"], "schema": fmt["schema"], "strict": True}}
        elif fmt and fmt["mode"] == "json_object":
            body["response_format"] = {"type": "json_object"}
        if stream:
            body["stream"] = True
            body["stream_options"] = {"include_usage": True}
        body.update(self.settings.extra_body)
        return body

    # ------------------------------------------------------------------ errors
    def _error(self, status: int, body: object, headers: httpx.Headers | None = None) -> LLMError:
        err = body.get("error") if isinstance(body, dict) else None
        if isinstance(err, dict):
            message, code = str(err.get("message") or err), str(err.get("code") or err.get("type") or "")
        else:
            message, code = str(err or body)[:500], ""
        text = f"{code} {message}".lower()
        kw = {"provider": self.name, "status": status}
        if status in (401, 403):
            return AuthenticationError(f"the provider rejected the credentials: {message}", **kw)
        if any(h in text for h in _CONTEXT_HINTS):
            return ContextLengthError(f"the request exceeds the model's context window: {message}", **kw)
        if status == 404 or any(h in text for h in _MODEL_HINTS):
            return ModelNotFoundError(f"the provider does not serve this model: {message}", **kw)
        if status == 429:
            retry = None
            try:
                retry = float(headers.get("retry-after")) if headers and headers.get("retry-after") else None
            except ValueError:
                retry = None
            return RateLimitError(f"rate limited: {message}", retry_after=retry, **kw)
        if status == 408:
            return LLMTimeoutError(f"the provider timed out: {message}", **kw)
        if status >= 500:
            return ProviderUnavailableError(f"provider error {status}: {message}", **kw)
        return LLMError(f"provider rejected the request ({status}): {message}", **kw)

    async def _post(self, payload: dict) -> httpx.Response:
        try:
            return await self._http().post("/chat/completions", json=payload)
        except httpx.TimeoutException as e:
            raise LLMTimeoutError(f"no answer within {self.settings.timeout:.0f}s", provider=self.name) from e
        except httpx.TransportError as e:
            raise ProviderUnavailableError(f"could not reach the provider: {type(e).__name__}",
                                           provider=self.name) from e

    # ------------------------------------------------------------------ response
    def _tool_calls(self, raw: list | None) -> list[ToolCall]:
        calls = []
        for i, c in enumerate(raw or []):
            fn = c.get("function") or {}
            args = fn.get("arguments")
            if isinstance(args, str):
                try:
                    args = json.loads(args) if args.strip() else {}
                except json.JSONDecodeError as e:
                    raise ToolCallParseError(f"tool call {fn.get('name')!r} has arguments that are not JSON: {e}",
                                             provider=self.name) from e
            if not isinstance(args, dict) or not fn.get("name"):
                raise ToolCallParseError(f"tool call {fn.get('name')!r} is not a named call with an object "
                                         "of arguments", provider=self.name)
            calls.append(ToolCall(id=str(c.get("id") or f"call_{i}"), name=str(fn["name"]), arguments=args))
        return calls

    @staticmethod
    def _usage(raw: dict | None) -> tuple[Usage, float | None]:
        raw = raw or {}
        details = raw.get("prompt_tokens_details") or {}
        cost = raw.get("cost")
        return (Usage(input_tokens=int(raw.get("prompt_tokens") or 0),
                      output_tokens=int(raw.get("completion_tokens") or 0),
                      cached_input_tokens=int(details.get("cached_tokens") or 0)),
                float(cost) if isinstance(cost, (int, float)) else None)

    def _parse(self, data: object, request_id: str | None) -> LLMResponse:
        if not isinstance(data, dict):
            raise MalformedResponseError("the provider did not return a JSON object", provider=self.name)
        if "error" in data and not data.get("choices"):  # some gateways report errors with HTTP 200
            err = data["error"] if isinstance(data["error"], dict) else {}
            raise self._error(int(err.get("code") or 502) if str(err.get("code", "")).isdigit() else 502, data)
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise MalformedResponseError("the response has no choices", provider=self.name)
        msg = choices[0].get("message") or {}
        content = msg.get("content")
        if isinstance(content, list):  # content parts
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
        calls = self._tool_calls(msg.get("tool_calls"))
        usage, cost = self._usage(data.get("usage"))
        finish = _FINISH.get(str(choices[0].get("finish_reason") or "stop"), "stop")
        if msg.get("refusal") and not content:
            content, finish = str(msg["refusal"]), "refusal"
        return LLMResponse(text=content or "", tool_calls=calls, finish_reason="tool_calls" if calls else finish,
                           usage=usage, cost_usd=cost, provider=self.name, model=str(data.get("model") or ""),
                           request_id=request_id or data.get("id"))

    async def _complete(self, req: CompletionRequest) -> LLMResponse:
        t0 = time.monotonic()
        resp = await self._post(self._payload(req, stream=False))
        try:
            data = resp.json()
        except ValueError:
            data = None
        if resp.status_code >= 400:
            raise self._error(resp.status_code, data if data is not None else resp.text[:300], resp.headers)
        if data is None:
            raise MalformedResponseError("the provider did not return JSON", provider=self.name)
        res = self._parse(data, resp.headers.get("x-request-id"))
        res.latency_ms = int((time.monotonic() - t0) * 1000)
        return res

    async def _stream(self, req: CompletionRequest) -> AsyncIterator[StreamChunk]:
        text: list[str] = []
        calls: dict[int, dict] = {}
        finish, usage, cost, model, request_id = "stop", Usage(), None, "", None
        try:
            async with self._http().stream("POST", "/chat/completions", json=self._payload(req, True)) as resp:
                if resp.status_code >= 400:
                    raw = await resp.aread()
                    try:
                        body = json.loads(raw)
                    except ValueError:
                        body = raw.decode(errors="replace")[:300]
                    raise self._error(resp.status_code, body, resp.headers)
                request_id = resp.headers.get("x-request-id")
                async for line in resp.aiter_lines():
                    if not line.startswith("data:"):
                        continue  # comments and keep-alives
                    data = line[5:].strip()
                    if data == "[DONE]":
                        break
                    try:
                        ev = json.loads(data)
                    except json.JSONDecodeError as e:
                        raise MalformedResponseError(f"bad stream event: {e}", provider=self.name) from e
                    if ev.get("error"):
                        raise self._error(502, ev)
                    model = ev.get("model") or model
                    if ev.get("usage"):
                        usage, cost = self._usage(ev["usage"])
                    for choice in ev.get("choices") or []:
                        delta = choice.get("delta") or {}
                        if delta.get("content"):
                            text.append(delta["content"])
                            yield StreamChunk(text=delta["content"])
                        for tc in delta.get("tool_calls") or []:
                            slot = calls.setdefault(int(tc.get("index", 0)), {"id": None, "name": "", "args": ""})
                            fn = tc.get("function") or {}
                            slot["id"] = tc.get("id") or slot["id"]
                            slot["name"] += fn.get("name") or ""
                            slot["args"] += fn.get("arguments") or ""
                        if choice.get("finish_reason"):
                            finish = _FINISH.get(choice["finish_reason"], "stop")
        except httpx.TimeoutException as e:
            raise LLMTimeoutError(f"the stream stalled for {self.settings.timeout:.0f}s", provider=self.name) from e
        except httpx.TransportError as e:
            raise ProviderUnavailableError(f"the stream was interrupted: {type(e).__name__}",
                                           provider=self.name) from e
        tool_calls = self._tool_calls([{"id": c["id"], "function": {"name": c["name"], "arguments": c["args"]}}
                                       for _, c in sorted(calls.items())])
        yield StreamChunk(response=LLMResponse(
            text="".join(text), tool_calls=tool_calls, finish_reason="tool_calls" if tool_calls else finish,
            usage=usage, cost_usd=cost, provider=self.name, model=model, request_id=request_id))
