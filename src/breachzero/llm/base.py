"""The provider interface the agent talks to.

`LLMProvider` owns everything that is the same for every vendor: capability checks, the retry
policy, schema validation of structured results, and the usage ledger. An adapter only
translates one request and one response (`_complete`, `_stream`).

Two rules are enforced here rather than left to callers:

* a capability the provider lacks is never faked. It is either replaced by a named fallback
  (recorded in `LLMResponse.structured_mode`) or rejected with `UnsupportedCapabilityError`;
* a structured result is validated against its pydantic schema even when the provider claims to
  enforce the schema itself.
"""

from __future__ import annotations

import abc
import asyncio
import json
import logging
import random
import re
import time
from collections.abc import AsyncIterator, Callable
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from breachzero.llm.config import LLMSettings
from breachzero.llm.errors import (ConfigurationError, LLMError, MalformedResponseError, RefusalError,
                                   UnsupportedCapabilityError)
from breachzero.llm.types import (Capabilities, CompletionRequest, LLMCallRecord, LLMResponse, Message,
                                  StreamChunk, ToolSpec)

log = logging.getLogger("breachzero.llm")
T = TypeVar("T", bound=BaseModel)

_FENCE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL)


def inline_schema(model: type[BaseModel]) -> dict:
    """A pydantic model's JSON Schema with `$ref`s inlined: tool and response schemas must be
    self-contained for every provider."""
    schema = model.model_json_schema()
    defs = schema.pop("$defs", {})

    def walk(node, in_properties=False):
        if isinstance(node, dict):
            if in_properties:  # keys are field names here; a field may itself be called "title"
                return {k: walk(v) for k, v in node.items()}
            if "$ref" in node:
                target = dict(defs[node["$ref"].split("/")[-1]])
                return walk({**target, **{k: v for k, v in node.items() if k != "$ref"}})
            return {k: walk(v, in_properties=(k == "properties")) for k, v in node.items() if k != "title"}
        if isinstance(node, list):
            return [walk(x) for x in node]
        return node

    return walk(schema)


# Keywords strict JSON-schema modes commonly reject. They are dropped from what is sent to the
# provider only: the reply is still validated locally against the full pydantic model.
_UNENFORCED = {"default", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "minLength", "maxLength",
               "pattern", "minItems", "maxItems", "format", "multipleOf"}


def strict_schema(schema, _in_properties: bool = False):
    """The form strict JSON-schema modes ask for: every object closed, all keys required, and no
    value constraints the server cannot enforce."""
    if isinstance(schema, dict):
        if _in_properties:  # keys are field names here, not schema keywords
            return {k: strict_schema(v) for k, v in schema.items()}
        out = {k: strict_schema(v, k == "properties") for k, v in schema.items() if k not in _UNENFORCED}
        if out.get("type") == "object" and "properties" in out:
            out["additionalProperties"] = False
            out["required"] = list(out["properties"])
        return out
    if isinstance(schema, list):
        return [strict_schema(x) for x in schema]
    return schema


def extract_json(text: str) -> object:
    """Parse the JSON document in a model reply, tolerating a code fence or surrounding prose."""
    text = (text or "").strip()
    m = _FENCE.match(text)
    if m:
        text = m.group(1)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            return json.loads(text[start:end + 1])
        raise


class UsageLedger:
    """Per-run record of every provider call: who answered, how long it took, what it cost."""

    def __init__(self, sink: Callable[[LLMCallRecord], None] | None = None):
        self.records: list[LLMCallRecord] = []
        self._sink = sink

    def add(self, record: LLMCallRecord) -> None:
        self.records.append(record)
        if self._sink:
            try:
                self._sink(record)
            except Exception:  # accounting must never break a run
                log.exception("usage sink failed")

    def summary(self) -> dict:
        costs = [r.cost_usd for r in self.records if r.cost_usd is not None]
        models: dict[str, int] = {}
        for r in self.records:
            models[f"{r.provider}:{r.model}"] = models.get(f"{r.provider}:{r.model}", 0) + 1
        return {
            "calls": len(self.records), "failed": sum(not r.ok for r in self.records),
            "input_tokens": sum(r.input_tokens for r in self.records),
            "output_tokens": sum(r.output_tokens for r in self.records),
            "latency_ms": sum(r.latency_ms for r in self.records),
            "estimated_cost_usd": round(sum(costs), 6) if costs else None,
            "cost_complete": len(costs) == len(self.records),
            "models": models,
        }


class LLMProvider(abc.ABC):
    #: adapter name, recorded with every result
    name: str = "provider"
    #: whether requests leave this machine. Drives the data-minimisation policy.
    external: bool = True

    def __init__(self, settings: LLMSettings, ledger: UsageLedger | None = None):
        self.settings = settings
        self.ledger = ledger or UsageLedger()
        self.capabilities = self._narrow(self._declare_capabilities())

    # ------------------------------------------------------------------ adapter surface
    @abc.abstractmethod
    def _declare_capabilities(self) -> Capabilities:
        """What this adapter can do before the operator's switches are applied."""

    @abc.abstractmethod
    async def _complete(self, req: CompletionRequest) -> LLMResponse: ...

    async def _stream(self, req: CompletionRequest) -> AsyncIterator[StreamChunk]:
        raise UnsupportedCapabilityError("streaming", provider=self.name)
        yield  # pragma: no cover  (makes this an async generator)

    async def aclose(self) -> None:
        """Release network resources."""

    # ------------------------------------------------------------------ configuration
    def _narrow(self, caps: Capabilities) -> Capabilities:
        s = self.settings
        return caps.model_copy(update={
            "tool_calling": caps.tool_calling and s.enable_tool_calling,
            "streaming": caps.streaming and s.enable_streaming,
            "structured_output": caps.structured_output and s.enable_structured_output,
            "json_schema": (caps.json_schema if s.enable_json_schema is None else s.enable_json_schema)
                           and s.enable_structured_output,
            "vision": caps.vision and s.enable_vision,
            "max_context_tokens": s.max_context_tokens or caps.max_context_tokens,
            "max_output_tokens": min(x for x in (caps.max_output_tokens, s.max_tokens) if x),
        })

    def with_ledger(self, ledger: UsageLedger) -> "LLMProvider":
        """The same provider recording into another ledger (one ledger per agent run)."""
        clone = object.__new__(type(self))
        clone.__dict__.update(self.__dict__)
        clone.ledger = ledger
        return clone

    def _request(self, messages: list[Message], *, task: str, model: str | None, temperature: float | None,
                 max_tokens: int | None, **extra) -> CompletionRequest:
        resolved = model or self.settings.model_for(task)
        if not resolved:
            raise ConfigurationError("no model is configured: set AI_MODEL", provider=self.name)
        return CompletionRequest(
            model=resolved, messages=messages, task=task,
            temperature=(self.settings.temperature if temperature is None else temperature)
            if self.capabilities.sampling_params else None,
            max_tokens=min(max_tokens or self.settings.max_tokens, self.capabilities.max_output_tokens
                           or self.settings.max_tokens),
            **extra)

    # ------------------------------------------------------------------ retries and accounting
    async def _call(self, req: CompletionRequest, kind: str) -> LLMResponse:
        attempts = max(1, self.settings.max_retries + 1)
        started = time.monotonic()
        for attempt in range(1, attempts + 1):
            try:
                res = await self._complete(req)
            except LLMError as e:
                e.provider, e.model = e.provider or self.name, e.model or req.model
                if e.retryable and attempt < attempts:
                    delay = e.retry_after if e.retry_after is not None else min(30.0, 2 ** (attempt - 1))
                    delay = min(delay, 60.0) + random.uniform(0, 0.25)
                    log.warning("%s %s failed (%s), retry %d/%d in %.1fs", self.name, kind, e.code, attempt,
                                attempts - 1, delay)
                    await asyncio.sleep(delay)
                    continue
                self._record(req, kind, None, e, attempt, started)
                raise
            res.provider = res.provider or self.name
            res.model = res.model or req.model
            res.latency_ms = res.latency_ms or int((time.monotonic() - started) * 1000)
            self._price(res)
            self._record(req, kind, res, None, attempt, started)
            if res.finish_reason == "refusal":
                raise RefusalError(res.text or "the model declined this request", provider=self.name,
                                   model=res.model)
            return res
        raise AssertionError("unreachable")  # pragma: no cover

    def _price(self, res: LLMResponse) -> None:
        if res.cost_usd is not None:
            res.cost_source = "provider"
            return
        from breachzero.llm.pricing import estimate

        res.cost_usd = estimate(self.settings, res.model, res.usage)
        res.cost_source = "estimate" if res.cost_usd is not None else "unknown"

    def _record(self, req: CompletionRequest, kind: str, res: LLMResponse | None, err: LLMError | None,
                attempts: int, started: float) -> None:
        self.ledger.add(LLMCallRecord(
            provider=self.name, model=(res.model if res else req.model), task=req.task, kind=kind,
            ok=err is None, error_code=err.code if err else None, attempts=attempts,
            input_tokens=res.usage.input_tokens if res else 0,
            output_tokens=res.usage.output_tokens if res else 0,
            latency_ms=int((time.monotonic() - started) * 1000),
            cost_usd=res.cost_usd if res else None, cost_source=res.cost_source if res else "unknown",
            structured_mode=res.structured_mode if res else None,
            finish_reason=res.finish_reason if res else None, at=time.time()))

    # ------------------------------------------------------------------ public interface
    async def generate(self, messages: list[Message], *, task: str = "default", model: str | None = None,
                       temperature: float | None = None, max_tokens: int | None = None) -> LLMResponse:
        return await self._call(self._request(messages, task=task, model=model, temperature=temperature,
                                              max_tokens=max_tokens), "generate")

    async def generate_with_tools(self, messages: list[Message], tools: list[ToolSpec], *,
                                  tool_choice: str = "auto", task: str = "default", model: str | None = None,
                                  temperature: float | None = None, max_tokens: int | None = None) -> LLMResponse:
        if not self.capabilities.tool_calling:
            raise UnsupportedCapabilityError("tool calling", provider=self.name,
                                             model=model or self.settings.model_for(task))
        return await self._call(self._request(messages, task=task, model=model, temperature=temperature,
                                              max_tokens=max_tokens, tools=tools, tool_choice=tool_choice), "tools")

    async def generate_structured(self, messages: list[Message], schema: type[T], *, task: str = "default",
                                  model: str | None = None, temperature: float | None = None,
                                  max_tokens: int | None = None, allow_fallback: bool = True,
                                  max_repairs: int = 2) -> tuple[T, LLMResponse]:
        """Return an instance of `schema`.

        Strategy, strongest first: server-enforced JSON schema, JSON-object mode, then plain
        prompting. The last two are fallbacks and only used when `allow_fallback` is true. Whatever
        the mode, the reply is validated locally and the model gets `max_repairs` chances to fix a
        reply that does not validate.
        """
        json_schema = inline_schema(schema)
        caps = self.capabilities
        if caps.json_schema:
            mode, fmt = "json_schema", {"mode": "json_schema", "name": schema.__name__,
                                        "schema": strict_schema(json_schema)}
        elif not allow_fallback:
            raise UnsupportedCapabilityError("JSON schema enforcement", provider=self.name,
                                             model=model or self.settings.model_for(task))
        elif caps.structured_output:
            mode, fmt = "json_object", {"mode": "json_object"}
        else:
            mode, fmt = "prompt", None

        convo = list(messages)
        if mode != "json_schema":
            convo.append(Message.user(
                "Reply with one JSON object and nothing else. It must validate against this JSON Schema:\n"
                + json.dumps(json_schema, separators=(",", ":"))))
        last_error = ""
        for _ in range(max_repairs + 1):
            req = self._request(convo, task=task, model=model, temperature=temperature, max_tokens=max_tokens,
                                response_format=fmt)
            res = await self._call(req, "structured")
            res.structured_mode = mode
            try:
                if res.finish_reason == "length":
                    raise ValueError("the reply was cut off by the output limit")
                return schema.model_validate(extract_json(res.text)), res
            except (json.JSONDecodeError, ValidationError, ValueError) as e:
                last_error = str(e)[:1500]
                convo = [*convo, res.as_message(), Message.user(
                    "That reply was not valid. Fix it and reply with the corrected JSON object only.\n"
                    f"Problem: {last_error}")]
        raise MalformedResponseError(f"no valid {schema.__name__} after {max_repairs + 1} attempts: {last_error}",
                                     provider=self.name, model=model or self.settings.model_for(task))

    async def stream(self, messages: list[Message], *, task: str = "default", model: str | None = None,
                     temperature: float | None = None, max_tokens: int | None = None,
                     allow_fallback: bool = True) -> AsyncIterator[StreamChunk]:
        """Text deltas, then a final chunk with the complete response.

        Without streaming support the fallback is one ordinary request delivered as a single chunk;
        pass `allow_fallback=False` to get `UnsupportedCapabilityError` instead. A stream is not
        retried once it has started producing text.
        """
        req = self._request(messages, task=task, model=model, temperature=temperature, max_tokens=max_tokens)
        if not self.capabilities.streaming:
            if not allow_fallback:
                raise UnsupportedCapabilityError("streaming", provider=self.name, model=req.model)
            res = await self._call(req, "generate")
            yield StreamChunk(text=res.text)
            yield StreamChunk(response=res)
            return
        started = time.monotonic()
        try:
            async for chunk in self._stream(req):
                if chunk.response is not None:
                    res = chunk.response
                    res.provider, res.model = res.provider or self.name, res.model or req.model
                    res.latency_ms = int((time.monotonic() - started) * 1000)
                    self._price(res)
                    self._record(req, "stream", res, None, 1, started)
                yield chunk
        except LLMError as e:
            e.provider, e.model = e.provider or self.name, e.model or req.model
            self._record(req, "stream", None, e, 1, started)
            raise
