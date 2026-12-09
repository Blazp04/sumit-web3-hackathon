"""Provider-neutral request and response types of the LLM layer."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ToolCall(BaseModel):
    id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class Message(BaseModel):
    """One conversation turn. `raw` is opaque provider state (for example Anthropic thinking
    blocks) that an adapter hands back and expects unchanged on the next request; other adapters
    ignore it. It is never logged."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    tool_call_id: str | None = None      # role == "tool": which call this answers
    name: str | None = None              # role == "tool": tool name
    is_error: bool = False               # role == "tool": the tool failed
    raw: Any = Field(default=None, exclude=True, repr=False)

    @classmethod
    def system(cls, text: str) -> "Message":
        return cls(role="system", content=text)

    @classmethod
    def user(cls, text: str) -> "Message":
        return cls(role="user", content=text)

    @classmethod
    def tool(cls, call: ToolCall, content: str, is_error: bool = False) -> "Message":
        return cls(role="tool", content=content, tool_call_id=call.id, name=call.name, is_error=is_error)


class ToolSpec(BaseModel):
    """A tool the model may call. `parameters` is a self-contained JSON Schema object."""

    name: str
    description: str
    parameters: dict[str, Any]


class Capabilities(BaseModel):
    """What the configured provider + model can do. Declared by the adapter, narrowed by the
    operator's AI_ENABLE_* switches. Callers check these instead of assuming."""

    tool_calling: bool = True
    streaming: bool = True
    structured_output: bool = True       # can be asked for a JSON object
    json_schema: bool = False            # enforces a JSON schema server-side
    sampling_params: bool = True         # accepts temperature
    vision: bool = False
    max_context_tokens: int | None = None
    max_output_tokens: int | None = None


class Usage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class LLMResponse(BaseModel):
    text: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    # stop | length | tool_calls | refusal | content_filter
    finish_reason: str = "stop"
    usage: Usage = Field(default_factory=Usage)
    provider: str = ""
    model: str = ""                      # the model that actually answered
    latency_ms: int = 0
    cost_usd: float | None = None        # None when no price is known
    cost_source: Literal["provider", "estimate", "unknown"] = "unknown"
    request_id: str | None = None
    # How a structured result was obtained: json_schema | json_object | prompt
    structured_mode: str | None = None
    raw: Any = Field(default=None, exclude=True, repr=False)

    def as_message(self) -> Message:
        return Message(role="assistant", content=self.text, tool_calls=self.tool_calls, raw=self.raw)


class StreamChunk(BaseModel):
    """`text` deltas while the answer is produced, then one final chunk carrying `response`."""

    text: str = ""
    response: LLMResponse | None = None


class CompletionRequest(BaseModel):
    """What an adapter receives. Built by `LLMProvider`; adapters translate it and nothing else."""

    model: str
    messages: list[Message]
    temperature: float | None = None
    max_tokens: int
    tools: list[ToolSpec] = Field(default_factory=list)
    tool_choice: Literal["auto", "none", "required"] = "auto"
    # None | {"mode": "json_object"} | {"mode": "json_schema", "name": str, "schema": dict}
    response_format: dict[str, Any] | None = None
    task: str = "default"


class LLMCallRecord(BaseModel):
    """One provider call, as kept in the usage ledger. No prompt text, no credentials."""

    provider: str
    model: str
    task: str
    kind: str                            # generate | structured | tools | stream
    ok: bool
    error_code: str | None = None
    attempts: int = 1
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    cost_usd: float | None = None
    cost_source: str = "unknown"
    structured_mode: str | None = None
    finish_reason: str | None = None
    at: float = 0.0
