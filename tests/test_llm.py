"""The provider-agnostic LLM layer: configuration, both adapters, fallbacks, errors and accounting.

No network: the OpenAI-compatible adapter runs against an httpx mock transport, the Anthropic
adapter against a stand-in for the SDK client.
"""

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from pydantic import BaseModel, Field

from breachzero import llm
from breachzero.llm import base as llm_base
from breachzero.llm.anthropic_adapter import FALLBACK_BETA, AnthropicProvider
from breachzero.llm.openai_compat import OpenAICompatibleProvider
from breachzero.llm.scripted import ScriptedProvider

ENV = {"AI_PROVIDER": "openai-compatible", "AI_BASE_URL": "https://openrouter.ai/api/v1",
       "AI_API_KEY": "sk-test-secret", "AI_MODEL": "deepseek/deepseek-v4.1-flash", "AI_MAX_RETRIES": "2"}


class Verdict(BaseModel):
    eligible: bool
    invariant_id: int | None = None
    confidence: float = Field(ge=0, le=1)


@pytest.fixture(autouse=True)
def no_backoff(monkeypatch):
    async def instant(_):
        return None

    monkeypatch.setattr(llm_base.asyncio, "sleep", instant)


def run(coro):
    return asyncio.run(coro)


def completion(content="ok", tool_calls=None, finish="stop", usage=None, **extra):
    msg = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return {"id": "gen-1", "model": "deepseek/deepseek-v4.1-flash",
            "choices": [{"index": 0, "message": msg, "finish_reason": finish}],
            "usage": usage or {"prompt_tokens": 120, "completion_tokens": 30}, **extra}


def provider(handler, env=None) -> tuple[OpenAICompatibleProvider, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        out = handler(request, len(seen))
        return out if isinstance(out, httpx.Response) else httpx.Response(200, json=out)

    settings = llm.LLMSettings.from_env({**ENV, **(env or {})})
    return OpenAICompatibleProvider(settings, transport=httpx.MockTransport(wrapped)), seen


# ----------------------------------------------------------------------------- configuration
def test_settings_come_from_generic_env_and_never_expose_the_key():
    s = llm.LLMSettings.from_env({**ENV, "AI_MODEL_REMEDIATION": "qwen/coder", "AI_TEMPERATURE": "0.3"})
    assert (s.provider, s.base_url, s.temperature) == ("openai-compatible", "https://openrouter.ai/api/v1", 0.3)
    assert s.model_for("audit") == "deepseek/deepseek-v4.1-flash"      # falls back to AI_MODEL
    assert s.model_for("remediation") == "qwen/coder"
    assert "sk-test-secret" not in json.dumps(s.describe()) and "sk-test-secret" not in repr(s)
    assert s.describe()["endpoint"] == "openrouter.ai"


def test_switching_provider_needs_only_three_values():
    for base, model in (("https://api.deepseek.com/v1", "deepseek-chat"), ("https://api.openai.com/v1", "gpt-x"),
                        ("http://127.0.0.1:11434/v1", "llama")):
        s = llm.LLMSettings.from_env({**ENV, "AI_BASE_URL": base, "AI_MODEL": model})
        p = llm.build_provider(s)
        assert isinstance(p, OpenAICompatibleProvider) and p.settings.model_for() == model
        assert p.external is (not base.startswith("http://127."))


def test_vendor_names_are_aliases_not_separate_implementations():
    s = llm.LLMSettings.from_env({"AI_PROVIDER": "deepseek", "AI_API_KEY": "k", "AI_MODEL": "deepseek-chat"})
    assert (s.provider, s.base_url) == ("openai-compatible", "https://api.deepseek.com/v1")
    with pytest.raises(llm.ConfigurationError):
        llm.LLMSettings.from_env({"AI_PROVIDER": "telepathy"})
    with pytest.raises(llm.ConfigurationError, match="AI_API_KEY"):
        llm.build_provider(llm.LLMSettings.from_env({**ENV, "AI_API_KEY": ""}))


def test_a_new_adapter_is_registered_without_touching_the_agent():
    llm.register_adapter("in-house", lambda settings, ledger: ScriptedProvider(settings, ledger))
    assert isinstance(llm.build_provider(llm.LLMSettings.from_env({"AI_PROVIDER": "in-house"})), ScriptedProvider)


# ----------------------------------------------------------------------------- requests
def test_generate_sends_the_configured_model_and_records_usage_and_cost():
    p, seen = provider(lambda r, n: completion("hello", usage={"prompt_tokens": 1000, "completion_tokens": 500,
                                                               "cost": 0.0021}))
    res = run(p.generate([llm.Message.system("be brief"), llm.Message.user("hi")], task="audit"))
    body = json.loads(seen[0].content)
    assert seen[0].url.path == "/api/v1/chat/completions" and seen[0].headers["authorization"] == "Bearer sk-test-secret"
    assert (body["model"], body["temperature"], body["max_tokens"]) == ("deepseek/deepseek-v4.1-flash", 0.1, 8192)
    assert (res.text, res.provider, res.cost_usd, res.cost_source) == ("hello", "openai-compatible", 0.0021, "provider")
    rec = p.ledger.records[0]
    assert (rec.task, rec.kind, rec.ok, rec.input_tokens, rec.output_tokens) == ("audit", "generate", True, 1000, 500)
    assert "sk-test-secret" not in rec.model_dump_json()


def test_cost_is_estimated_from_operator_prices_and_unknown_otherwise():
    p, _ = provider(lambda r, n: completion(usage={"prompt_tokens": 2_000_000, "completion_tokens": 1_000_000}),
                    {"AI_PRICE_INPUT_PER_MTOK": "0.5", "AI_PRICE_OUTPUT_PER_MTOK": "2"})
    assert run(p.generate([llm.Message.user("x")])).cost_usd == 3.0
    p, _ = provider(lambda r, n: completion())
    res = run(p.generate([llm.Message.user("x")]))
    assert (res.cost_usd, res.cost_source) == (None, "unknown") and p.ledger.summary()["cost_complete"] is False


def test_tool_calls_are_parsed_and_round_tripped():
    call = {"id": "c1", "type": "function", "function": {"name": "get_audit_finding", "arguments": '{"finding_id": "F-001"}'}}
    p, seen = provider(lambda r, n: completion(None, [call], "tool_calls") if n == 1 else completion("done"))
    spec = llm.ToolSpec(name="get_audit_finding", description="read a finding",
                        parameters={"type": "object", "properties": {"finding_id": {"type": "string"}}})
    first = run(p.generate_with_tools([llm.Message.user("go")], [spec]))
    assert first.finish_reason == "tool_calls" and first.tool_calls[0].arguments == {"finding_id": "F-001"}
    history = [llm.Message.user("go"), first.as_message(), llm.Message.tool(first.tool_calls[0], '{"title": "x"}')]
    assert run(p.generate_with_tools(history, [spec])).text == "done"
    sent = json.loads(seen[1].content)
    assert sent["tools"][0]["function"]["name"] == "get_audit_finding" and sent["tool_choice"] == "auto"
    assert sent["messages"][1]["tool_calls"][0]["function"]["arguments"] == '{"finding_id": "F-001"}'
    assert sent["messages"][2] == {"role": "tool", "tool_call_id": "c1", "content": '{"title": "x"}'}


def test_unparseable_tool_arguments_are_an_error_not_a_guess():
    bad = {"id": "c1", "type": "function", "function": {"name": "x", "arguments": "{not json"}}
    p, _ = provider(lambda r, n: completion(None, [bad], "tool_calls"))
    with pytest.raises(llm.ToolCallParseError):
        run(p.generate_with_tools([llm.Message.user("go")], [llm.ToolSpec(name="x", description="", parameters={})]))


# ----------------------------------------------------------------------------- structured output
def test_structured_output_is_validated_and_repaired():
    replies = ['```json\n{"eligible": true, "confidence": 4}\n```', '{"eligible": true, "invariant_id": 0, "confidence": 0.9}']
    p, seen = provider(lambda r, n: completion(replies[n - 1]))
    verdict, res = run(p.generate_structured([llm.Message.user("classify")], Verdict))
    assert verdict == Verdict(eligible=True, invariant_id=0, confidence=0.9)
    assert res.structured_mode == "json_object" and len(seen) == 2
    assert json.loads(seen[0].content)["response_format"] == {"type": "json_object"}
    assert "not valid" in json.loads(seen[1].content)["messages"][-1]["content"]   # the model was told what failed


def test_structured_output_gives_up_with_a_clear_error():
    p, seen = provider(lambda r, n: completion("I think it is eligible."))
    with pytest.raises(llm.MalformedResponseError, match="Verdict"):
        run(p.generate_structured([llm.Message.user("classify")], Verdict, max_repairs=1))
    assert len(seen) == 2


def test_json_schema_enforcement_is_opt_in_and_still_validated_locally():
    p, seen = provider(lambda r, n: completion('{"eligible": false, "invariant_id": null, "confidence": 0.2}'),
                       {"AI_ENABLE_JSON_SCHEMA": "true"})
    _, res = run(p.generate_structured([llm.Message.user("classify")], Verdict))
    fmt = json.loads(seen[0].content)["response_format"]
    assert res.structured_mode == "json_schema" and fmt["type"] == "json_schema"
    schema = fmt["json_schema"]["schema"]
    assert schema["additionalProperties"] is False and set(schema["required"]) == {"eligible", "invariant_id", "confidence"}
    assert "maximum" not in schema["properties"]["confidence"]      # constraints are enforced locally instead


def test_capability_fallbacks_are_explicit_never_silent():
    off = {"AI_ENABLE_STRUCTURED_OUTPUT": "false", "AI_ENABLE_TOOL_CALLING": "false", "AI_ENABLE_STREAMING": "false"}
    p, seen = provider(lambda r, n: completion('{"eligible": true, "confidence": 1}'), off)
    assert not (p.capabilities.tool_calling or p.capabilities.structured_output or p.capabilities.streaming)

    _, res = run(p.generate_structured([llm.Message.user("classify")], Verdict))
    assert res.structured_mode == "prompt" and "response_format" not in json.loads(seen[0].content)
    with pytest.raises(llm.UnsupportedCapabilityError) as e:
        run(p.generate_structured([llm.Message.user("classify")], Verdict, allow_fallback=False))
    assert e.value.capability == "JSON schema enforcement"
    with pytest.raises(llm.UnsupportedCapabilityError):
        run(p.generate_with_tools([llm.Message.user("go")], [llm.ToolSpec(name="x", description="", parameters={})]))

    async def collect(**kw):
        return [c async for c in p.stream([llm.Message.user("hi")], **kw)]

    chunks = run(collect())                       # fallback: one ordinary request, delivered whole
    assert chunks[-1].response is not None and "stream" not in json.loads(seen[-1].content)
    with pytest.raises(llm.UnsupportedCapabilityError):
        run(collect(allow_fallback=False))


# ----------------------------------------------------------------------------- failures
@pytest.mark.parametrize("status,body,error,calls", [
    (401, {"error": {"message": "No auth credentials found"}}, llm.AuthenticationError, 1),
    (404, {"error": {"message": "No endpoints found for acme/nope"}}, llm.ModelNotFoundError, 1),
    (400, {"error": {"message": "acme/nope is not a valid model ID"}}, llm.ModelNotFoundError, 1),
    (400, {"error": {"code": "context_length_exceeded", "message": "maximum context length is 64000 tokens"}},
     llm.ContextLengthError, 1),
    (429, {"error": {"message": "Rate limit exceeded"}}, llm.RateLimitError, 3),
    (503, {"error": {"message": "upstream overloaded"}}, llm.ProviderUnavailableError, 3),
    (200, "<html>gateway</html>", llm.MalformedResponseError, 1),
    (200, {"choices": []}, llm.MalformedResponseError, 1),
    (200, {"error": {"code": 502, "message": "provider returned error"}}, llm.ProviderUnavailableError, 3),
])
def test_failures_map_to_typed_errors_and_only_transient_ones_are_retried(status, body, error, calls):
    def handler(request, n):
        return httpx.Response(status, json=body) if isinstance(body, dict) else httpx.Response(status, text=body)

    p, seen = provider(handler)
    with pytest.raises(error) as e:
        run(p.generate([llm.Message.user("x")]))
    assert len(seen) == calls and e.value.provider == "openai-compatible"
    rec = p.ledger.records[-1]
    assert (rec.ok, rec.error_code, rec.attempts) == (False, error.code, calls)
    assert "sk-test-secret" not in str(e.value) and "sk-test-secret" not in json.dumps(e.value.to_dict())


def test_transient_failures_recover_and_timeouts_are_typed():
    p, seen = provider(lambda r, n: httpx.Response(429, json={"error": {"message": "slow down"}},
                                                   headers={"retry-after": "1"}) if n < 3 else completion("fine"))
    assert run(p.generate([llm.Message.user("x")])).text == "fine" and p.ledger.records[0].attempts == 3

    def timeout(request, n):
        raise httpx.ReadTimeout("slow", request=request)

    p, seen = provider(timeout)
    with pytest.raises(llm.LLMTimeoutError):
        run(p.generate([llm.Message.user("x")]))
    assert len(seen) == 3

    def refuse(request, n):
        raise httpx.ConnectError("refused", request=request)

    p, _ = provider(refuse)
    with pytest.raises(llm.ProviderUnavailableError):
        run(p.generate([llm.Message.user("x")]))


# ----------------------------------------------------------------------------- streaming
def test_streaming_yields_deltas_then_the_complete_response():
    events = [{"model": "m", "choices": [{"delta": {"content": "Hel"}}]},
              {"choices": [{"delta": {"content": "lo"}, "finish_reason": "stop"}]},
              {"choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 2}}]
    sse = ": keep-alive\n\n" + "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"
    p, seen = provider(lambda r, n: httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"}))

    async def collect():
        return [c async for c in p.stream([llm.Message.user("hi")])]

    chunks = run(collect())
    assert [c.text for c in chunks[:-1]] == ["Hel", "lo"]
    final = chunks[-1].response
    assert (final.text, final.usage.input_tokens, final.usage.output_tokens) == ("Hello", 7, 2)
    assert json.loads(seen[0].content)["stream"] is True and p.ledger.records[0].kind == "stream"


# ----------------------------------------------------------------------------- Anthropic adapter
class FakeMessages:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    async def create(self, **params):
        self.calls.append(params)
        out = self.replies.pop(0)
        if isinstance(out, Exception):
            raise out
        return out


def claude_message(blocks, stop="end_turn"):
    return SimpleNamespace(content=blocks, stop_reason=stop, model="claude-opus-5-5", _request_id="req_1",
                           usage=SimpleNamespace(input_tokens=100, output_tokens=40, cache_read_input_tokens=0),
                           stop_details=SimpleNamespace(category="cyber", explanation="") if stop == "refusal" else None)


def anthropic_provider(replies, model="claude-opus-5-5", monkeypatch=None):
    messages = FakeMessages(replies)
    client = SimpleNamespace(messages=messages, beta=SimpleNamespace(messages=messages))
    settings = llm.LLMSettings.from_env({"AI_PROVIDER": "anthropic", "AI_API_KEY": "sk-ant-test", "AI_MODEL": model})
    return AnthropicProvider(settings, client=client), messages


def test_anthropic_adapter_translates_tools_and_never_sends_sampling_params():
    thinking = {"type": "thinking", "thinking": "", "signature": "sig"}
    use = {"type": "tool_use", "id": "tu_1", "name": "get_audit_finding", "input": {"finding_id": "F-001"}}
    p, fake = anthropic_provider([claude_message([thinking, use], "tool_use"),
                                  claude_message([{"type": "text", "text": "done"}])])
    spec = llm.ToolSpec(name="get_audit_finding", description="read", parameters={"type": "object", "properties": {}})
    first = run(p.generate_with_tools([llm.Message.system("sys"), llm.Message.user("go")], [spec]))
    assert first.tool_calls[0].arguments == {"finding_id": "F-001"} and first.finish_reason == "tool_calls"
    sent = fake.calls[0]
    assert "temperature" not in sent and sent["system"] == "sys" and sent["tool_choice"] == {"type": "auto"}
    assert sent["tools"][0]["input_schema"] == {"type": "object", "properties": {}}
    assert sent["betas"] == [FALLBACK_BETA] and sent["fallbacks"] == "default"

    history = [llm.Message.user("go"), first.as_message(), llm.Message.tool(first.tool_calls[0], "{}", is_error=True)]
    assert run(p.generate_with_tools(history, [spec])).text == "done"
    replay = fake.calls[1]["messages"]
    assert replay[1]["content"] == [thinking, use]            # thinking blocks go back unchanged
    assert replay[2]["content"] == [{"type": "tool_result", "tool_use_id": "tu_1", "content": "{}", "is_error": True}]


def test_anthropic_structured_output_uses_output_config_and_forced_tools_are_refused():
    p, fake = anthropic_provider([claude_message([{"type": "text", "text": '{"eligible": true, "invariant_id": 1, "confidence": 0.5}'}])])
    verdict, res = run(p.generate_structured([llm.Message.user("classify")], Verdict))
    assert verdict.invariant_id == 1 and res.structured_mode == "json_schema"
    assert fake.calls[0]["output_config"]["format"]["type"] == "json_schema"
    with pytest.raises(llm.UnsupportedCapabilityError, match="forced tool use"):
        run(p.generate_with_tools([llm.Message.user("x")], [llm.ToolSpec(name="t", description="", parameters={})],
                                  tool_choice="required"))


def test_anthropic_refusal_and_errors_are_typed():
    import anthropic

    p, _ = anthropic_provider([claude_message([], "refusal")])
    with pytest.raises(llm.RefusalError):
        run(p.generate([llm.Message.user("x")]))

    request = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    try:
        import httpx2
        request = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
        response = httpx2.Response(401, request=request)
    except ImportError:
        response = httpx.Response(401, request=request)
    err = anthropic.AuthenticationError("invalid x-api-key", response=response, body=None)
    p, fake = anthropic_provider([err])
    with pytest.raises(llm.AuthenticationError):
        run(p.generate([llm.Message.user("x")]))
    assert len(fake.calls) == 1

    p, fake = anthropic_provider([claude_message([{"type": "text", "text": "hi"}])], model="claude-haiku-5-5")
    run(p.generate([llm.Message.user("x")]))
    assert "fallbacks" not in fake.calls[0]                    # only sent where the model accepts it
