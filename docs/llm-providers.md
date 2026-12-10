# LLM providers

This document covers the provider layer in `src/breachzero/llm/`: the interface the finding agent
talks to, every `AI_*` environment variable with its default, how to point the backend at
OpenRouter, DeepSeek, OpenAI, Anthropic or a self-hosted endpoint, what happens when a model
lacks a capability, how errors are classified and retried, how usage and cost are recorded, how
to use a different model per task, how to add an adapter, and what the scripted provider is.

Nothing in the agent is coupled to a vendor. The agent imports only `breachzero.llm`; which model
answers is the operator's configuration. The examples here use OpenRouter with
`AI_MODEL=deepseek/deepseek-v4.1-flash` because a concrete value is easier to read, not because
the code prefers it. Switching provider means changing `AI_BASE_URL`, `AI_API_KEY` and
`AI_MODEL`.

## The interface

```python
from breachzero.llm import LLMSettings, Message, build_provider

settings = LLMSettings.from_env()          # AI_PROVIDER, AI_BASE_URL, AI_API_KEY, AI_MODEL, ...
provider = build_provider(settings)        # picks the adapter; the only place that knows them
analysis, response = await provider.generate_structured(
    [Message.system("..."), Message.user("...")], FindingAnalysis, task="audit")
```

`LLMProvider` (`llm/base.py`) owns what is the same for every vendor: capability checks, retries,
validation of structured results, and the usage ledger. An adapter translates one request and one
response and nothing else.

| Method | Returns | Notes |
|---|---|---|
| `generate(messages, task=...)` | `LLMResponse` | plain text completion |
| `generate_with_tools(messages, tools, tool_choice="auto")` | `LLMResponse` with `tool_calls` | raises `UnsupportedCapabilityError` when tool calling is off |
| `generate_structured(messages, schema, allow_fallback=True, max_repairs=2)` | `(schema instance, LLMResponse)` | see [structured output](#structured-output) |
| `stream(messages, allow_fallback=True)` | async iterator of `StreamChunk` | text deltas, then one chunk carrying the full response |
| `capabilities` | `Capabilities` | what this provider and model can do after the operator's switches |
| `external` | `bool` | whether requests leave this machine; drives the data policy |
| `ledger` | `UsageLedger` | one record per call |

Three adapters ship with the backend:

| `AI_PROVIDER` | Adapter | File | `external` |
|---|---|---|---|
| `openai-compatible` (default) | `OpenAICompatibleProvider`, plain HTTP to `<AI_BASE_URL>/chat/completions` | `llm/openai_compat.py` | true unless the base URL is a loopback address |
| `anthropic` | `AnthropicProvider`, the official SDK's Messages API | `llm/anthropic_adapter.py` | true |
| `scripted` | `ScriptedProvider`, an in-process playbook | `llm/scripted.py` | false |

`openai`, `openrouter` and `deepseek` are accepted as values of `AI_PROVIDER`. They are aliases
for `openai-compatible` that fill in a default base URL when `AI_BASE_URL` is not set; there is no
vendor-specific code behind them. `openai_compatible`, `claude` (for `anthropic`) and `offline`
(for `scripted`) are accepted spellings too. Any other value is a `ConfigurationError`.

## Environment variables

`.env.example` at the project root lists these variables with the example values used here.
Booleans are true for `1`, `true`, `yes` or `on` (any case). An empty value means the default.

| Variable | Default | Meaning |
|---|---|---|
| `AI_PROVIDER` | `openai-compatible` | which adapter to build |
| `AI_BASE_URL` | none; `https://api.openai.com/v1`, `https://openrouter.ai/api/v1` or `https://api.deepseek.com/v1` for the three aliases | API root. Required for the OpenAI-compatible adapter; optional for Anthropic. A trailing slash is removed |
| `AI_API_KEY` | none | credential, sent as `Authorization: Bearer`. Required for a hosted endpoint, optional for a loopback one. The Anthropic adapter falls back to the SDK's own `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` |
| `AI_MODEL` | none; `claude-opus-5-5` for Anthropic, `scripted-playbook` for scripted | model id as the provider names it |
| `AI_MODEL_DEFAULT` | unset | model for tasks without their own setting; takes precedence over `AI_MODEL` |
| `AI_MODEL_AUDIT` | unset | model for finding analysis, invariant mapping and scenario preparation |
| `AI_MODEL_REMEDIATION` | unset | model for the remediation stage |
| `AI_MODEL_REPORTING` | unset | model for the report summary |
| `AI_TEMPERATURE` | `0.1` | sampling temperature; not sent to providers that reject it (Anthropic) |
| `AI_MAX_TOKENS` | `8192` | output limit per request |
| `AI_TIMEOUT` | `120` | seconds to wait for an answer (connect timeout is 10 s for the HTTP adapter) |
| `AI_MAX_RETRIES` | `3` | retries of a retryable failure; a call makes at most this plus one attempts |
| `AI_ENABLE_STREAMING` | `true` | allow streamed responses (the agent streams the report summary) |
| `AI_ENABLE_TOOL_CALLING` | `true` | offer tools to the model; off selects the structured fallback in the agent |
| `AI_ENABLE_STRUCTURED_OUTPUT` | `true` | ask for a JSON object (`response_format`); off means plain prompting |
| `AI_ENABLE_JSON_SCHEMA` | unset: the adapter decides (off for OpenAI-compatible, on for Anthropic) | ask the server to enforce the JSON schema |
| `AI_ENABLE_VISION` | `false` | recorded in the capabilities only; the agent sends no images |
| `AI_MAX_CONTEXT_TOKENS` | unset | context size reported in the capabilities; nothing truncates to it |
| `AI_EXTRA_HEADERS` | `{}` | JSON object of extra HTTP headers (OpenAI-compatible adapter) |
| `AI_EXTRA_BODY` | `{}` | JSON object merged into every request body after the adapter's own fields, so it can override them |
| `AI_PRICE_INPUT_PER_MTOK` | unset | USD per million input tokens, for cost estimates |
| `AI_PRICE_OUTPUT_PER_MTOK` | unset | USD per million output tokens; both prices must be set to be used |
| `AI_ANTHROPIC_FALLBACKS` | `default` | `off` stops the Anthropic adapter from requesting server-side fallbacks |
| `AI_SEND_SOURCE_CONTEXT` | `false` | operator half of the permission to send source code to a hosted model |
| `AI_SEND_EXPLOIT_CONTEXT` | `false` | operator half of the permission to send exploit detail to a hosted model |

A value that is not a number where one is expected, or `AI_EXTRA_*` that is not a JSON object, is
a `ConfigurationError` when the settings are read.

The key is held as a `SecretStr`. `LLMSettings.describe()`, which feeds `/api/market/config`,
`/api/system` and `breachzero market status`, returns the provider, the endpoint's host name, the
models and the capability switches, and never the key. The child processes the backend starts
(`bzprove`, and `forge` in the working copies) get an environment with every `AI_*` variable
removed, so code compiled or tested there cannot read the key.

## Configuring OpenRouter

```bash
AI_PROVIDER=openai-compatible
AI_BASE_URL=https://openrouter.ai/api/v1
AI_API_KEY=sk-or-...
AI_MODEL=deepseek/deepseek-v4.1-flash
```

`AI_PROVIDER=openrouter` with no `AI_BASE_URL` is the same thing. Check what the backend will
use, without sending anything to the provider:

```bash
.venv/bin/breachzero market status
curl -s http://127.0.0.1:8787/api/market/config | jq .llm
```

```json
{ "provider": "openai-compatible", "vendor": "openai-compatible", "endpoint": "openrouter.ai",
  "model": "deepseek/deepseek-v4.1-flash",
  "task_models": { "default": "deepseek/deepseek-v4.1-flash", "audit": "deepseek/deepseek-v4.1-flash",
                   "remediation": "deepseek/deepseek-v4.1-flash", "reporting": "deepseek/deepseek-v4.1-flash" },
  "configured": true, "local": false, "streaming": true, "tool_calling": true, "structured_output": true }
```

`configured` means a provider can be built; a wrong key or model id only shows at the first
request, as an `authentication` or `unsupported_model` error on the finding's analysis stage.

Things a particular model or gateway may need:

```bash
AI_ENABLE_TOOL_CALLING=false                 # the model cannot call tools: use the structured fallback
AI_ENABLE_JSON_SCHEMA=true                   # the endpoint really enforces response_format json_schema
AI_EXTRA_HEADERS='{"HTTP-Referer":"https://your.site","X-Title":"BreachZero"}'   # headers a gateway asks for
AI_EXTRA_BODY='{"usage":{"include":true}}'   # a vendor option, passed through unchanged
AI_PRICE_INPUT_PER_MTOK=0.5                  # only when the provider does not report cost itself
AI_PRICE_OUTPUT_PER_MTOK=2
```

## Switching provider

| Target | Settings |
|---|---|
| DeepSeek | `AI_PROVIDER=deepseek`, `AI_API_KEY=...`, `AI_MODEL=deepseek-chat` (base URL filled in: `https://api.deepseek.com/v1`) |
| OpenAI | `AI_PROVIDER=openai`, `AI_API_KEY=...`, `AI_MODEL=<model id>` (base URL filled in: `https://api.openai.com/v1`) |
| Any other OpenAI-compatible service | `AI_PROVIDER=openai-compatible`, `AI_BASE_URL=<its /v1 root>`, `AI_API_KEY=...`, `AI_MODEL=<model id>` |
| Anthropic | `AI_PROVIDER=anthropic`, `AI_API_KEY=...` (or `ANTHROPIC_API_KEY`), optional `AI_MODEL` |
| Self-hosted on this machine | `AI_PROVIDER=openai-compatible`, `AI_BASE_URL=http://127.0.0.1:11434/v1`, `AI_MODEL=<local model name>`, no key |
| No model at all | `AI_PROVIDER=scripted` |

**Self-hosted endpoints.** An endpoint whose host is `localhost`, `*.localhost` or a loopback
address is local: no key is required and `provider.external` is false, so the data policy does
not restrict what the model sees. A server elsewhere on a private network is treated as hosted:
it needs some `AI_API_KEY` value and the `AI_SEND_*` switches plus consent, because the backend
cannot tell a trusted LAN host from any other remote one.

**Anthropic.** The adapter absorbs the differences from the chat-completions protocol so the
agent does not see them: sampling parameters are never sent; `tool_choice="required"` raises
`UnsupportedCapabilityError` instead of being downgraded; structured output uses
`output_config.format` with a server-enforced JSON schema; the raw content of each assistant
turn (thinking blocks included) is carried in `Message.raw` and replayed unchanged; a safety
refusal becomes `RefusalError`. Requests with an output limit above 16,000 tokens go through the
SDK's streaming helper to stay clear of the HTTP timeout. For the models that accept it, the
adapter sends `fallbacks="default"` with the `server-side-fallback-2026-07-01` beta unless
`AI_ANTHROPIC_FALLBACKS=off`. The SDK's own retries are turned off; retries live in `LLMProvider`.

## Capabilities and fallbacks

Each adapter declares what it can do. The operator's `AI_ENABLE_*` switches can only narrow that,
except `AI_ENABLE_JSON_SCHEMA`, which overrides the adapter's default in either direction.

| Capability | OpenAI-compatible | Anthropic | Scripted |
|---|---|---|---|
| `tool_calling` | yes | yes | yes |
| `streaming` | yes | yes | yes |
| `structured_output` (JSON object) | yes | yes | yes |
| `json_schema` (server-enforced) | no, opt in | yes | yes |
| `sampling_params` (temperature) | yes | no | yes |
| `max_output_tokens` | `AI_MAX_TOKENS` | the smaller of 128,000 and `AI_MAX_TOKENS` | `AI_MAX_TOKENS` |

JSON-schema enforcement is opt-in for the generic adapter because many compatible servers accept
the field and ignore it.

A capability the provider lacks is never faked. It is replaced by a named fallback that is
recorded with the result, or the call fails with `UnsupportedCapabilityError`.

| Missing | Fallback | Where it is recorded |
|---|---|---|
| Tool calling | the agent's structured stage: read tools are called for the model, it returns one schema value per step ([ai-agent.md](ai-agent.md#how-a-model-runs-inside-a-stage)) | stage record `mode: structured (...)` |
| JSON schema | JSON-object mode with the schema given in the prompt | `LLMResponse.structured_mode: json_object` |
| JSON-object mode | plain prompting with the schema in the prompt | `structured_mode: prompt` |
| Streaming | one ordinary request delivered as a single chunk | ledger record `kind: generate` |

Pass `allow_fallback=False` to `generate_structured` or `stream` to get the error instead. The
finding agent streams one thing, the report summary, so that the controller's private job feed
shows it as it is written; with streaming off the same call falls back to one ordinary request.

### Structured output

`generate_structured` tries the strongest mode the capabilities allow: `json_schema`, then
`json_object`, then `prompt`. For `json_schema` the pydantic schema is rewritten into the strict
form such modes ask for (every object closed, every key required) and value constraints the
server cannot enforce (`minimum`, `maxLength`, `pattern` and similar) are dropped from what is
sent.

Whatever the mode, the reply is validated locally against the full pydantic model, so a provider
that claims enforcement is not trusted on it. A reply inside a code fence or with prose around
it is tolerated. A reply that does not validate, or that was cut off by the output limit, is sent
back with the validation error and the model gets `max_repairs` (2) further chances. After that
the call raises `MalformedResponseError`.

## Errors and retries

Every adapter maps its failures onto these classes (`llm/errors.py`), so the agent never branches
on a vendor's status codes.

| Class | `code` | Retried | Raised for |
|---|---|---|---|
| `ConfigurationError` | `configuration` | no | settings that cannot produce a provider |
| `AuthenticationError` | `authentication` | no | 401, 403 |
| `ModelNotFoundError` | `unsupported_model` | no | 404, or an error body saying the model does not exist |
| `ContextLengthError` | `context_length` | no | the request exceeds the context window |
| `RateLimitError` | `rate_limit` | yes | 429; `Retry-After` is honoured |
| `LLMTimeoutError` | `timeout` | yes | no answer within `AI_TIMEOUT`, or 408 |
| `ProviderUnavailableError` | `provider_unavailable` | yes | 5xx, connection errors, an error body returned with HTTP 200 and no status of its own |
| `MalformedResponseError` | `malformed_response` | no | not JSON, no choices, or no valid structured value after repairs |
| `ToolCallParseError` | `tool_call_parse` | no | a tool call whose arguments are not a JSON object |
| `UnsupportedCapabilityError` | `unsupported_capability` | no | a missing capability with no fallback allowed |
| `RefusalError` | `refusal` | no | the model declined; never retried and never worked around |
| `LLMError` | `llm_error` | no | any other rejected request |

Only the three retryable classes are retried. The wait is the provider's `Retry-After` when given
(at most 60 s), otherwise 1, 2, 4, ... seconds (at most 30), plus up to a quarter second of
jitter. A stream is not retried. Error messages and `to_dict()` carry the provider, model, status and code,
never the key.

In the agent a provider error ends the current stage with `mode: failed` and the error code in
the stage detail. The finding then goes to human review; the run does not crash.

## Usage and cost

Every call adds one `LLMCallRecord` to the provider's ledger: provider, model that actually
answered, task, kind (`generate`, `structured`, `tools`, `stream`), outcome and error code, number
of attempts, input and output tokens, latency, cost and its source, structured mode and finish
reason. A record holds no prompt text and no credentials.

Cost is taken, in this order, from: a `cost` field in the response's `usage` when the provider
reports one (`cost_source: provider`); `AI_PRICE_INPUT_PER_MTOK` and `AI_PRICE_OUTPUT_PER_MTOK`
(`estimate`); a small built-in table of Anthropic list prices (`estimate`). Otherwise the cost
stays `null` with `cost_source: unknown`. The ledger does not invent a figure:
`estimated_cost_usd` is `null` when no call had a known cost, and `cost_complete` is false when
some did not.

Each agent run gets its own ledger. Its summary is stored with the finding as `state.llm` and
copied into the run record of the technical report:

```json
"llm": { "provider": "scripted", "model": "scripted-playbook", "scripted": true,
         "calls": 12, "failed": 0, "input_tokens": 12379, "output_tokens": 126, "latency_ms": 0,
         "estimated_cost_usd": 0.0, "cost_complete": true,
         "models": { "scripted:scripted-playbook": 12 } }
```

## A model per task

The agent labels each request with a task. `LLMSettings.model_for(task)` resolves it as
`AI_MODEL_<TASK>`, then `AI_MODEL_DEFAULT`, then `AI_MODEL`.

| Task | Used by |
|---|---|
| `audit` | finding analysis, invariant mapping, scenario preparation |
| `remediation` | the remediation stage |
| `reporting` | the report summary |

```bash
AI_MODEL=deepseek/deepseek-v4.1-flash
AI_MODEL_REMEDIATION=<a model that is better at writing Solidity>
```

All tasks go to the same endpoint with the same key. The OpenAI-compatible adapter needs
`AI_MODEL` or `AI_MODEL_DEFAULT` to be set even when every task has its own model.

## Data sent to the provider

`AI_SEND_SOURCE_CONTEXT` and `AI_SEND_EXPLOIT_CONTEXT` are read by `aiagent/policy.py`, not by
the provider layer. Each is one half of a permission: the other half is the project
controller's consent stored on the request. With both variables unset a hosted model receives
finding metadata, the names of the repository's files and contracts, and the registered
invariants: no source, no function signatures, no reproduction detail. The private witness is
never sent to any model under any configuration. The full table is in
[ai-agent.md](ai-agent.md#what-a-hosted-model-is-sent).

## Adding an adapter

1. Subclass `LLMProvider`. Set `name` and `external`. Implement `_declare_capabilities()` and
   `async _complete(req: CompletionRequest) -> LLMResponse`; implement `_stream` and `aclose` if
   the service supports them.
2. Translate `req.messages`, `req.tools`, `req.tool_choice` and `req.response_format` into the
   service's request, and its reply into `LLMResponse` (text, tool calls, finish reason, usage).
3. Map the service's failures onto the classes above. Set `retry_after` on a rate limit when the
   service gives one.
4. Register it before the first provider is built, from code that runs at start-up:

```python
from breachzero.llm import register_adapter

register_adapter("in-house", lambda settings, ledger: InHouseProvider(settings, ledger))
```

`AI_PROVIDER=in-house` then selects it. The agent, the tools and the workflow do not change.
There is no plug-in discovery: the registration call has to be imported by the process.

## The scripted provider

`AI_PROVIDER=scripted` replaces the model with a playbook function
(`aiagent/scripted.py:demo_playbook`). It exists for the test suite and for demonstrations on a
machine without provider credentials.

- It knows the three seed findings of the DemoCommunityVault fixture, recognised by their
  affected function (`claimLoyaltyRebate`, `setFeeRecipient`, `setFee`). For each it has a canned
  analysis, mapping, scenario plan, patch and regression test, as far as they apply.
- Only the model's side is canned. Its tool calls go through the real registry, its scenarios are
  encoded and executed by `bzprove`, and its patches are compiled and tested by `forge`.
- For a finding it does not recognise it returns an analysis with confidence 0 and a
  `human_review` mapping. It does not pretend to have analysed anything.
- It reports `external = false`, a cost of 0 and rough token counts (characters divided by four).

A run made with it is labelled: `state.llm.scripted` is true, and `scripted` /
`scripted-playbook` appear as provider and model on every stage record, on the remediation
report and in the technical report's run record.

## Limitations

- **Not exercised against a live provider.** Neither adapter has been run against a real
  endpoint: there was no API key in the test environment. `tests/test_llm.py` runs the
  OpenAI-compatible adapter against a mock HTTP transport and the Anthropic adapter against a
  stand-in for the SDK client. Request and response shapes follow the protocols as the tests
  encode them; the first run against a real provider should be watched, in particular tool
  calling, the structured-output mode and the reported usage.
- `AI_ENABLE_VISION` and `AI_MAX_CONTEXT_TOKENS` only change the reported capabilities. Nothing
  sends images, and nothing shortens a conversation that outgrows the context window; that
  surfaces as a `context_length` error.
- Per-task models share one endpoint and one key.
- The built-in price table covers four Anthropic models. For anything else set the two
  `AI_PRICE_*` variables or rely on the provider's reported cost.
- With `BREACHZERO_MARKET_PIPELINE=ai` the pre-existing audit pipeline runs its own Anthropic
  agent with `ANTHROPIC_API_KEY`. That agent does not go through this layer, so `AI_PROVIDER`,
  `AI_BASE_URL` and `AI_MODEL` do not select its model. It does respect the data policy: it reads
  source code, so it runs only with `AI_SEND_SOURCE_CONTEXT=true` and the controller's `source`
  consent, and otherwise the pipeline runs with tools only. See
  [audit-workflow.md](audit-workflow.md#how-findings-enter).
