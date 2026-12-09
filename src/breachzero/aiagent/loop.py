"""Runs a model through one stage.

With a provider that supports tool calling, the model works in a bounded loop: it calls the
stage's tools, sees their results, and stops when the stage's goal is reached or the turn budget
runs out. Without tool calling there is an explicit fallback: the read-only tools are called on
the model's behalf, their output is given to it as context, and it answers with one structured
value that is then submitted through the same tool a tool-calling model would have used. The
stage record says which mode ran.

In both modes everything the model produces goes through `ToolRegistry.call`: the same
authorization, validation and audit trail.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field

from pydantic import BaseModel

from breachzero import events
from breachzero.aiagent.policy import scrub
from breachzero.aiagent.tools import RunContext, ToolRegistry
from breachzero.llm import LLMError, Message, UnsupportedCapabilityError

MAX_RESULT_CHARS = 12_000


@dataclass
class StageResult:
    mode: str = "tools"
    turns: int = 0
    done: bool = False
    final_text: str = ""
    error: str | None = None
    model: str | None = None
    provider: str | None = None
    submitted: list[str] = field(default_factory=list)


def _clip(text: str) -> str:
    if len(text) <= MAX_RESULT_CHARS:
        return text
    return text[:MAX_RESULT_CHARS // 2] + "\n...[truncated]...\n" + text[-MAX_RESULT_CHARS // 2:]


def _outbound(ctx: RunContext, messages: list[Message]) -> list[Message]:
    """What actually leaves for the provider: registered secrets are removed from every turn."""
    if not ctx.secrets:
        return messages
    return [m.model_copy(update={"content": scrub(m.content, ctx.secrets)}) if m.content else m for m in messages]


async def run_tool_stage(ctx: RunContext, registry: ToolRegistry, *, system: str, task: str, llm_task: str,
                         done: Callable[[RunContext], bool], max_turns: int = 10) -> StageResult:
    """The tool-calling loop. Raises UnsupportedCapabilityError if the provider cannot call tools."""
    result = StageResult(mode="tools")
    if not ctx.provider.capabilities.tool_calling:
        raise UnsupportedCapabilityError("tool calling", provider=ctx.provider.name)
    specs = registry.specs(ctx)
    messages = [Message.system(system), Message.user(task)]
    nudged = False
    while result.turns < max_turns:
        result.turns += 1
        events.emit("agent.turn", agent="finding-agent", stage=ctx.stage, turn=result.turns, max_turns=max_turns)
        res = await ctx.provider.generate_with_tools(_outbound(ctx, messages), specs, task=llm_task)
        result.model, result.provider = res.model, res.provider
        if res.text:
            events.emit("agent.say", agent="finding-agent", stage=ctx.stage, text=res.text[:600])
        messages.append(res.as_message())
        if res.finish_reason == "length" and res.tool_calls:
            # A cut-off call is not executed: its arguments may be incomplete.
            messages += [Message.tool(c, "Not executed: the reply was cut off by the output limit. "
                                         "Send a smaller call.", is_error=True) for c in res.tool_calls]
            continue
        if not res.tool_calls:
            result.final_text = res.text
            if done(ctx) or nudged:
                break
            nudged = True
            messages.append(Message.user("Continue with the tools to complete the task, or state plainly why it "
                                         "cannot be completed."))
            continue
        for call in res.tool_calls:
            out = registry.call(ctx, call.name, call.arguments, "llm")
            if out.ok:
                result.submitted.append(call.name)
            body = json.dumps(out.output, default=str) if out.ok else f"Error: {out.error}"
            messages.append(Message.tool(call, _clip(scrub(body, ctx.secrets)), is_error=not out.ok))
        ctx.save()
        if done(ctx):
            break
    result.done = done(ctx)
    return result


async def run_structured_stage(ctx: RunContext, registry: ToolRegistry, *, system: str, task: str, llm_task: str,
                               read_tools: list, steps: list[tuple[str, type[BaseModel], str]],
                               done: Callable[[RunContext], bool]) -> StageResult:
    """The fallback for providers without tool calling.

    `read_tools` (names, or `(name, args)` pairs) are called with the model's own permissions, so it receives exactly what it could
    have fetched itself. `steps` is a list of (tool, schema, instruction): for each, the model
    returns one value of `schema`, which is submitted to `tool`.
    """
    result = StageResult(mode="structured")
    context = []
    for item in read_tools:
        name, args = (item, {}) if isinstance(item, str) else item
        out = registry.call(ctx, name, args, "llm")
        label = name + (f" {json.dumps(args)}" if args else "")
        context.append(f"## {label}\n" + (json.dumps(out.output, indent=1, default=str) if out.ok
                                          else f"(not available: {out.error})"))
    messages = [Message.system(system),
                Message.user(task + "\n\nYou cannot call tools in this session. The information the tools would "
                             "have returned is below.\n\n" + _clip("\n\n".join(context)))]
    for tool, schema, instruction in steps:
        messages.append(Message.user(instruction))
        value, res = await ctx.provider.generate_structured(_outbound(ctx, messages), schema, task=llm_task)
        result.turns += 1
        result.model, result.provider = res.model, res.provider
        result.mode = f"structured ({res.structured_mode})"
        messages.append(res.as_message())
        out = registry.call(ctx, tool, value, "llm")
        if out.ok:
            result.submitted.append(tool)
        messages.append(Message.user(f"Result of {tool}: " + _clip(scrub(
            json.dumps(out.output, default=str) if out.ok else f"Error: {out.error}", ctx.secrets))))
        ctx.save()
        if not out.ok:
            result.error = out.error
            break
    result.done = done(ctx)
    return result


async def run_stage(ctx: RunContext, registry: ToolRegistry, *, system: str, task: str, llm_task: str,
                    done: Callable[[RunContext], bool], read_tools: list,
                    steps: list[tuple[str, type[BaseModel], str]], max_turns: int = 10) -> StageResult:
    """Tool loop when the provider can, structured fallback when it cannot. A provider error ends
    the stage with `error` set; the workflow decides what that means for the finding."""
    try:
        if ctx.provider.capabilities.tool_calling:
            return await run_tool_stage(ctx, registry, system=system, task=task, llm_task=llm_task, done=done,
                                        max_turns=max_turns)
        return await run_structured_stage(ctx, registry, system=system, task=task, llm_task=llm_task,
                                          read_tools=read_tools, steps=steps, done=done)
    except LLMError as e:
        events.emit("agent.error", agent="finding-agent", stage=ctx.stage, code=e.code, message=e.message[:300])
        return StageResult(mode="failed", error=f"{e.code}: {e.message}"[:400], done=done(ctx),
                           provider=e.provider or ctx.provider.name, model=e.model or None)
