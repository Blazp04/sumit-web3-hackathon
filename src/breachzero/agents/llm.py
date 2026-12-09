"""Minimal, auditable agent harness on the Claude Messages API.

Why a self-hosted loop (instead of a hosted agent runtime): every tool the agents use runs
on the operator's machine against a local sandbox chain, and the scope rules in
breachzero.policy must be enforced in code around every tool call. The harness:

* streams each turn (long tool inputs such as full contract sources), validates every
  tool input against its pydantic schema before executing it,
* never executes tools from a turn that ended in `max_tokens` or `refusal`,
* opts into server-side refusal fallbacks,
* enforces a turn budget and warns the agent before it runs out,
* writes a complete JSONL transcript for later review.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from pydantic import BaseModel, ValidationError
from rich.console import Console

from breachzero import events

console = Console()

DEFAULT_MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"
MAX_TOOL_RESULT_CHARS = 14000


class ToolError(Exception):
    """Raised by a tool handler to return an is_error result to the model."""


def _inline_refs(schema: dict) -> dict:
    """Inline pydantic's $defs/$ref so tool schemas are flat, self-contained JSON Schema."""
    defs = schema.pop("$defs", {})

    def walk(node, in_properties=False):
        if isinstance(node, dict):
            if in_properties:  # keys are field names (a field may be called "title")
                return {k: walk(v) for k, v in node.items()}
            if "$ref" in node:
                target = dict(defs[node["$ref"].split("/")[-1]])
                extra = {k: v for k, v in node.items() if k != "$ref"}
                return walk({**target, **extra})
            return {k: walk(v, in_properties=(k == "properties")) for k, v in node.items() if k != "title"}
        if isinstance(node, list):
            return [walk(x) for x in node]
        return node

    return walk(schema)


@dataclass
class AgentTool:
    name: str
    description: str
    input_model: type[BaseModel]
    handler: Callable[[Any], str | dict | list]
    terminal: bool = False  # calling it successfully ends the agent run

    def definition(self) -> dict:
        schema = _inline_refs(self.input_model.model_json_schema())
        schema.pop("title", None)
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": schema,
            "eager_input_streaming": True,
        }


class LLMClient(Protocol):
    def create(self, **params) -> Any: ...


class AnthropicClient:
    """Streams a turn and returns the final BetaMessage."""

    def __init__(self):
        import anthropic

        self._anthropic = anthropic
        self.client = anthropic.Anthropic(max_retries=4)

    def create(self, **params):
        last_err: Exception | None = None
        for attempt in range(3):
            try:
                with self.client.beta.messages.stream(**params) as stream:
                    return stream.get_final_message()
            except ValueError as e:  # unparseable streamed tool JSON -> re-issue the request
                last_err = e
                time.sleep(1 + attempt)
        raise RuntimeError(f"stream failed to produce valid JSON after retries: {last_err}")


@dataclass
class AgentResult:
    final_text: str = ""
    stop: str = ""  # finished | end_turn | budget | refusal | error
    turns: int = 0
    terminal_payload: dict | None = None
    usage: dict = field(default_factory=lambda: {"input_tokens": 0, "output_tokens": 0,
                                                 "cache_read_input_tokens": 0,
                                                 "cache_creation_input_tokens": 0})
    refusal: str | None = None


def _brief_args(args: BaseModel) -> dict:
    """Tool arguments safe to show in a progress feed: no file bodies, short strings."""
    out: dict[str, Any] = {}
    for k, v in args.model_dump(mode="json").items():
        if v in (None, [], "", {}):
            continue
        if k in {"content", "source"} and isinstance(v, str):
            out["lines"] = v.count("\n") + 1
        elif isinstance(v, str):
            out[k] = v[:200]
        elif isinstance(v, list):
            out[k] = [str(x)[:120] for x in v[:8]]
        else:
            out[k] = v
    return out


def _blk(b, key, default=None):
    return b.get(key, default) if isinstance(b, dict) else getattr(b, key, default)


class Agent:
    def __init__(self, name: str, system: str, tools: list[AgentTool], *, client: LLMClient | None = None,
                 model: str = DEFAULT_MODEL, effort: str = "high", max_turns: int = 40,
                 transcript: Path | None = None, verbose: bool = True,
                 label: str | None = None):
        self.name = name
        self.system = system
        self.tools = {t.name: t for t in tools}
        self.client = client or AnthropicClient()
        self.model = model
        self.effort = effort
        self.max_turns = max_turns
        self.transcript = transcript
        self.verbose = verbose
        self.label = label  # shown instead of the model name when a stand-in client drives the agent

    # ------------------------------------------------------------------ logging
    def _log(self, kind: str, payload: Any) -> None:
        if not self.transcript:
            return
        self.transcript.parent.mkdir(parents=True, exist_ok=True)
        with self.transcript.open("a") as fh:
            fh.write(json.dumps({"t": time.time(), "agent": self.name, "kind": kind,
                                 "data": payload}, default=str) + "\n")

    def _say(self, msg: str) -> None:
        if self.verbose:
            console.print(f"[bold cyan]{self.name}[/] {msg}")

    # ------------------------------------------------------------------ tools
    def _execute(self, block) -> tuple[dict, bool, BaseModel | None]:
        """Run one tool_use block. Returns (tool_result, is_terminal, validated_args)."""
        name, tool_id, raw = _blk(block, "name"), _blk(block, "id"), _blk(block, "input") or {}
        tool = self.tools.get(name)
        if tool is None:
            self._say(f"[yellow]✗ unknown tool {name}[/]")
            return ({"type": "tool_result", "tool_use_id": tool_id, "is_error": True,
                     "content": f"Unknown tool {name!r}. Available: {sorted(self.tools)}"}, False, None)
        try:
            args = tool.input_model.model_validate(raw)
        except ValidationError as e:
            return ({"type": "tool_result", "tool_use_id": tool_id, "is_error": True,
                     "content": json.dumps({"INVALID_INPUT": str(e)[:2000]})}, False, None)
        brief = ", ".join(f"{k}={str(v)[:60]!r}" for k, v in args.model_dump().items()
                          if k not in {"content", "source"} and v not in (None, [], ""))
        self._say(f"→ {name}({brief})")
        events.emit("agent.tool_call", agent=self.name, id=tool_id, name=name, args=_brief_args(args))
        try:
            out = tool.handler(args)
            text = out if isinstance(out, str) else json.dumps(out, indent=1, default=str)
            is_error = False
        except ToolError as e:
            text, is_error = f"Error: {e}", True
        except PermissionError as e:
            text, is_error = f"Policy: {e}", True
        except Exception as e:  # tool crashed; let the model see it and adapt
            text, is_error = f"Tool failure ({type(e).__name__}): {e}", True
        if len(text) > MAX_TOOL_RESULT_CHARS:
            text = text[:MAX_TOOL_RESULT_CHARS // 2] + "\n...[truncated]...\n" + text[-MAX_TOOL_RESULT_CHARS // 2:]
        self._log("tool_result", {"tool": name, "input": raw if name not in {"write_test", "write_source"}
                                  else {k: v for k, v in raw.items() if k != "content"},
                                  "is_error": is_error, "output": text[:4000]})
        events.emit("agent.tool_result", agent=self.name, id=tool_id, name=name, is_error=is_error,
                    excerpt=text[:600])
        res = {"type": "tool_result", "tool_use_id": tool_id, "content": text}
        if is_error:
            res["is_error"] = True
            self._say(f"[yellow]✗ {text[:300]}[/]")
        return res, tool.terminal and not is_error, args

    # ------------------------------------------------------------------ loop
    def run(self, task: str) -> AgentResult:
        events.emit("agent.started", agent=self.name, model=self.label or self.model, max_turns=self.max_turns)
        result = self._run(task)
        events.emit("agent.finished", agent=self.name, stop=result.stop, turns=result.turns,
                    refusal=result.refusal, error=result.final_text[:300] if result.stop == "error" else None)
        return result

    def _run(self, task: str) -> AgentResult:
        result = AgentResult()
        messages: list[dict] = [{"role": "user", "content": task}]
        tool_defs = [t.definition() for t in self.tools.values()]
        warned = nudged = False
        self._log("start", {"model": self.model, "effort": self.effort, "task": task[:4000]})

        while result.turns < self.max_turns:
            result.turns += 1
            events.emit("agent.turn", agent=self.name, turn=result.turns, max_turns=self.max_turns)
            params = dict(
                model=self.model,
                max_tokens=64000,
                system=[{"type": "text", "text": self.system}],
                tools=tool_defs,
                messages=messages,
                thinking={"type": "adaptive", "display": "summarized"},
                output_config={"effort": self.effort},
                cache_control={"type": "ephemeral"},
                betas=[FALLBACK_BETA],
                fallbacks="default",
            )
            try:
                msg = self.client.create(**params)
            except Exception as e:
                result.stop = "error"
                result.final_text = f"LLM call failed: {type(e).__name__}: {e}"
                self._log("error", result.final_text)
                self._say(f"[red]{result.final_text}[/]")
                return result

            u = getattr(msg, "usage", None)
            for k in result.usage:
                result.usage[k] += int(getattr(u, k, 0) or 0)
            content = list(msg.content)
            self._log("assistant", {"stop_reason": msg.stop_reason,
                                    "content": [c.to_dict() if hasattr(c, "to_dict") else c for c in content]})
            for c in content:
                if _blk(c, "type") == "thinking" and _blk(c, "thinking"):
                    self._say(f"[dim]thinking: {_blk(c, 'thinking')[:300]}[/]")
                    events.emit("agent.thinking", agent=self.name, text=_blk(c, "thinking")[:600])
                elif _blk(c, "type") == "text" and _blk(c, "text"):
                    self._say(f"[white]{_blk(c, 'text')[:600]}[/]")
                    events.emit("agent.say", agent=self.name, text=_blk(c, "text")[:800])

            if msg.stop_reason == "refusal":
                details = getattr(msg, "stop_details", None)
                result.stop = "refusal"
                result.refusal = f"{getattr(details, 'category', None)}: {getattr(details, 'explanation', '')}"
                self._say(f"[yellow]model declined this turn ({result.refusal})[/]")
                return result

            messages.append({"role": "assistant", "content": content})
            tool_uses = [c for c in content if _blk(c, "type") == "tool_use"]

            if msg.stop_reason == "pause_turn":
                continue

            if msg.stop_reason == "max_tokens" and tool_uses:
                messages.append({"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": _blk(t, "id"), "is_error": True,
                     "content": "Your tool input was cut off by the output limit and was NOT executed. "
                                "Retry with smaller content (e.g. split large files)."}
                    for t in tool_uses]})
                continue

            if not tool_uses:
                result.final_text = "\n".join(_blk(c, "text") for c in content if _blk(c, "type") == "text")
                terminal_tools = [t.name for t in self.tools.values() if t.terminal]
                if terminal_tools and not nudged:
                    nudged = True
                    messages.append({"role": "user", "content":
                                     f"Please submit your results by calling `{terminal_tools[0]}`."})
                    continue
                result.stop = "end_turn"
                return result

            executed = [self._execute(t) for t in tool_uses]
            results = [r for r, _, _ in executed]
            terminal = next((args for _, term, args in executed if term), None)
            if terminal is not None:
                result.stop = "finished"
                result.terminal_payload = terminal.model_dump()
                return result
            messages.append({"role": "user", "content": results})

            remaining = self.max_turns - result.turns
            if remaining <= 3 and not warned:
                warned = True
                terminal_tools = [t.name for t in self.tools.values() if t.terminal]
                messages.append({"role": "system", "content":
                                 f"Turn budget nearly exhausted ({remaining} turns left). Record any remaining "
                                 f"results now and call `{terminal_tools[0] if terminal_tools else 'finish'}`."})

        result.stop = "budget"
        self._say("[yellow]turn budget exhausted[/]")
        return result
