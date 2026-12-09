"""Structured progress events.

The audit pipeline, the agents, the tool adapters and the monitor call `emit()` at the
points worth showing to an operator. When nothing is listening (plain CLI use) the calls
are no-ops. The web server installs a sink per run with `capture()`; the sink is held in
a ContextVar, so concurrent runs in different threads never see each other's events.

Events are plain dicts: {"type": "<area>.<what>", ...payload}. They describe what the
harness did and observed. They are never used for control flow.
"""

from __future__ import annotations

import functools
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Callable

Sink = Callable[[str, dict], None]

_sink: ContextVar[Sink | None] = ContextVar("breachzero_event_sink", default=None)


def emit(type: str, **data: Any) -> None:
    sink = _sink.get()
    if sink is None:
        return
    try:
        sink(type, data)
    except Exception:  # a broken listener must never break an audit
        pass


def listening() -> bool:
    return _sink.get() is not None


@contextmanager
def capture(sink: Sink):
    """Route emit() calls made in this thread/context to `sink`."""
    token = _sink.set(sink)
    try:
        yield
    finally:
        _sink.reset(token)


def traced(tool: str, detail: Callable[..., dict] | None = None):
    """Wrap a tool adapter that returns (ToolRun, ...) with tool.started / tool.finished events."""

    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            if not listening():
                return fn(*args, **kwargs)
            call_id = uuid.uuid4().hex[:8]
            extra = {}
            if detail:
                try:
                    extra = {k: v for k, v in detail(*args, **kwargs).items() if v is not None}
                except Exception:
                    extra = {}
            emit("tool.started", id=call_id, tool=tool, **extra)
            t0 = time.monotonic()
            try:
                out = fn(*args, **kwargs)
            except Exception as e:
                emit("tool.finished", id=call_id, tool=tool, ok=False, available=True,
                     duration_s=round(time.monotonic() - t0, 2), summary=f"{type(e).__name__}: {e}"[:240])
                raise
            tr = out[0] if isinstance(out, tuple) else out
            emit("tool.finished", id=call_id, tool=tool, ok=bool(getattr(tr, "ok", True)),
                 available=bool(getattr(tr, "available", True)),
                 duration_s=round(time.monotonic() - t0, 2),
                 summary=(getattr(tr, "summary", "") or "")[:240])
            return out

        return wrapper

    return deco
