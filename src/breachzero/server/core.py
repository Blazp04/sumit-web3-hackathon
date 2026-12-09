"""Append-only event log shared between a worker thread (writer) and HTTP streams (readers)."""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path

log = logging.getLogger("breachzero.events")


class EventLog:
    """`path` keeps a JSONL copy in the run folder; `on_append` records each event elsewhere (the database).
    A failing recorder is logged and never stops the run that produces the events."""

    def __init__(self, path: Path | None = None, on_append: Callable[[dict], None] | None = None):
        self.path = path
        self.on_append = on_append
        self.events: list[dict] = []
        self.closed = False
        self._cond = threading.Condition()
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, type: str, data: dict) -> None:
        with self._cond:
            ev = {"seq": len(self.events), "t": round(time.time(), 3), "type": type, **data}
            self.events.append(ev)
            if self.path:
                with self.path.open("a") as fh:
                    fh.write(json.dumps(ev, default=str) + "\n")
            if self.on_append:
                try:
                    self.on_append(ev)
                except Exception:
                    log.exception("could not record event %s #%s", type, ev["seq"])
            self._cond.notify_all()

    def close(self) -> None:
        with self._cond:
            self.closed = True
            self._cond.notify_all()

    def wait(self, after: int, timeout: float = 10.0) -> tuple[list[dict], bool]:
        """Block until events with seq > `after` exist (or timeout). Returns (events, closed)."""
        with self._cond:
            if len(self.events) <= after + 1 and not self.closed:
                self._cond.wait(timeout)
            return self.events[after + 1:], self.closed

    @classmethod
    def replay(cls, events: list[dict]) -> "EventLog":
        """A closed log over events recorded earlier."""
        log = cls()
        log.events = list(events)
        log.closed = True
        return log

    @classmethod
    def load(cls, path: Path) -> "EventLog":
        log = cls()
        if path.exists():
            for line in path.read_text().splitlines():
                try:
                    log.events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        log.closed = True
        return log


def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return default


def write_json(path: Path, data) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str))
    tmp.replace(path)
