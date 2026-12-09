"""Long-running marketplace work: audits, agent runs, proving, disclosure.

A job is a row in the database before it starts and after it ends, so its state survives the
process. One worker thread runs it; its progress events go to the shared `events` table (stream =
job id) and can be polled or tailed over SSE by people authorized for the job's request.

* Duplicates: a job has a `key` (for example `agent:<finding>`). Submitting a key that is already
  queued or running returns the existing job instead of starting a second one.
* Restarts: jobs a previous process left unfinished are marked `interrupted` at start-up. They
  are not silently re-run; the work they belong to (an agent run) keeps its own per-stage state,
  so re-submitting continues from the last completed stage.
* Failures: an exception ends the job as `failed` with the error recorded; nothing is retried
  automatically.
* History: jobs are never deleted, and each records how many times its key has been run.

These streams are private. They are never served to anonymous visitors, and they are not stored in
clear either: an agent's progress events name findings, invariants and tiers, so each event is
sealed with the vault key before it is written to the `events` table (type and payload alike) and
opened again only for an authorized reader.
"""

from __future__ import annotations

import logging
import threading
import traceback
from collections.abc import Callable

from breachzero import events
from breachzero.marketplace.db import MarketStore, new_id
from breachzero.models import utcnow
from breachzero.server.core import EventLog

log = logging.getLogger("breachzero.jobs")
ACTIVE = ("queued", "running")
INTERRUPTED = "The server stopped while this job was running. Start it again to continue."


class JobManager:
    def __init__(self, db: MarketStore):
        self.db = db
        self.logs: dict[str, EventLog] = {}
        self.threads: dict[str, threading.Thread] = {}
        self._lock = threading.Lock()

    def recover(self) -> int:
        """Close out jobs left running by a previous process."""
        n = 0
        for status in ACTIVE:
            for job in self.db.list("job", status=status):
                self._save(job["id"], {**self._doc(job), "error": INTERRUPTED, "finished_at": utcnow()},
                           job["request_id"], "interrupted")
                n += 1
        return n

    @staticmethod
    def _doc(job: dict) -> dict:
        return {k: job.get(k) for k in ("kind", "key", "meta", "started_at", "finished_at", "error", "result", "attempt")}

    def _save(self, job_id: str, doc: dict, request_id: str | None, status: str) -> None:
        self.db.put("job", job_id, doc, request_id=request_id, status=status)

    def submit(self, kind: str, key: str, fn: Callable[[str], dict | None], *, request_id: str | None,
               meta: dict | None = None, wait: bool = False) -> tuple[str, bool]:
        """Start `fn(job_id)` in a worker thread. Returns (job id, whether a new job was created)."""
        with self._lock:
            history = [j for j in self.db.list("job", request_id=request_id) if j.get("key") == key]
            running = next((j for j in history if j["status"] in ACTIVE), None)
            if running is not None:
                return running["id"], False
            job_id = new_id("job-")
            doc = {"kind": kind, "key": key, "meta": meta or {}, "started_at": utcnow(), "finished_at": None,
                   "error": None, "result": None, "attempt": len(history) + 1}
            self._save(job_id, doc, request_id, "running")
            event_log = EventLog(on_append=lambda ev, s=job_id: self.db.store.add_event(s, self._seal(ev)))
            self.logs[job_id] = event_log

        def work():
            status = "finished"
            with events.capture(event_log.append):
                events.emit("job.started", id=job_id, kind=kind, attempt=doc["attempt"])
                try:
                    doc["result"] = fn(job_id)
                except Exception as e:
                    traceback.print_exc()
                    status, doc["error"] = "failed", f"{type(e).__name__}: {e}"[:600]
                    events.emit("job.failed", id=job_id, error=doc["error"])
                else:
                    events.emit("job.finished", id=job_id)
            doc["finished_at"] = utcnow()
            try:  # the record is final before the stream closes
                self._save(job_id, doc, request_id, status)
            except Exception:
                log.exception("could not record the result of %s", job_id)
            event_log.close()
            with self._lock:
                self.threads.pop(job_id, None)

        thread = threading.Thread(target=work, name=job_id, daemon=True)
        with self._lock:
            self.threads[job_id] = thread
        thread.start()
        if wait:
            thread.join()
        return job_id, True

    def _seal(self, ev: dict) -> dict:
        payload = {k: v for k, v in ev.items() if k not in ("seq", "t")}
        return {"seq": ev["seq"], "t": ev["t"], "type": "job.event", "sealed": self.db.vault.seal(payload)}

    def _open(self, ev: dict) -> dict:
        if "sealed" not in ev:
            return ev
        return {"seq": ev["seq"], "t": ev["t"], **self.db.vault.open(ev["sealed"])}

    def get(self, job_id: str) -> dict | None:
        job = self.db.get("job", job_id)
        if job is None:
            return None
        if job["status"] in ACTIVE and job_id not in self.threads:
            job = {**job, "status": "interrupted", "error": INTERRUPTED}
        return job

    def list(self, request_id: str) -> list[dict]:
        return [self.get(j["id"]) for j in self.db.list("job", request_id=request_id)]

    def log_for(self, job_id: str) -> EventLog | None:
        if job_id in self.logs and not self.logs[job_id].closed:
            return self.logs[job_id]
        if self.db.get("job", job_id) is None:
            return None
        return EventLog.replay([self._open(ev) for ev in self.db.store.events(job_id)])

    def wait(self, job_id: str, timeout: float | None = None) -> None:
        thread = self.threads.get(job_id)
        if thread is not None:
            thread.join(timeout)
