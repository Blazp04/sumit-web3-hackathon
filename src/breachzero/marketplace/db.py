"""Marketplace tables, in the same database as the rest of the app (`breachzero.store.Store`).

Every marketplace record is a row of `market_docs`: a few indexed columns, a `doc`, and a `secret`
holding the sensitive part encrypted by the vault. Public code never opens `secret`.

The `doc` column is not all plaintext either. A finding's tier, verification status or fix status,
a job's result ("3 findings"), a request's reported fix deployments: each of these tells a reader of
the database something about an unpatched contract. So for those kinds only an allowlist of fields
is stored in clear (what is public anyway once disclosed) and the rest of the document is sealed
with the same vault key into `_sealed`. `get` and `list` put the two back together, so the
application sees one document; someone reading the table sees ciphertext.

On-chain money is not mirrored here. Balances, phases and payouts are read from the escrow; the
`market_chain_events` table is an index of its event log (donor lists, timelines), nothing more.
"""

from __future__ import annotations

import re
import time
import uuid
from typing import Any

from breachzero.marketplace.crypto import Vault
from breachzero.models import utcnow
from breachzero.store import Store, _loads

SCHEMA = """
CREATE TABLE IF NOT EXISTS market_docs(
  kind TEXT NOT NULL,              -- request | verification | pact | finding | agent_run | remediation | report | job | attestation
  id TEXT NOT NULL,
  request_id TEXT,
  status TEXT,
  created_at TEXT, updated_at TEXT,
  doc {JSON} NOT NULL,             -- non-sensitive fields
  secret TEXT,                     -- vault-encrypted JSON: findings, scenarios, witnesses, reports
  PRIMARY KEY (kind, id));
CREATE INDEX IF NOT EXISTS idx_market_docs_request ON market_docs(kind, request_id);
CREATE TABLE IF NOT EXISTS market_users(
  address TEXT PRIMARY KEY, created_at TEXT, last_seen TEXT, logins BIGINT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS market_nonces(
  nonce TEXT PRIMARY KEY, created_at {FLOAT}, expires_at {FLOAT}, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS market_sessions(
  token_hash TEXT PRIMARY KEY,     -- sha256 of the cookie value; the value itself is never stored
  address TEXT NOT NULL, chain_id BIGINT,
  created_at {FLOAT}, expires_at {FLOAT}, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS market_chain_events(
  chain_id BIGINT NOT NULL, escrow TEXT NOT NULL, tx TEXT NOT NULL, log_index INTEGER NOT NULL,
  block BIGINT, block_time BIGINT, name TEXT NOT NULL, onchain_id TEXT,
  args {JSON} NOT NULL, handled INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (chain_id, tx, log_index));
CREATE INDEX IF NOT EXISTS idx_market_events_request ON market_chain_events(chain_id, escrow, onchain_id, block, log_index);
CREATE TABLE IF NOT EXISTS market_cursors(key TEXT PRIMARY KEY, value BIGINT NOT NULL);
"""


# kind -> fields that stay in clear. Everything else in a document of that kind is sealed.
PLAIN_FIELDS = {
    # Set at disclosure, and public from then on.
    "finding": {"disclosed", "disclosed_at", "public", "proof_ref", "attestations", "registry_key"},
    "job": {"kind", "key", "started_at", "finished_at", "attempt"},
}
# kind -> fields that are sealed; the rest of the document stays in clear.
SEALED_FIELDS = {
    "request": {"deployments"},
    # A clean report's summary is nearly guessable, so its hash stays out of sight until the reveal.
    "report": {"summary_hash", "technical_hash"},
}


def new_id(prefix: str = "") -> str:
    return prefix + uuid.uuid4().hex[:12]


class MarketStore:
    def __init__(self, store: Store, vault: Vault):
        self.store, self.vault = store, vault

    def init(self) -> None:
        if self.store.pg:
            schema = SCHEMA.format(JSON="JSONB", FLOAT="DOUBLE PRECISION")
            schema = re.sub(r"\bTEXT\b", 'TEXT COLLATE "C"', schema)
        else:
            schema = SCHEMA.format(JSON="TEXT", FLOAT="REAL")
        with self.store.connect() as c:
            if self.store.pg:
                c.execute("SELECT pg_advisory_xact_lock(7232)")
                c.execute(schema)
            else:
                c.raw.executescript(schema)

    # ------------------------------------------------------------------ documents
    def put(self, kind: str, id: str, doc: dict, *, request_id: str | None = None, status: str | None = None,
            secret: Any = ...) -> None:
        """Insert or replace a document. `secret` is encrypted; leave it out to keep the stored one."""
        now = utcnow()
        doc = self._split(kind, doc)
        sealed = None if secret is ... or secret is None else self.vault.seal(secret)
        with self.store.connect() as c:
            if secret is ...:
                c.execute(
                    "INSERT INTO market_docs(kind, id, request_id, status, created_at, updated_at, doc) "
                    "VALUES (?,?,?,?,?,?,?) ON CONFLICT (kind, id) DO UPDATE SET request_id = excluded.request_id, "
                    "status = excluded.status, updated_at = excluded.updated_at, doc = excluded.doc",
                    (kind, id, request_id, status, now, now, self.store._json(doc)))
            else:
                c.execute(
                    "INSERT INTO market_docs(kind, id, request_id, status, created_at, updated_at, doc, secret) "
                    "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (kind, id) DO UPDATE SET request_id = excluded.request_id, "
                    "status = excluded.status, updated_at = excluded.updated_at, doc = excluded.doc, "
                    "secret = excluded.secret",
                    (kind, id, request_id, status, now, now, self.store._json(doc), sealed))

    def _split(self, kind: str, doc: dict) -> dict:
        """The stored form of a document: clear fields, plus the rest sealed."""
        doc = {k: v for k, v in doc.items() if k != "_sealed"}
        if kind in PLAIN_FIELDS:
            hidden = {k: v for k, v in doc.items() if k not in PLAIN_FIELDS[kind]}
        elif kind in SEALED_FIELDS:
            hidden = {k: v for k, v in doc.items() if k in SEALED_FIELDS[kind]}
        else:
            return doc
        clear = {k: v for k, v in doc.items() if k not in hidden}
        return {**clear, "_sealed": self.vault.seal(hidden)} if hidden else clear

    def _row(self, r: dict) -> dict:
        doc = _loads(r["doc"]) or {}
        hidden = self.vault.open(doc.pop("_sealed", None)) or {}
        return {**doc, **hidden, "id": r["id"], "request_id": r["request_id"], "status": r["status"],
                "created_at": r["created_at"], "updated_at": r["updated_at"]}

    def raw_doc(self, kind: str, id: str) -> dict | None:
        """The document exactly as stored (tests use it to show what a reader of the table sees)."""
        with self.store.connect() as c:
            r = c.one("SELECT doc FROM market_docs WHERE kind = ? AND id = ?", (kind, id))
        return (_loads(r["doc"]) or {}) if r else None

    def get(self, kind: str, id: str) -> dict | None:
        """The non-sensitive part of a document."""
        with self.store.connect() as c:
            r = c.one("SELECT id, request_id, status, created_at, updated_at, doc FROM market_docs "
                      "WHERE kind = ? AND id = ?", (kind, id))
        return self._row(r) if r else None

    def secret(self, kind: str, id: str) -> Any:
        """The decrypted sensitive part. Callers must have checked authorization first."""
        with self.store.connect() as c:
            r = c.one("SELECT secret FROM market_docs WHERE kind = ? AND id = ?", (kind, id))
        return self.vault.open(r["secret"]) if r else None

    def list(self, kind: str, *, request_id: str | None = None, status: str | None = None) -> list[dict]:
        sql, params = "SELECT id, request_id, status, created_at, updated_at, doc FROM market_docs WHERE kind = ?", [kind]
        if request_id is not None:
            sql, params = sql + " AND request_id = ?", [*params, request_id]
        if status is not None:
            sql, params = sql + " AND status = ?", [*params, status]
        with self.store.connect() as c:
            return [self._row(r) for r in c.all(sql + " ORDER BY created_at, id", tuple(params))]

    def delete(self, kind: str, id: str) -> None:
        with self.store.connect() as c:
            c.execute("DELETE FROM market_docs WHERE kind = ? AND id = ?", (kind, id))

    def raw_secret(self, kind: str, id: str) -> str | None:
        """The stored ciphertext (tests use it to show that nothing sensitive is kept in clear)."""
        with self.store.connect() as c:
            r = c.one("SELECT secret FROM market_docs WHERE kind = ? AND id = ?", (kind, id))
        return r["secret"] if r else None

    # ------------------------------------------------------------------ users, nonces, sessions
    def touch_user(self, address: str) -> None:
        now = utcnow()
        with self.store.connect() as c:
            c.execute("INSERT INTO market_users(address, created_at, last_seen, logins) VALUES (?,?,?,1) "
                      "ON CONFLICT (address) DO UPDATE SET last_seen = excluded.last_seen, "
                      "logins = market_users.logins + 1", (address, now, now))

    def add_nonce(self, nonce: str, ttl: float) -> None:
        now = time.time()
        with self.store.connect() as c:
            c.execute("DELETE FROM market_nonces WHERE expires_at < ?", (now - 3600,))
            c.execute("INSERT INTO market_nonces(nonce, created_at, expires_at, used) VALUES (?,?,?,0)",
                      (nonce, now, now + ttl))

    def consume_nonce(self, nonce: str) -> bool:
        """Atomically mark a live nonce as used. True exactly once per nonce."""
        with self.store.connect() as c:
            cur = c.execute("UPDATE market_nonces SET used = 1 WHERE nonce = ? AND used = 0 AND expires_at >= ?",
                            (nonce, time.time()))
            return cur.rowcount == 1

    def add_session(self, token_hash: str, address: str, chain_id: int | None, ttl: float) -> None:
        now = time.time()
        with self.store.connect() as c:
            c.execute("DELETE FROM market_sessions WHERE expires_at < ?", (now,))
            c.execute("INSERT INTO market_sessions(token_hash, address, chain_id, created_at, expires_at, revoked) "
                      "VALUES (?,?,?,?,?,0)", (token_hash, address, chain_id, now, now + ttl))

    def session(self, token_hash: str) -> dict | None:
        with self.store.connect() as c:
            return c.one("SELECT address, chain_id, created_at, expires_at FROM market_sessions "
                         "WHERE token_hash = ? AND revoked = 0 AND expires_at >= ?", (token_hash, time.time()))

    def revoke_session(self, token_hash: str) -> None:
        with self.store.connect() as c:
            c.execute("UPDATE market_sessions SET revoked = 1 WHERE token_hash = ?", (token_hash,))

    # ------------------------------------------------------------------ chain event index
    def add_chain_event(self, ev: dict) -> bool:
        """Record one escrow log. Idempotent: returns False when it was already indexed."""
        with self.store.connect() as c:
            cur = c.execute(
                "INSERT INTO market_chain_events(chain_id, escrow, tx, log_index, block, block_time, name, onchain_id, "
                "args, handled) VALUES (?,?,?,?,?,?,?,?,?,0) ON CONFLICT (chain_id, tx, log_index) DO NOTHING",
                (ev["chain_id"], ev["escrow"], ev["tx"], ev["log_index"], ev["block"], ev.get("block_time"),
                 ev["name"], ev.get("onchain_id"), self.store._json(ev["args"])))
            return cur.rowcount == 1

    @staticmethod
    def _event(r: dict) -> dict:
        return {**{k: r[k] for k in ("chain_id", "escrow", "tx", "log_index", "block", "block_time", "name",
                                     "onchain_id")}, "args": _loads(r["args"]) or {}}

    def chain_events(self, chain_id: int, escrow: str, onchain_id: str | None = None,
                     names: list[str] | None = None) -> list[dict]:
        sql, params = "SELECT * FROM market_chain_events WHERE chain_id = ? AND escrow = ?", [chain_id, escrow]
        if onchain_id is not None:
            sql, params = sql + " AND onchain_id = ?", [*params, str(onchain_id)]
        if names:
            sql += f" AND name IN ({', '.join('?' * len(names))})"
            params += names
        with self.store.connect() as c:
            return [self._event(r) for r in c.all(sql + " ORDER BY block, log_index", tuple(params))]

    def unhandled_events(self, chain_id: int, escrow: str) -> list[dict]:
        with self.store.connect() as c:
            return [self._event(r) for r in c.all(
                "SELECT * FROM market_chain_events WHERE chain_id = ? AND escrow = ? AND handled = 0 "
                "ORDER BY block, log_index", (chain_id, escrow))]

    def mark_handled(self, chain_id: int, tx: str, log_index: int) -> None:
        with self.store.connect() as c:
            c.execute("UPDATE market_chain_events SET handled = 1 WHERE chain_id = ? AND tx = ? AND log_index = ?",
                      (chain_id, tx, log_index))

    def cursor(self, key: str, default: int = 0) -> int:
        with self.store.connect() as c:
            r = c.one("SELECT value FROM market_cursors WHERE key = ?", (key,))
        return int(r["value"]) if r else default

    def set_cursor(self, key: str, value: int) -> None:
        with self.store.connect() as c:
            c.execute("INSERT INTO market_cursors(key, value) VALUES (?,?) "
                      "ON CONFLICT (key) DO UPDATE SET value = excluded.value", (key, value))
