"""Encryption at rest for everything that could help exploit an unpatched contract: private
findings, reports, scenarios, witnesses, proof metrics and findings trees.

Fernet (AES-128-CBC with HMAC-SHA256, from the `cryptography` package) with key rotation through
`MultiFernet`. The key comes from `BREACHZERO_VAULT_KEY` (one or more comma-separated Fernet keys,
newest first). On a development machine a key file is created on first use so the app runs with no
setup; a production deployment (`BREACHZERO_ENV=production`) refuses to start without the variable.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

log = logging.getLogger("breachzero.vault")


class VaultError(RuntimeError):
    pass


def is_production() -> bool:
    return (os.environ.get("BREACHZERO_ENV") or "").strip().lower() in {"production", "prod"}


class Vault:
    def __init__(self, keys: list[bytes]):
        if not keys:
            raise VaultError("no encryption key")
        try:
            self._fernet = MultiFernet([Fernet(k) for k in keys])
        except ValueError as e:
            raise VaultError("BREACHZERO_VAULT_KEY is not a valid Fernet key "
                             "(generate one with `breachzero market vault-key`)") from e

    @staticmethod
    def generate_key() -> str:
        return Fernet.generate_key().decode()

    @classmethod
    def from_env(cls, state_dir: Path) -> "Vault":
        raw = (os.environ.get("BREACHZERO_VAULT_KEY") or "").strip()
        if raw:
            return cls([k.strip().encode() for k in raw.split(",") if k.strip()])
        if is_production():
            raise VaultError("BREACHZERO_VAULT_KEY must be set in production: private reports are stored encrypted")
        path = Path(state_dir) / ".vault.key"
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(Fernet.generate_key())
            log.warning("created a development vault key at %s; set BREACHZERO_VAULT_KEY for real deployments", path)
        return cls([path.read_bytes().strip()])

    def seal(self, obj: Any) -> str:
        """Encrypt a JSON-serialisable value."""
        return self._fernet.encrypt(json.dumps(obj, default=str, separators=(",", ":")).encode()).decode()

    def open(self, token: str | None) -> Any:
        if not token:
            return None
        try:
            return json.loads(self._fernet.decrypt(token.encode()))
        except InvalidToken as e:
            raise VaultError("stored data could not be decrypted with the configured vault key") from e
