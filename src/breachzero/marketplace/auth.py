"""Wallet-only authentication: Sign-In with Ethereum (EIP-4361).

There are no passwords and no user table to speak of: the wallet address is the identity.

    GET  /api/auth/nonce    a single-use nonce
    POST /api/auth/verify   the signed SIWE message; sets the session cookie
    GET  /api/auth/me       who is signed in, and their roles
    POST /api/auth/logout

The message is verified with `siwe-py`: signature (EOA, and EIP-1271 contract wallets when the
message's chain has an RPC configured here), domain, nonce, expiry. On top of that this module
checks that the nonce was issued by this server and has not been used, that the message is
recent, and that its chain is one this backend serves.

The session is an opaque random token in an HttpOnly, SameSite=Lax cookie (Secure in production).
Only its SHA-256 is stored, so a database leak does not yield usable sessions. Roles are never
read from the client: they are derived on every request from the chain and from verification
records (see `permissions`).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import secrets
from urllib.parse import urlparse

from eth_utils import to_checksum_address
from pydantic import BaseModel
from siwe import SiweMessage, VerificationError, generate_nonce
from web3 import HTTPProvider

from breachzero.marketplace.chain import ChainService, allowed_chains
from breachzero.marketplace.crypto import is_production
from breachzero.marketplace.db import MarketStore

COOKIE = "bz_session"
NONCE_TTL = 10 * 60
MAX_MESSAGE_AGE = 15 * 60
MAX_CLOCK_SKEW = 5 * 60


class AuthError(Exception):
    def __init__(self, message: str, code: str = "unauthorized", status: int = 401):
        super().__init__(message)
        self.code, self.status = code, status


class Session(BaseModel):
    address: str            # checksum address
    chain_id: int | None = None
    expires_at: float = 0.0

    @property
    def key(self) -> str:
        return self.address.lower()


def session_ttl() -> int:
    return int(os.environ.get("BREACHZERO_SESSION_TTL") or 7 * 24 * 3600)


def cookie_params() -> dict:
    """HttpOnly keeps the token away from scripts; SameSite=Lax keeps it off cross-site POSTs."""
    secure = is_production() or (os.environ.get("BREACHZERO_COOKIE_SECURE") or "").lower() in {"1", "true", "yes"}
    return {"key": COOKIE, "httponly": True, "samesite": "lax", "secure": secure, "path": "/",
            "max_age": session_ttl()}


def allowed_domains(host: str | None) -> set[str]:
    """Domains a SIWE message may be issued for.

    The domain in the message is what the user's wallet showed them, so it has to be *this* site,
    and what "this site" is must not come from the request. A `Host` header is chosen by whoever
    sends the request: a phishing page could have a visitor sign a message that truthfully names
    the phishing domain and then replay it here with a matching `Host`. So the list comes from
    `BREACHZERO_SIWE_DOMAINS`, which a production deployment must set. Without it, only a loopback
    host is accepted (a developer's own machine).
    """
    raw = os.environ.get("BREACHZERO_SIWE_DOMAINS")
    if raw:
        return {d.strip().lower() for d in raw.split(",") if d.strip()}
    if is_production() or not host:
        return set()
    from breachzero.policy import is_loopback_url

    return {host.lower()} if is_loopback_url(f"http://{host}") else set()


class AuthService:
    def __init__(self, db: MarketStore, chain: ChainService | None = None):
        self.db, self.chain = db, chain

    def new_nonce(self) -> str:
        nonce = generate_nonce()
        self.db.add_nonce(nonce, NONCE_TTL)
        return nonce

    def verify(self, message: str, signature: str, *, host: str | None) -> tuple[str, Session]:
        """Check a signed SIWE message and open a session. Returns (cookie token, session)."""
        try:
            msg = SiweMessage.from_message(message)
        except Exception as e:
            raise AuthError("the message is not a valid Sign-In with Ethereum message", "bad_message", 400) from e
        domains = allowed_domains(host)
        if not domains:
            raise AuthError("sign-in is not configured for this address: set BREACHZERO_SIWE_DOMAINS to the "
                            "site's domain", "siwe_not_configured", 503)
        if msg.domain.lower() not in domains:
            raise AuthError(f"this message was issued for {msg.domain}, not for this site", "wrong_domain")
        if (urlparse(str(msg.uri)).netloc or "").lower() != msg.domain.lower():
            raise AuthError("the message's URI does not belong to its domain", "wrong_uri")
        if int(msg.chain_id) not in allowed_chains():
            raise AuthError(f"chain {msg.chain_id} is not served by this backend", "wrong_chain")
        try:
            issued = dt.datetime.fromisoformat(str(msg.issued_at).replace("Z", "+00:00"))
        except ValueError as e:
            raise AuthError("the message has no valid issued-at time", "bad_message", 400) from e
        age = (dt.datetime.now(dt.timezone.utc) - issued).total_seconds()
        if age > MAX_MESSAGE_AGE or age < -MAX_CLOCK_SKEW:
            raise AuthError("the message is too old; sign in again", "stale_message")
        # Burn the nonce before looking at the signature: a nonce is good for one attempt.
        if not self.db.consume_nonce(msg.nonce):
            raise AuthError("the nonce is unknown, expired or already used", "bad_nonce")
        provider = None
        if self.chain is not None and int(msg.chain_id) == self.chain.dep.chain_id:
            provider = HTTPProvider(self.chain.dep.rpc_url)   # lets siwe check EIP-1271 contract wallets
        try:
            msg.verify(signature, domain=msg.domain, nonce=msg.nonce, provider=provider)
        except VerificationError as e:
            raise AuthError(f"signature verification failed: {type(e).__name__}", "bad_signature") from e
        except Exception as e:   # malformed signature bytes and the like
            raise AuthError("signature verification failed", "bad_signature") from e

        address = to_checksum_address(msg.address)
        token = secrets.token_urlsafe(32)
        ttl = session_ttl()
        self.db.add_session(hashlib.sha256(token.encode()).hexdigest(), address, int(msg.chain_id), ttl)
        self.db.touch_user(address)
        return token, Session(address=address, chain_id=int(msg.chain_id),
                              expires_at=dt.datetime.now().timestamp() + ttl)

    def session(self, token: str | None) -> Session | None:
        if not token:
            return None
        row = self.db.session(hashlib.sha256(token.encode()).hexdigest())
        if row is None:
            return None
        return Session(address=to_checksum_address(row["address"]), chain_id=row["chain_id"],
                       expires_at=row["expires_at"])

    def logout(self, token: str | None) -> None:
        if token:
            self.db.revoke_session(hashlib.sha256(token.encode()).hexdigest())


def same_origin(origin: str | None, host: str | None) -> bool:
    """CSRF guard for state-changing requests: a browser sends Origin on cross-site POSTs, and it
    must be this site (or an origin listed in BREACHZERO_ALLOWED_ORIGINS). No Origin header means
    a non-browser client, which cannot carry someone else's cookie."""
    if not origin:
        return True
    netloc = (urlparse(origin).netloc or "").lower()
    extra = {o.strip().lower() for o in (os.environ.get("BREACHZERO_ALLOWED_ORIGINS") or "").split(",") if o.strip()}
    return netloc == (host or "").lower() or origin.lower() in extra or netloc in extra
