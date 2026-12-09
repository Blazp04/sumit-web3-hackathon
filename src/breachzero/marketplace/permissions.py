"""Role-based authorization.

Roles are facts about an address, established server-side:

    operator    the address is the escrow's OPERATOR, or listed in BREACHZERO_OPERATORS
    arbiter     the address is the escrow's ARBITER, or listed in BREACHZERO_ARBITERS
    requester   the address created the request (on-chain `requester`)
    controller  the address is the request's verified project controller (on-chain `controller`,
                set by the operator only after controller verification)
    donor       the address donated to the request (Donated events)
    sponsor     the address sponsored the request or opened its matching pool

An address can hold several at once. Nothing here reads a role from a request body, a header or
a cookie: the session only says *who* is calling.
"""

from __future__ import annotations

import os

from breachzero.marketplace.chain import ChainService
from breachzero.marketplace.db import MarketStore
from breachzero.marketplace.models import Role


class PermissionDenied(Exception):
    def __init__(self, message: str = "you do not have access to this", status: int = 403):
        super().__init__(message)
        self.status = status


def _env_set(name: str) -> set[str]:
    return {a.strip().lower() for a in (os.environ.get(name) or "").split(",") if a.strip()}


class Permissions:
    def __init__(self, db: MarketStore, chain: ChainService | None):
        self.db, self.chain = db, chain

    def global_roles(self, address: str) -> set[Role]:
        a, roles = address.lower(), set()
        operators, arbiters = _env_set("BREACHZERO_OPERATORS"), _env_set("BREACHZERO_ARBITERS")
        if self.chain is not None and self.chain.connected():
            for escrow in self.chain.dep.escrows:
                operators.add(self.chain.operator(escrow).lower())
                arbiters.add(self.chain.arbiter(escrow).lower())
        if a in operators:
            roles.add(Role.OPERATOR)
        if a in arbiters:
            roles.add(Role.ARBITER)
        return roles

    def request_roles(self, address: str, request: dict) -> set[Role]:
        """Roles of `address` on one request. `request` is the stored request document, whose
        `requester` and `controller` are refreshed from the escrow."""
        a, roles = address.lower(), set()
        if (request.get("requester") or "").lower() == a:
            roles.add(Role.REQUESTER)
        if (request.get("controller") or "").lower() == a and request.get("controller_verified"):
            roles.add(Role.CONTROLLER)
        if request.get("onchain_id") is not None and request.get("escrow"):
            for ev in self.db.chain_events(int(request["chain_id"]), request["escrow"], str(request["onchain_id"]),
                                           ["Donated", "Sponsored", "MatchingOpened"]):
                who = (ev["args"].get("from") or ev["args"].get("sponsor") or "").lower()
                if who == a:
                    roles.add(Role.DONOR if ev["name"] == "Donated" else Role.SPONSOR)
        return roles

    def roles(self, address: str, request: dict | None = None) -> set[Role]:
        return self.global_roles(address) | (self.request_roles(address, request) if request else set())

    def all_roles(self, address: str) -> list[str]:
        """Every role the address holds anywhere (for the account menu)."""
        roles = self.global_roles(address)
        for request in self.db.list("request"):
            roles |= self.request_roles(address, request)
        return sorted(r.value for r in roles)

    def require(self, address: str | None, request: dict | None, *allowed: Role) -> set[Role]:
        """The caller's roles, or PermissionDenied unless they include one of `allowed`."""
        if not address:
            raise PermissionDenied("sign in with your wallet first", 401)
        roles = self.roles(address, request)
        if allowed and not roles & set(allowed):
            raise PermissionDenied(f"this needs the {' or '.join(r.value for r in allowed)} role")
        return roles

    def can_view_private(self, address: str | None, request: dict) -> bool:
        """Private findings and reports: the verified controller of this request, and operators."""
        return bool(address) and bool(self.roles(address, request) & {Role.CONTROLLER, Role.OPERATOR})
