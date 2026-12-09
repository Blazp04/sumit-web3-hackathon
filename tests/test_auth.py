"""Wallet sign-in (SIWE), sessions, roles and the operator-console guard. No chain needed."""

import datetime as dt

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct
from fastapi.testclient import TestClient
from siwe import SiweMessage

from breachzero.marketplace.crypto import Vault, VaultError
from breachzero.marketplace.models import Role
from breachzero.marketplace.service import Marketplace
from breachzero.server.app import create_app
from breachzero.store import Store

ALICE, BOB = Account.create(), Account.create()


@pytest.fixture(autouse=True)
def site(monkeypatch):
    """The deployment's own domain, as an operator would configure it (the test client's host)."""
    monkeypatch.setenv("BREACHZERO_SIWE_DOMAINS", "testserver")
    monkeypatch.delenv("BREACHZERO_ENV", raising=False)


@pytest.fixture
def market(tmp_path):
    store = Store(path=tmp_path / "bz.db")
    store.init()
    m = Marketplace(store, state_dir=tmp_path / "market", chain=None, vault=Vault([Vault.generate_key().encode()]))
    yield m
    store.close()


@pytest.fixture
def app(market):
    return create_app(market.db.store, market)


def siwe(client, account, *, domain="testserver", uri=None, chain_id=31337, issued=None, nonce=None) -> tuple[str, str]:
    nonce = nonce or client.get("/api/auth/nonce").json()["nonce"]
    issued = issued or dt.datetime.now(dt.timezone.utc)
    message = SiweMessage(domain=domain, address=account.address, statement="Sign in to BreachZero.",
                          uri=uri or f"http://{domain}", version="1", chain_id=chain_id, nonce=nonce,
                          issued_at=issued.isoformat(timespec="seconds").replace("+00:00", "Z")).prepare_message()
    return message, "0x" + account.sign_message(encode_defunct(text=message)).signature.hex().removeprefix("0x")


def sign_in(client, account, **kw):
    message, signature = siwe(client, account, **kw)
    return client.post("/api/auth/verify", json={"message": message, "signature": signature})


def test_sign_in_sets_a_hardened_session_cookie(app, market, monkeypatch):
    c = TestClient(app)
    res = sign_in(c, ALICE)
    assert res.status_code == 200 and res.json() == {"authenticated": True, "address": ALICE.address, "chain_id": 31337, "roles": []}
    cookie = res.headers["set-cookie"]
    assert "bz_session=" in cookie and "HttpOnly" in cookie and "SameSite=lax" in cookie and "Path=/" in cookie
    assert "Secure" not in cookie                                        # plain http in development
    assert c.get("/api/auth/me").json()["address"] == ALICE.address

    # Only a hash of the token is stored.
    token = c.cookies["bz_session"]
    with market.db.store.connect() as conn:
        rows = conn.all("SELECT token_hash, address FROM market_sessions")
    assert len(rows) == 1 and token not in rows[0]["token_hash"] and len(rows[0]["token_hash"]) == 64

    assert c.post("/api/auth/logout").json() == {"authenticated": False}
    assert c.get("/api/auth/me").json()["authenticated"] is False
    assert TestClient(app, cookies={"bz_session": token}).get("/api/auth/me").json()["authenticated"] is False   # revoked server-side

    monkeypatch.setenv("BREACHZERO_ENV", "production")
    assert "Secure" in sign_in(TestClient(app), ALICE).headers["set-cookie"]


def test_a_nonce_works_once_and_only_if_this_server_issued_it(app):
    c = TestClient(app)
    message, signature = siwe(c, ALICE)
    assert c.post("/api/auth/verify", json={"message": message, "signature": signature}).status_code == 200
    replay = TestClient(app).post("/api/auth/verify", json={"message": message, "signature": signature})
    assert replay.status_code == 401 and "nonce" in replay.json()["detail"]
    made_up = sign_in(TestClient(app), ALICE, nonce="abcdefgh12345678")
    assert made_up.status_code == 401 and "nonce" in made_up.json()["detail"]

    # A failed attempt burns the nonce too: it cannot be retried with another signature.
    c2 = TestClient(app)
    message, _ = siwe(c2, ALICE)
    wrong = "0x" + BOB.sign_message(encode_defunct(text=message)).signature.hex().removeprefix("0x")
    assert c2.post("/api/auth/verify", json={"message": message, "signature": wrong}).status_code == 401
    good = "0x" + ALICE.sign_message(encode_defunct(text=message)).signature.hex().removeprefix("0x")
    assert c2.post("/api/auth/verify", json={"message": message, "signature": good}).status_code == 401


@pytest.mark.parametrize("kw,needle", [
    ({"domain": "evil.example"}, "issued for evil.example"),
    ({"uri": "https://evil.example/login"}, "URI"),
    ({"chain_id": 1}, "chain 1"),
    ({"issued": dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)}, "too old"),
    ({"issued": dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2)}, "too old"),
])
def test_messages_for_another_site_chain_or_time_are_refused(app, kw, needle):
    res = sign_in(TestClient(app), ALICE, **kw)
    assert res.status_code == 401 and needle in res.json()["detail"]


def test_garbage_is_rejected_cleanly_and_cross_site_posts_are_refused(app):
    c = TestClient(app)
    assert c.post("/api/auth/verify", json={"message": "hello", "signature": "0x00"}).status_code == 400
    message, _ = siwe(c, ALICE)
    assert c.post("/api/auth/verify", json={"message": message, "signature": "0xzz"}).status_code == 401
    message, signature = siwe(c, ALICE)
    cross = c.post("/api/auth/verify", json={"message": message, "signature": signature},
                   headers={"origin": "https://evil.example"})
    assert cross.status_code == 403
    assert c.post("/api/auth/verify", json={"message": message, "signature": signature},
                  headers={"origin": "http://testserver"}).status_code == 200


def test_the_sign_in_domain_is_configuration_never_the_callers_host_header(app, monkeypatch):
    monkeypatch.setenv("BREACHZERO_SIWE_DOMAINS", "app.breachzero.example")
    assert sign_in(TestClient(app), ALICE).status_code == 401            # the request's Host does not count
    assert sign_in(TestClient(app), ALICE, domain="app.breachzero.example").status_code == 200

    # A phishing site has a visitor sign a message that truthfully names the phishing domain, then
    # replays it here with a matching Host header. The Host header must not make that message valid.
    phished, signature = siwe(TestClient(app), ALICE, domain="evil.example")
    replay = TestClient(app).post("/api/auth/verify", json={"message": phished, "signature": signature},
                                  headers={"host": "evil.example"})
    assert replay.status_code == 401 and "evil.example" in replay.json()["detail"]

    # With nothing configured, only a developer's own machine is accepted ...
    monkeypatch.delenv("BREACHZERO_SIWE_DOMAINS")
    local = TestClient(app, base_url="http://127.0.0.1:8787")
    assert sign_in(local, ALICE, domain="127.0.0.1:8787").status_code == 200
    spoofed, signature = siwe(TestClient(app), ALICE, domain="evil.example")
    res = TestClient(app).post("/api/auth/verify", json={"message": spoofed, "signature": signature},
                               headers={"host": "evil.example"})
    assert res.status_code == 503 and "BREACHZERO_SIWE_DOMAINS" in res.json()["detail"]
    # ... and a production deployment accepts nothing until the operator names its domain.
    monkeypatch.setenv("BREACHZERO_ENV", "production")
    prod = TestClient(app, base_url="http://127.0.0.1:8787")
    assert sign_in(prod, ALICE, domain="127.0.0.1:8787").status_code == 503


def test_roles_are_facts_about_an_address_never_claims_from_the_client(app, market, monkeypatch):
    c = TestClient(app)
    sign_in(c, ALICE)
    assert market.perms.global_roles(ALICE.address) == set()
    # Nothing the client sends changes that.
    spoofed = c.get("/api/auth/me", headers={"x-roles": "operator", "x-role": "operator"}, params={"role": "operator"})
    assert spoofed.json()["roles"] == []
    assert c.post("/api/market/dev/time-travel", json={"seconds": 60, "role": "operator"}).status_code == 403

    monkeypatch.setenv("BREACHZERO_OPERATORS", ALICE.address.lower())
    monkeypatch.setenv("BREACHZERO_ARBITERS", f"{BOB.address}, {ALICE.address}")
    assert market.perms.global_roles(ALICE.address) == {Role.OPERATOR, Role.ARBITER}
    assert c.get("/api/auth/me").json()["roles"] == ["arbiter", "operator"]

    request = {"id": "r1", "requester": BOB.address, "controller": ALICE.address, "controller_verified": False,
               "onchain_id": None, "chain_id": 31337, "escrow": "0x" + "00" * 20}
    assert market.perms.request_roles(BOB.address, request) == {Role.REQUESTER}
    assert market.perms.request_roles(ALICE.address, request) == set()               # named, but not verified
    assert Role.CONTROLLER in market.perms.request_roles(ALICE.address, {**request, "controller_verified": True})
    monkeypatch.delenv("BREACHZERO_OPERATORS")
    assert not market.perms.can_view_private(BOB.address, request)
    assert not market.perms.can_view_private(None, request)


def test_marketplace_pages_degrade_without_a_chain(app):
    c = TestClient(app)
    config = c.get("/api/market/config").json()
    assert config["chain"] is None and config["fixtures"][0]["id"] == "fixture:demo-vault"
    assert "sk-" not in str(config) and "api_key" not in str(config["llm"])
    assert c.get("/api/market/requests").json() == []
    assert c.get("/api/market/requests/nope").status_code == 404
    sign_in(c, ALICE)
    res = c.post("/api/market/requests", json={"title": "Vault", "repo": "fixture:demo-vault", "goal": "10"})
    assert res.status_code == 503 and "chain is not available" in res.json()["detail"]


def test_the_operator_console_can_be_put_behind_an_operator_session(market, monkeypatch):
    monkeypatch.setenv("BREACHZERO_REQUIRE_AUTH", "true")
    guarded = create_app(market.db.store, market)
    c = TestClient(guarded)
    assert c.get("/api/health").status_code == 200                       # stays open
    assert c.get("/api/market/requests").status_code == 200              # authorizes itself
    for path in ("/api/runs", "/api/monitor/sessions", "/api/system", "/api/runs/20260101-000000-abcdef/stream"):
        assert c.get(path).status_code == 401, path
    sign_in(c, ALICE)
    assert c.get("/api/runs").status_code == 403                         # signed in, but not an operator
    monkeypatch.setenv("BREACHZERO_OPERATORS", ALICE.address)
    assert c.get("/api/runs").status_code == 200


def test_the_vault_encrypts_and_refuses_to_run_keyless_in_production(tmp_path, monkeypatch):
    old_key, new_key = Vault.generate_key().encode(), Vault.generate_key().encode()
    vault = Vault([old_key])
    token = vault.seal({"title": "Loyalty rebate drains the pool", "salt": "0x" + "ab" * 32})
    assert "Loyalty" not in token and "abab" not in token and vault.open(token)["title"].startswith("Loyalty")
    with pytest.raises(VaultError):
        Vault([new_key]).open(token)                                     # another key cannot read it
    rotated = Vault([new_key, old_key])                                  # key rotation: newest first, old still opens
    assert rotated.open(token)["salt"].startswith("0xab") and Vault([new_key]).open(rotated.seal({"ok": 1})) == {"ok": 1}

    monkeypatch.delenv("BREACHZERO_VAULT_KEY", raising=False)
    dev = Vault.from_env(tmp_path)
    key_file = tmp_path / ".vault.key"
    assert key_file.exists() and oct(key_file.stat().st_mode & 0o777) == "0o600"
    assert Vault.from_env(tmp_path).open(dev.seal({"a": 1})) == {"a": 1}  # the same development key is reused
    monkeypatch.setenv("BREACHZERO_ENV", "production")
    with pytest.raises(VaultError, match="BREACHZERO_VAULT_KEY"):
        Vault.from_env(tmp_path / "prod")
    monkeypatch.setenv("BREACHZERO_VAULT_KEY", "not-a-key")
    with pytest.raises(VaultError, match="not a valid Fernet key"):
        Vault.from_env(tmp_path / "prod")
