"""Controller verification evidence, and the operator key path of the chain service."""

import json

import httpx
import pytest
from eth_account import Account
from eth_account.messages import encode_defunct, encode_typed_data

from breachzero.marketplace.chain import CONTRACTS, ChainService
from breachzero.marketplace.controller import ControllerService, VerificationError, decide
from breachzero.marketplace.crypto import Vault
from breachzero.marketplace.db import MarketStore
from breachzero.marketplace.devchain import LocalChain
from breachzero.marketplace.zkprove import ZkProver
from breachzero.sandbox.chain import ANVIL_KEYS
from breachzero.store import Store
from breachzero.tools.base import which

OWNER, OTHER = Account.create(), Account.create()


@pytest.fixture
def db(tmp_path):
    store = Store(path=tmp_path / "bz.db")
    store.init()
    db = MarketStore(store, Vault([Vault.generate_key().encode()]))
    db.init()
    yield db
    store.close()


def request(rid="r1", repo="https://github.com/acme/vault", commit="0123abc"):
    return {"id": rid, "repo": repo, "commit": commit, "chain_id": 31337, "target": "0x" + "00" * 20}


def github(files: dict[str, str]) -> httpx.Client:
    def handler(req: httpx.Request) -> httpx.Response:
        body = files.get(req.url.path)
        return httpx.Response(200, text=body) if body is not None else httpx.Response(404, text="not found")

    return httpx.Client(transport=httpx.MockTransport(handler))


def sign(account, message: str) -> str:
    return "0x" + account.sign_message(encode_defunct(text=message)).signature.hex().removeprefix("0x")


def test_the_policy_needs_repository_evidence_and_a_signature():
    ok = lambda *names: [{"method": n, "ok": True} for n in names]   # noqa: E731
    assert not decide(ok("signed_message")) and not decide(ok("repo_file")) and not decide(ok("sourcify", "repo_file"))
    assert not decide(ok("operator_attested")) and not decide(ok("sourcify", "eip712"))
    assert decide(ok("repo_file", "signed_message")) and decide(ok("repo_file", "eip1271")) and decide(ok("operator_attested", "eip712"))
    assert not decide([{"method": "repo_file", "ok": True}, {"method": "signed_message", "ok": False}])


def test_repository_file_and_signature_verify_a_controller(db, monkeypatch):
    monkeypatch.setenv("BREACHZERO_ALLOW_GIT", "true")
    req = request()
    files: dict[str, str] = {}
    svc = ControllerService(db, None, http=github(files))
    ch = svc.challenge(req, OWNER.address)
    assert svc.challenge(req, OWNER.address)["nonce"] == ch["nonce"]                  # stable per address and request
    path = f"/acme/vault/HEAD/{ch['config_file']}"                                    # the default branch, as it is now

    assert not svc.submit(req, OWNER.address, "repo_file")["methods"][-1]["ok"]       # no file yet
    files[path] = "not json"
    assert "not valid JSON" in svc.submit(req, OWNER.address, "repo_file")["methods"][-1]["detail"]
    files[path] = json.dumps({"breachzero": {**ch["config_content"]["breachzero"], "controller": OTHER.address}})
    assert "controller" in svc.submit(req, OWNER.address, "repo_file")["methods"][-1]["detail"]
    files[path] = json.dumps(ch["config_content"])
    view = svc.submit(req, OWNER.address, "repo_file")
    assert view["methods"][-1]["ok"] and view["status"] == "pending"                  # the file alone is not enough

    wrong = svc.submit(req, OWNER.address, "signed_message", signature=sign(OTHER, ch["message"]))
    assert wrong["status"] == "pending" and "not by the controller" in wrong["methods"][-1]["detail"]
    view = svc.submit(req, OWNER.address, "signed_message", signature=sign(OWNER, ch["message"]))
    assert view["status"] == "verified" and view["verified_at"]
    stored = db.get("verification", view["id"])
    assert {m["method"] for m in stored["methods"]} == {"repo_file", "signed_message"}    # evidence is kept
    assert stored["methods"][0]["evidence"]["location"].endswith(path)


def test_evidence_cannot_be_replayed_across_requests_or_addresses(db, monkeypatch):
    monkeypatch.setenv("BREACHZERO_ALLOW_GIT", "true")
    a, b = request("r1"), request("r2")
    files: dict[str, str] = {}
    svc = ControllerService(db, None, http=github(files))
    ch_a, ch_b = svc.challenge(a, OWNER.address), svc.challenge(b, OWNER.address)
    assert ch_a["nonce"] != ch_b["nonce"]
    # The file and signature made for request r1 do nothing for r2 (same repository, same owner).
    files[f"/acme/vault/HEAD/{ch_a['config_file']}"] = json.dumps(ch_a["config_content"])
    assert not svc.submit(b, OWNER.address, "repo_file")["methods"][-1]["ok"]
    assert not svc.submit(b, OWNER.address, "signed_message", signature=sign(OWNER, ch_a["message"]))["methods"][-1]["ok"]
    # Another address cannot ride on the owner's file.
    svc.challenge(a, OTHER.address)
    assert not svc.submit(a, OTHER.address, "repo_file")["methods"][-1]["ok"]
    assert svc.submit(a, OWNER.address, "repo_file")["methods"][-1]["ok"]            # the owner's own file, own request
    typed = "0x" + OWNER.sign_message(encode_typed_data(full_message=ch_a["typed_data"])).signature.hex().removeprefix("0x")
    assert svc.submit(a, OWNER.address, "eip712", signature=typed)["status"] == "verified"
    assert not svc.submit(a, OTHER.address, "eip712", signature=typed)["methods"][-1]["ok"]


def test_network_reads_are_opt_in_and_limited_to_the_repository(db, monkeypatch):
    svc = ControllerService(db, None, http=github({}))
    svc.challenge(request(), OWNER.address)
    monkeypatch.delenv("BREACHZERO_ALLOW_GIT", raising=False)
    assert "disabled" in svc.submit(request(), OWNER.address, "repo_file")["methods"][-1]["detail"]
    monkeypatch.setenv("BREACHZERO_ALLOW_GIT", "true")
    # Anything that is not a plain GitHub repository URL is treated as a local path, never fetched.
    for repo in ("https://internal.example/acme/vault", "http://169.254.169.254/latest/meta-data", "/etc"):
        r = request("r9", repo=repo)
        svc.challenge(r, OWNER.address)
        out = svc.submit(r, OWNER.address, "repo_file")["methods"][-1]
        assert not out["ok"] and "not readable" in out["detail"], repo
    with pytest.raises(VerificationError):
        svc.submit(request(), OWNER.address, "operator_attested")                   # only through an operator
    with pytest.raises(VerificationError):
        svc.submit(request(), OWNER.address, "carrier_pigeon")
    assert "disabled" in svc.submit({**request(), "target": "0x" + "11" * 20, "target_chain_id": 1},
                                    OWNER.address, "sourcify")["methods"][-1]["detail"]


@pytest.mark.skipif(which("anvil") is None or not ZkProver().available
                    or not (CONTRACTS / "out" / "AuditEscrow.sol" / "AuditEscrow.json").exists(),
                    reason="needs anvil, bzprove and compiled contracts")
def test_operator_transactions_can_be_signed_with_a_key_from_the_environment(db, monkeypatch):
    with LocalChain() as local:
        dep = local.start(ZkProver().vkey()["programVKey"])
        chain = ChainService(dep, db)
        escrow = dep.escrow_for("mock")
        now = chain.block_time()
        terms = (b"\x11" * 32, dep.address("DemoCommunityVault"), 31337, dep.address("MockUSDC"), 10 ** 9, 10 ** 6,
                 now + 7 * 86400, now + 90 * 86400, 14 * 86400, 7 * 86400, 30 * 86400, 3 * 86400, 3000,
                 [0, 100, 500, 1500, 4000], 0)
        tx = chain.escrow(escrow).functions.createRequest(terms, "ipfs://x").transact({"from": dep.roles["requester"]})
        chain.w3.eth.wait_for_transaction_receipt(tx)
        # Anvil's public development key for account 1, the operator of this deployment.
        monkeypatch.setenv("BREACHZERO_OPERATOR_KEY", ANVIL_KEYS[1])
        sent = chain.set_controller(escrow, 1, dep.roles["controller"])
        receipt = chain.w3.eth.get_transaction(sent["tx"])
        assert receipt["from"] == dep.roles["operator"] and chain.request(escrow, 1)["state"]["controller"] == dep.roles["controller"]
        # The wrong key is refused by the contract, by name.
        monkeypatch.setenv("BREACHZERO_OPERATOR_KEY", ANVIL_KEYS[2])
        with pytest.raises(Exception, match="NotOperator"):
            chain.set_controller(escrow, 1, dep.roles["controller"])


@pytest.mark.skipif(which("anvil") is None or not ZkProver().available
                    or not (CONTRACTS / "out" / "AuditEscrow.sol" / "AuditEscrow.json").exists(),
                    reason="needs anvil, bzprove and compiled contracts")
def test_a_restarted_local_chain_is_detected_instead_of_serving_stale_requests(db):
    from breachzero.marketplace.chain import ChainError

    vkey = ZkProver().vkey()["programVKey"]
    with LocalChain() as first:
        dep = first.start(vkey)
        chain = ChainService(dep, db)
        assert chain.sync_events() == [] and chain.sync_events() == []     # indexing twice is harmless
        now = chain.block_time()
        terms = (b"\x11" * 32, dep.address("DemoCommunityVault"), 31337, dep.address("MockUSDC"), 10 ** 9, 10 ** 6,
                 now + 7 * 86400, now + 90 * 86400, 14 * 86400, 7 * 86400, 30 * 86400, 3 * 86400, 3000,
                 [0, 100, 500, 1500, 4000], 0)
        tx = chain.escrow(dep.escrow_for("mock")).functions.createRequest(terms, "ipfs://x").transact({"from": dep.roles["requester"]})
        chain.w3.eth.wait_for_transaction_receipt(tx)
        assert [e["name"] for e in chain.sync_events()] == ["RequestCreated"]
        port = first.port
    with LocalChain(port) as second:                                        # same address, a different history
        chain = ChainService(second.start(vkey), db)
        with pytest.raises(ChainError) as e:
            chain.sync_events()
        assert e.value.code == "chain_reset" and "fresh database" in str(e.value)


def test_nothing_the_requester_typed_chooses_which_repository_is_read(db, monkeypatch, tmp_path):
    """A request for someone else's repository with a crafted commit must not make the backend read
    the attacker's repository instead."""
    monkeypatch.setenv("BREACHZERO_ALLOW_GIT", "true")
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.url.path)
        return httpx.Response(404)

    svc = ControllerService(db, None, http=httpx.Client(transport=httpx.MockTransport(handler)))
    for commit in ("../../attacker/evil/main", "main/../../../attacker/evil/main", "0123abc"):
        req = request(f"r-{len(seen)}", repo="https://github.com/victim/project", commit=commit)
        svc.challenge(req, OTHER.address)
        assert not svc.submit(req, OTHER.address, "repo_file")["methods"][-1]["ok"]
    assert seen == ["/victim/project/HEAD/.breachzero.json"] * 3

    # A local repository's config file must be a real file inside it, not a link to something else.
    monkeypatch.setenv("BREACHZERO_REPO_ROOTS", str(tmp_path))
    repo = tmp_path / "vault"
    repo.mkdir()
    secret = tmp_path / "outside.json"
    secret.write_text('{"breachzero": {}}')
    (repo / ".breachzero.json").symlink_to(secret)
    req = request("r-link", repo=str(repo))
    svc.challenge(req, OWNER.address)
    out = svc.submit(req, OWNER.address, "repo_file")["methods"][-1]
    assert not out["ok"] and "regular file" in out["detail"] and "content_sha256" not in out["evidence"]
