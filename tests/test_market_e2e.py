"""The whole community-audit flow through the HTTP API, against real components:

* a throwaway Anvil node with the compiled contracts from `contracts/out`,
* the real `bzprove` binary (execute, mock prove, verify, findings tree),
* `forge` for remediation builds and regression tests,
* SIWE sign-in with real signatures.

Only the model is replaced, by the scripted playbook. Skipped when Anvil, forge, the compiled
contracts or `bzprove` are missing.

Two requests run side by side: A (the demo fixture, three findings) and B (the same contracts as
a local repository, no findings). B is the clean audit that A must be publicly indistinguishable
from until disclosure.
"""

import json
import shutil

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct, encode_typed_data
from fastapi.testclient import TestClient
from siwe import SiweMessage

from breachzero.llm import LLMSettings, build_provider
from breachzero.marketplace.chain import CONTRACTS, ChainService
from breachzero.marketplace.crypto import Vault
from breachzero.marketplace.devchain import LocalChain
from breachzero.marketplace.service import Marketplace
from breachzero.marketplace.zkprove import ZkProver
from breachzero.sandbox.workspace import ROOT
from breachzero.server.app import create_app
from breachzero.store import Store
from breachzero.tools.base import which

MNEMONIC = "test test test test test test test test test test test junk"
ROLES = ["deployer", "operator", "treasury", "arbiter", "requester", "controller", "donorA", "donorB", "sponsor",
         "claimant"]
DAY = 86400
USDC = 10 ** 6

pytestmark = pytest.mark.skipif(
    which("anvil") is None or which("forge") is None or not ZkProver().available
    or not (CONTRACTS / "out" / "AuditEscrow.sol" / "AuditEscrow.json").exists(),
    reason="needs anvil, forge, compiled contracts and bzprove")

Account.enable_unaudited_hdwallet_features()
KEYS = {role: Account.from_mnemonic(MNEMONIC, account_path=f"m/44'/60'/0'/0/{i}") for i, role in enumerate(ROLES)}


class World:
    """One running backend plus a browser session per actor."""

    def __init__(self, tmp, monkeypatch_env):
        self.chain_proc = LocalChain()
        prover = ZkProver(scratch=tmp / "zk")
        dep = self.chain_proc.start(prover.vkey()["programVKey"])
        self.store = Store(path=tmp / "bz.db")
        self.market = Marketplace(
            self.store, state_dir=tmp / "market", chain=ChainService(dep), prover=prover,
            vault=Vault([Vault.generate_key().encode()]), pipeline_mode="none",
            provider_factory=lambda ledger: build_provider(LLMSettings.from_env({"AI_PROVIDER": "scripted"}), ledger))
        self.market.auto_start = False          # the test starts audits itself, to keep steps in order
        self.app = create_app(self.store, self.market)
        self.dep, self.w3 = dep, self.market.chain.w3
        self.escrow_address = dep.escrow_for("mock")
        self.escrow = self.market.chain.escrow(self.escrow_address)
        self.usdc = self.w3.eth.contract(address=dep.address("MockUSDC"), abi=json.loads(
            '[{"type":"function","name":"approve","stateMutability":"nonpayable","inputs":[{"name":"s","type":"address"},'
            '{"name":"v","type":"uint256"}],"outputs":[{"type":"bool"}]},{"type":"function","name":"balanceOf",'
            '"stateMutability":"view","inputs":[{"name":"a","type":"address"}],"outputs":[{"type":"uint256"}]}]'))
        self.clients: dict[str, TestClient] = {}

    def close(self):
        self.chain_proc.stop()
        self.store.close()

    def addr(self, role: str) -> str:
        return KEYS[role].address

    def anon(self) -> TestClient:
        return TestClient(self.app)

    def as_(self, role: str) -> TestClient:
        """A client signed in as `role` with Sign-In with Ethereum."""
        if role not in self.clients:
            c = TestClient(self.app)
            nonce = c.get("/api/auth/nonce").json()["nonce"]
            msg = SiweMessage(domain="testserver", address=self.addr(role), statement="Sign in to BreachZero.",
                              uri="http://testserver", version="1", chain_id=31337, nonce=nonce,
                              issued_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                              .isoformat(timespec="seconds").replace("+00:00", "Z")).prepare_message()
            sig = KEYS[role].sign_message(encode_defunct(text=msg)).signature.hex()
            res = c.post("/api/auth/verify", json={"message": msg, "signature": "0x" + sig.removeprefix("0x")})
            assert res.status_code == 200, res.text
            self.clients[role] = c
        return self.clients[role]

    def tx(self, role: str, fn, value: int = 0):
        """A wallet transaction: sent by the node's own (unlocked) development account."""
        receipt = self.w3.eth.wait_for_transaction_receipt(fn.transact({"from": self.addr(role), "value": value}))
        assert receipt["status"] == 1
        return "0x" + bytes(receipt["transactionHash"]).hex()

    def open_request(self, **body) -> str:
        c = self.as_("requester")
        res = c.post("/api/market/requests", json={"title": "Demo vault audit", "goal": "1000", "token": "usdc",
                                                   "disclosure_delay_days": 30, **body})
        assert res.status_code == 200, res.text
        draft = res.json()
        t = draft["terms"]
        terms = (bytes.fromhex(t["repoCommit"][2:]), t["target"], t["targetChainId"], t["token"], int(t["goal"]),
                 int(t["minDonation"]), t["fundingDeadline"], t["lockDeadline"], t["startWindow"], t["ackWindow"],
                 t["disclosureDelay"], t["challengeWindow"], t["baseFeeBps"], t["tierBps"], t["leftover"])
        tx = self.tx("requester", self.escrow.functions.createRequest(terms, draft["metadata_uri"]))
        res = c.post(f"/api/market/requests/{draft['id']}/confirm", json={"tx": tx})
        assert res.status_code == 200, res.text
        return draft["id"]

    def register_pact(self, rid: str) -> dict:
        c = self.as_("controller")
        res = c.post(f"/api/market/controller/{rid}/pact", json={})
        assert res.status_code == 200, res.text
        view = res.json()
        sig = KEYS["controller"].sign_message(encode_typed_data(full_message=view["typed_data"])).signature.hex()
        assert c.post(f"/api/market/controller/{rid}/pact/sign", json={"signature": "0x" + sig.removeprefix("0x")}).status_code == 200
        a = view["register_args"]
        self.tx("controller", self.escrow.functions.registerPact(
            a["id"], bytes.fromhex(a["setupHash"][2:]), bytes.fromhex(a["targetCodeHash"][2:]),
            [(bytes.fromhex(s["selector"][2:]), s["tier"]) for s in a["specs"]]))
        res = c.post(f"/api/market/controller/{rid}/pact/confirm")
        assert res.status_code == 200, res.text
        return res.json()

    def fund(self, rid: str, amounts: dict[str, int]) -> None:
        onchain_id = self.market._req(rid)["onchain_id"]
        for role, amount in amounts.items():
            self.tx(role, self.usdc.functions.approve(self.escrow_address, amount * USDC))
            self.tx(role, self.escrow.functions.donate(onchain_id, amount * USDC))

    def audit(self, rid: str) -> dict:
        res = self.as_("operator").post(f"/api/market/requests/{rid}/start-audit")
        assert res.status_code == 200, res.text
        job = res.json()["job"]
        self.market.jobs.wait(job, timeout=300)
        return self.market.jobs.get(job)

    def public(self, rid: str) -> dict:
        return self.anon().get(f"/api/market/requests/{rid}").json()


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("market")
    mp = pytest.MonkeyPatch()
    mp.setenv("BREACHZERO_REPO_ROOTS", str(tmp / "repos"))
    mp.setenv("BREACHZERO_SIWE_DOMAINS", "testserver")          # this deployment's domain
    w = World(tmp, mp)
    w.tmp = tmp
    yield w
    w.close()
    mp.undo()


def where(obj, needle: str, path: str = "") -> list[str]:
    """Paths of the string values that contain `needle`."""
    if isinstance(obj, dict):
        return [p for k, v in obj.items() for p in where(v, needle, f"{path}.{k}")]
    if isinstance(obj, list):
        return [p for i, v in enumerate(obj) for p in where(v, needle, f"{path}[{i}]")]
    return [path] if isinstance(obj, str) and needle.lower() in obj.lower() else []


def key_paths(obj, names: set, path: str = "") -> list[str]:
    """Paths of the keys in `names` that hold a value."""
    if isinstance(obj, dict):
        return [f"{path}.{k}" for k, v in obj.items() if k in names and v not in (None, [], {}, False)] + \
               [p for k, v in obj.items() for p in key_paths(v, names, f"{path}.{k}")]
    if isinstance(obj, list):
        return [p for i, v in enumerate(obj) for p in key_paths(v, names, f"{path}[{i}]")]
    return []


def shape(obj, path=""):
    """The structure of a JSON value: keys and value types, no content."""
    if isinstance(obj, dict):
        return {k: shape(v, f"{path}.{k}") for k, v in sorted(obj.items())}
    if isinstance(obj, list):
        return [shape(obj[0], path)] if obj else []
    return type(obj).__name__


# ----------------------------------------------------------------------------- 1-5: request, controller, pact, funding
def test_wallet_sign_in_and_request_creation(world):
    assert world.anon().get("/api/auth/me").json() == {"authenticated": False, "address": None, "roles": []}
    me = world.as_("requester").get("/api/auth/me").json()
    assert me["authenticated"] and me["address"] == world.addr("requester")
    assert world.as_("operator").get("/api/auth/me").json()["roles"] == ["operator"]

    # Anonymous visitors cannot create requests, and a cross-site POST is refused even with a session.
    assert world.anon().post("/api/market/requests", json={"title": "x", "repo": "fixture:demo-vault", "goal": "1"}).status_code == 401
    res = world.as_("requester").post("/api/market/requests", headers={"origin": "https://evil.example"},
                                      json={"title": "Stolen", "repo": "fixture:demo-vault", "goal": "1"})
    assert res.status_code == 403

    # A draft belongs to its creator until it is opened on-chain: it is not listed and not readable by others.
    draft = world.as_("requester").post("/api/market/requests", json={"title": "Draft only", "repo": "fixture:demo-vault", "goal": "5"}).json()
    assert world.anon().get("/api/market/requests").json() == []
    assert world.anon().get(f"/api/market/requests/{draft['id']}").status_code == 404
    assert world.as_("donorA").get(f"/api/market/requests/{draft['id']}").status_code == 404
    for path in ("contributions/{}", "findings/{}", "controller/{}/pact"):
        assert world.anon().get("/api/market/" + path.format(draft["id"])).status_code == 404, path
    assert world.as_("donorA").post(f"/api/market/controller/{draft['id']}/challenge").status_code == 404
    mine = world.as_("requester").get(f"/api/market/requests/{draft['id']}").json()
    assert mine["draft"] and mine["pending_create"]["metadata_uri"] == draft["metadata_uri"]

    world.rid_a = world.open_request(repo="fixture:demo-vault", target=world.dep.address("DemoCommunityVault"))
    card = world.public(world.rid_a)
    assert (card["phase"], card["draft"], card["onchain_id"], card["demonstration"]) == ("FUNDING", False, 1, True)
    assert card["funding"] == {"collected": "0", "goal": str(1000 * USDC), "bps": 0, "remaining": str(1000 * USDC)}
    assert card["requester"] == world.addr("requester") and card["disclosed"] is None
    assert world.as_("requester").get(f"/api/market/requests/{world.rid_a}").json()["viewer"]["roles"] == ["requester"]


def test_controller_must_be_verified_before_any_private_access(world):
    rid, c = world.rid_a, world.as_("controller")
    assert c.get(f"/api/market/controller/{rid}/findings").status_code == 403       # not verified yet
    ch = c.post(f"/api/market/controller/{rid}/challenge").json()
    assert ch["status"] == "pending" and ch["nonce"] in ch["message"]

    # Someone else's signature over the controller's challenge proves nothing.
    forged = KEYS["donorA"].sign_message(encode_defunct(text=ch["message"])).signature.hex()
    res = c.post(f"/api/market/controller/{rid}/verify", json={"method": "signed_message", "signature": "0x" + forged.removeprefix("0x")})
    assert res.json()["status"] == "pending" and not res.json()["methods"][-1]["ok"]

    sig = KEYS["controller"].sign_message(encode_defunct(text=ch["message"])).signature.hex()
    res = c.post(f"/api/market/controller/{rid}/verify", json={"method": "signed_message", "signature": "0x" + sig.removeprefix("0x")})
    assert res.json()["status"] == "pending"            # a signature alone is not repository evidence
    # A fixture has no repository to hold a file; a controller cannot attest themselves.
    assert not c.post(f"/api/market/controller/{rid}/verify", json={"method": "repo_file"}).json()["methods"][-1]["ok"]
    assert c.post(f"/api/market/controller/{rid}/verify", json={"method": "operator_attested", "address": world.addr("controller")}).status_code == 403

    res = world.as_("operator").post(f"/api/market/controller/{rid}/verify", json={
        "method": "operator_attested", "address": world.addr("controller"), "note": "maintainer identity checked"})
    view = res.json()
    assert view["status"] == "verified" and view["onchain_tx"]
    assert {m["method"] for m in view["methods"] if m["ok"]} == {"signed_message", "operator_attested"}
    onchain = world.market.chain.request(world.escrow_address, 1)
    assert onchain["state"]["controller"] == world.addr("controller")      # the on-chain value grants access
    assert c.get(f"/api/market/requests/{rid}").json()["viewer"]["roles"] == ["controller"]
    assert c.get(f"/api/market/controller/{rid}/findings").json()["findings"] == []


def test_controller_approves_scope_and_registered_invariants(world):
    rid = world.rid_a
    assert world.as_("donorA").post(f"/api/market/controller/{rid}/pact", json={}).status_code == 403
    view = world.register_pact(rid)
    pact = view["pact"]
    assert pact["status"] == "registered" and view["onchain_matches"] is True
    assert [(i["name"], i["tier_name"]) for i in pact["invariants"]] == [
        ("inv_solvent", "critical"), ("inv_feeRecipientUnchanged", "high"), ("inv_feeWithinBounds", "medium")]
    assert pact["target_code_hash"] == world.dep.config["demoTargetCodeHash"]   # the chain and the guest agree
    assert world.public(rid)["pact"]["invariants_hash"] == pact["invariants_hash"]
    # Registered means frozen.
    assert world.as_("controller").post(f"/api/market/controller/{rid}/pact", json={}).status_code == 409


def test_community_funds_the_request(world):
    rid = world.rid_a
    world.fund(rid, {"donorA": 600})
    card = world.public(rid)
    assert card["phase"] == "FUNDING" and card["funding"]["bps"] == 6000
    world.fund(rid, {"donorB": 400})
    card = world.public(rid)
    assert card["phase"] == "FUNDED" and card["funding"]["remaining"] == "0"
    assert [(d["from"], d["amount"]) for d in card["donations"]] == [
        (world.addr("donorB"), str(400 * USDC)), (world.addr("donorA"), str(600 * USDC))]
    assert world.as_("donorA").get(f"/api/market/requests/{rid}").json()["viewer"]["roles"] == ["donor"]
    assert world.as_("donorA").post(f"/api/market/requests/{rid}/start-audit").status_code == 403


# ----------------------------------------------------------------------------- 6-14: audit, agent, proof
def test_audit_runs_the_agent_and_delivers_commitments(world):
    rid = world.rid_a
    job = world.audit(rid)
    assert job["status"] == "finished", job
    assert world.public(rid)["phase"] == "REPORT_COMMITTED"

    private = world.as_("controller").get(f"/api/market/controller/{rid}/findings").json()
    by_title = {f["title"].split()[0]: f for f in private["findings"]}
    rebate, access, delay = by_title["Loyalty"], by_title["setFeeRecipient"], by_title["Fee"]
    world.fids = {"rebate": rebate["id"], "access": access["id"], "delay": delay["id"]}

    # ZK track: registered invariant, tier from the pact, executed and proven (as a labelled mock).
    assert (rebate["track"], rebate["tier_name"], rebate["zk_status"], rebate["fix_status"]) == \
        ("zk", "critical", "MOCK_VERIFIED", "locally_tested")
    assert (access["track"], access["tier_name"], access["zk_status"]) == ("zk", "high", "MOCK_VERIFIED")
    assert rebate["demonstration"] is True and rebate["in_tree"] is True
    # Attested track: no invariant fits, nothing was forced into ZK.
    assert (delay["track"], delay["zk_status"], delay["tier"], delay["in_tree"]) == ("attested", "NOT_STARTED", None, False)

    detail = world.as_("controller").get(f"/api/market/findings/{rid}/{rebate['id']}/private").json()
    state = detail["state"]
    assert [s["status"] for s in state["stages"]] == ["done"] * 10
    assert state["zk"]["mode"] == "mock" and state["zk"]["cryptographic"] is False and state["zk"]["demonstration"] is True
    assert all(c["passed"] for c in state["zk"]["checks"]) and len(state["zk"]["checks"]) >= 10
    assert state["llm"]["provider"] == "scripted" and state["llm"]["scripted"] is True
    assert state["remediation"]["scenario_recheck"]["scenario_no_longer_violates"] is True
    assert state["remediation"]["regression_test"] == {**state["remediation"]["regression_test"],
                                                       "fails_on_original": True, "passes_on_fixed": True}
    assert "demonstration" in state["report"]["summary"]
    # The controller sees the plan and the patch, never the witness.
    assert detail["scenario_plan"]["steps"][0]["function"] == "deposit()" and detail["patch"]
    vault = world.market.db.secret("finding", rebate["id"])["private"]
    assert where(detail, vault["scenario"]["salt"][2:]) == []
    assert state["data_policy"]["witness"] is False                  # the policy states it; nothing carries it
    shown = {**detail, "state": {k: v for k, v in state.items() if k != "data_policy"}}
    assert key_paths(shown, {"salt", "witness", "metrics", "diagnostics"}) == []
    assert all(where(detail, t["data"][2:]) == [] for t in vault["scenario"]["transactions"])


def test_private_material_is_encrypted_at_rest_and_closed_to_everyone_else(world):
    rid, fid = world.rid_a, world.fids["rebate"]
    for client in (world.anon(), world.as_("donorA"), world.as_("requester"), world.as_("sponsor")):
        expected = 401 if client.get("/api/auth/me").json()["address"] is None else 403
        for path in (f"/api/market/controller/{rid}/findings", f"/api/market/findings/{rid}/{fid}/private",
                     f"/api/market/reports/{rid}/private", f"/api/market/controller/{rid}/disclosure"):
            assert client.get(path).status_code == expected, path
    # Nothing identifying a finding sits in clear in the database.
    with world.store.connect() as c:
        rows = c.all("SELECT kind, doc, secret FROM market_docs WHERE request_id = ? AND kind IN ('finding', 'report')", (rid,))
    blob = json.dumps([dict(r) for r in rows], default=str)
    for needle in ("claimLoyaltyRebate", "setFeeRecipient", "Loyalty rebate", "deposit()", "root_cause"):
        assert needle not in blob, needle
    secret = world.market.db.raw_secret("finding", fid)
    assert secret and secret.startswith("gAAAA")           # a Fernet token
    # Not even the index of a finding is readable: no tier, status or invariant in clear.
    stored = world.market.db.raw_doc("finding", fid)
    assert set(stored) == {"_sealed", "disclosed", "disclosed_at", "public", "proof_ref", "attestations", "registry_key"}
    assert {k: stored[k] for k in ("disclosed", "public", "proof_ref", "attestations", "registry_key")} == \
        {"disclosed": False, "public": None, "proof_ref": None, "attestations": [], "registry_key": None}
    assert stored["_sealed"].startswith("gAAAA")
    # The agent's progress events name findings and tiers; they are sealed before they are stored.
    with world.store.connect() as c:
        raw_events = c.all("SELECT type, data FROM events WHERE stream LIKE 'job-%'")
    assert len(raw_events) > 30 and {e["type"] for e in raw_events} == {"job.event"}
    raw_blob = json.dumps([dict(e) for e in raw_events], default=str)
    for needle in ("claimLoyaltyRebate", "inv_solvent", "critical", "Loyalty", "agent.stage", "locally_tested"):
        assert needle not in raw_blob, needle
    # Patches and regression tests are kept in the vault, not as working copies on disk.
    assert not (world.market.state_dir / "work" / fid).exists()
    assert not list((world.market.state_dir / "zk-scratch").glob("*")) if (world.market.state_dir / "zk-scratch").exists() else True
    opened = world.market.db.secret("finding", fid)
    assert opened["private"]["witness"]["scenario"]["salt"] and opened["private"]["artifact"]["mode"] == "mock"
    # The job stream is private too.
    job = world.market.jobs.list(rid)[0]["id"]
    assert world.anon().get(f"/api/market/jobs/{job}/events").status_code == 401
    assert world.as_("donorA").get(f"/api/market/jobs/{job}/stream").status_code == 403
    events = world.as_("controller").get(f"/api/market/jobs/{job}/events").json()["events"]
    assert {e["type"] for e in events} >= {"job.started", "agent.stage", "agent.tool_call", "audit.delivered", "job.finished"}
    assert opened["private"]["witness"]["scenario"]["salt"][2:] not in json.dumps(events)


def test_a_clean_audit_is_publicly_indistinguishable(world):
    """Request B: the same contracts as a local repository with no findings."""
    repo = world.tmp / "repos" / "vault"
    (repo / "src").mkdir(parents=True)
    for name in ("DemoCommunityVault.sol", "DemoVaultSetup.sol"):
        shutil.copy(ROOT / "contracts/src/demo" / name, repo / "src" / name)
    shutil.copy(ROOT / "contracts/foundry.toml", repo / "foundry.toml")
    rid = world.rid_b = world.open_request(repo=str(repo), commit="local", setup_contract="DemoVaultSetup",
                                           target_contract="DemoCommunityVault", title="Vault audit (local repo)")

    # Controller verification with real repository evidence: the config file plus a signature.
    c = world.as_("controller")
    ch = c.post(f"/api/market/controller/{rid}/challenge").json()
    assert not c.post(f"/api/market/controller/{rid}/verify", json={"method": "repo_file"}).json()["methods"][-1]["ok"]
    (repo / ch["config_file"]).write_text(json.dumps(ch["config_content"]))
    assert c.post(f"/api/market/controller/{rid}/verify", json={"method": "repo_file"}).json()["status"] == "pending"
    typed = KEYS["controller"].sign_message(encode_typed_data(full_message=ch["typed_data"])).signature.hex()
    view = c.post(f"/api/market/controller/{rid}/verify", json={"method": "eip712", "signature": "0x" + typed.removeprefix("0x")}).json()
    assert view["status"] == "verified" and {m["method"] for m in view["methods"] if m["ok"]} == {"repo_file", "eip712"}

    res = c.post(f"/api/market/controller/{rid}/pact", json={"invariants": [
        {"name": "inv_solvent", "tier": 4}, {"name": "inv_feeRecipientUnchanged", "tier": 3}]})
    assert res.status_code == 200, res.text
    view = res.json()
    sig = KEYS["controller"].sign_message(encode_typed_data(full_message=view["typed_data"])).signature.hex()
    c.post(f"/api/market/controller/{rid}/pact/sign", json={"signature": "0x" + sig.removeprefix("0x")})
    a = view["register_args"]
    world.tx("controller", world.escrow.functions.registerPact(
        a["id"], bytes.fromhex(a["setupHash"][2:]), bytes.fromhex(a["targetCodeHash"][2:]),
        [(bytes.fromhex(s["selector"][2:]), s["tier"]) for s in a["specs"]]))
    assert c.post(f"/api/market/controller/{rid}/pact/confirm").status_code == 200
    world.fund(rid, {"sponsor": 1000})
    assert world.audit(rid)["status"] == "finished"
    assert world.as_("controller").get(f"/api/market/controller/{rid}/findings").json()["findings"] == []

    a_view, b_view = world.public(world.rid_a), world.public(rid)
    assert a_view["phase"] == b_view["phase"] == "REPORT_COMMITTED"
    assert a_view["disclosed"] is None and b_view["disclosed"] is None
    for key in ("commitments", "timeline", "settlement", "actions"):
        assert shape(a_view[key]) == shape(b_view[key]), key
    assert a_view["commitments"]["findings_tree_size"] == b_view["commitments"]["findings_tree_size"] == 32
    assert a_view["commitments"]["findings_root"] != b_view["commitments"]["findings_root"]
    assert set(a_view) == set(b_view)
    from breachzero.marketplace import reports as R

    guess = R.content_hash({"request": rid, "findings": [], "prover": world.market.zk.prover.vkey()})
    assert b_view["commitments"]["run_hash"] != guess                       # salted, so it says nothing
    run = world.as_("controller").get(f"/api/market/reports/{rid}/private").json()["technical"]["run"]
    assert len(run["nonce"]) == 64 and R.content_hash(run) == b_view["commitments"]["run_hash"]   # and it still opens
    # No public endpoint says anything about A's findings yet.
    listing = json.dumps(world.anon().get("/api/market/requests").json())
    registry = world.anon().get(f"/api/market/registry/{world.dep.address('DemoCommunityVault')}").json()
    public_blob = listing + json.dumps(a_view) + json.dumps(registry) + world.anon().get(f"/api/market/findings/{world.rid_a}").text
    for needle in ("claimLoyaltyRebate", "Loyalty", "setFeeRecipient", "critical\"", "MOCK_VERIFIED", "locally_tested"):
        assert needle not in public_blob.replace('"tier_name": "critical"', ""), needle
    assert registry["findings"] == []
    assert world.anon().get(f"/api/market/reports/{world.rid_a}/summary").status_code == 404


# ----------------------------------------------------------------------------- 15-21: remediation, disclosure, settlement
def test_controller_reviews_the_fix_and_nothing_is_deployed_for_them(world):
    rid, fid = world.rid_a, world.fids["rebate"]
    c, onchain_id = world.as_("controller"), 1
    assert world.as_("operator").post(f"/api/market/findings/{rid}/{fid}/fix-review", json={"approve": True}).status_code == 403
    assert c.post(f"/api/market/findings/{rid}/{fid}/deployed", json={"chain_id": 31337, "address": world.addr("treasury")}).status_code == 409
    world.tx("controller", world.escrow.functions.acknowledge(onchain_id))
    assert world.public(rid)["phase"] == "ACKNOWLEDGED"
    assert c.get(f"/api/market/controller/{rid}/findings").json()["phase"] == "REMEDIATION"   # private view only

    res = c.post(f"/api/market/findings/{rid}/{fid}/fix-review", json={"approve": True, "note": "matches our intent"})
    assert res.json()["fix_status"] == "controller_approved" and res.json()["fix_review"]["tested"] is True

    # The controller deploys the fixed build themselves; the backend only compares bytecode.
    from breachzero.aiagent.sources import WorkingCopy, load_snapshot

    patch = c.get(f"/api/market/findings/{rid}/{fid}/private").json()["patch"]
    build = WorkingCopy.create(load_snapshot("fixture:demo-vault"), world.tmp / "controller-build")
    for f in patch:
        (build.path / f["path"]).write_text(f["content"])
    assert build.build()[0]
    built = build.artifact("DemoCommunityVault")
    fixed = world.w3.eth.contract(abi=built["abi"], bytecode=built["initcode"])
    receipt = world.w3.eth.wait_for_transaction_receipt(
        fixed.constructor(world.addr("treasury")).transact({"from": world.addr("controller")}))
    wrong = c.post(f"/api/market/findings/{rid}/{fid}/deployed", json={"chain_id": 31337, "address": world.dep.address("DemoCommunityVault")})
    assert wrong.json()["fix_status"] == "deployed"
    check = c.post(f"/api/market/findings/{rid}/{fid}/verify-deployments").json()
    assert check["all_match"] is False and check["fix_status"] == "deployed"       # the old bytecode is still there
    world.market._save_req({**world.market._req(rid), "deployments": []})
    c.post(f"/api/market/findings/{rid}/{fid}/deployed", json={"chain_id": 31337, "address": receipt["contractAddress"]})
    check = c.post(f"/api/market/findings/{rid}/{fid}/verify-deployments").json()
    assert check["all_match"] is True and check["fix_status"] == "verified_across_deployments"


def test_disclosure_waits_for_every_requirement(world):
    rid, c, op = world.rid_a, world.as_("controller"), world.as_("operator")
    fids = world.fids
    status = c.get(f"/api/market/controller/{rid}/disclosure").json()
    unmet = {f["id"]: {r["name"] for r in f["requirements"] if not r["met"]} for f in status["findings"]}
    assert unmet[fids["rebate"]] == {"embargo_elapsed", "controller_approved"}
    assert unmet[fids["access"]] == {"embargo_elapsed", "fix_deployed", "controller_approved"}
    assert unmet[fids["delay"]] == {"embargo_elapsed", "attested", "fix_deployed", "controller_approved"}

    # Nothing can be published early, by anyone.
    assert op.post(f"/api/market/requests/{rid}/disclose").json()["published"] == []
    assert world.as_("donorA").post(f"/api/market/requests/{rid}/disclose").status_code == 403
    assert op.post("/api/market/dev/time-travel", json={"seconds": 31 * DAY}).status_code == 200
    assert world.as_("donorA").post("/api/market/dev/time-travel", json={"seconds": 5}).status_code == 403

    # The embargo is over, but only the approved finding with a deployed fix goes out.
    c.post(f"/api/market/findings/{rid}/{fids['rebate']}/approve-disclosure", json={"approve": True})
    out = op.post(f"/api/market/requests/{rid}/disclose").json()
    assert [p["id"] for p in out["published"]] == [fids["rebate"]] and out["report"]["revealed"] is False
    card = world.public(rid)
    assert card["phase"] == "DISCLOSED" and [f["id"] for f in card["disclosed"]["findings"]] == [fids["rebate"]]
    assert card["disclosed"]["report"]["summary"] is None            # the summary names the other findings
    assert card["disclosed"]["report"]["summary_hash"] is None and card["disclosed"]["report"]["salt"] is None

    # The access-control fix: approved, deployed by the controller, then disclosed.
    c.post(f"/api/market/findings/{rid}/{fids['access']}/fix-review", json={"approve": True})
    c.post(f"/api/market/findings/{rid}/{fids['access']}/deployed", json={"chain_id": 31337, "address": world.addr("treasury")})
    c.post(f"/api/market/findings/{rid}/{fids['access']}/approve-disclosure", json={"approve": True})
    # The design note: attested by an operator, published as an accepted risk.
    assert c.post(f"/api/market/findings/{rid}/{fids['delay']}/attest", json={}).status_code == 403
    assert op.post(f"/api/market/findings/{rid}/{fids['delay']}/attest", json={"note": "reviewed manually"}).status_code == 200
    assert op.post(f"/api/market/findings/{rid}/{fids['rebate']}/attest", json={}).status_code == 409   # already proven
    c.post(f"/api/market/findings/{rid}/{fids['delay']}/approve-disclosure", json={"approve": True, "waive_fix": True})
    out = op.post(f"/api/market/requests/{rid}/disclose").json()
    assert {p["id"] for p in out["published"]} == {fids["access"], fids["delay"]} and out["report"]["revealed"] is True


def test_published_findings_are_labelled_and_independently_verifiable(world):
    rid, fids, vault = world.rid_a, world.fids, world.dep.address("DemoCommunityVault")
    registry = world.anon().get(f"/api/market/registry/{vault}").json()
    by_id = {f["id"]: f for f in registry["findings"]}
    assert set(by_id) == set(fids.values())
    rebate, delay = by_id[fids["rebate"]], by_id[fids["delay"]]
    assert (rebate["tier_name"], rebate["track"], rebate["verification_status"]) == ("critical", "zk", "MOCK_VERIFIED")
    # A mock is a demonstration everywhere it is shown, and never presented as a real proof.
    assert rebate["demonstration"] is True and rebate["cryptographic"] is False
    assert "not a cryptographic proof" in rebate["verification_label"]
    assert rebate["onchain"]["status"] == "pending" and rebate["onchain"]["tier"] == 4
    assert rebate["proof"]["artifact"]["mode"] == "mock" and rebate["attestations"][0]["backend"] == "local"
    assert (delay["track"], delay["proof"], delay["tier"], delay["demonstration"]) == ("attested", None, None, False)
    # Reproduction detail never becomes part of the public record.
    blob = json.dumps(registry) + world.anon().get(f"/api/market/requests/{rid}").text
    assert "scenario_plan" not in blob and "salt\": \"0x" not in blob.replace(json.dumps(world.public(rid)["disclosed"]["report"]), "")

    check = world.anon().get(f"/api/market/findings/{rid}/{fids['rebate']}/verify").json()
    assert check["verified"] is True and check["status"] == "MOCK_VERIFIED" and check["demonstration"] is True
    assert check["cryptographic"] is False and check["merkle"] is True and check["onchain_verifier"]["accepted"] is True
    tampered = dict(check["artifact"], proof=check["artifact"]["proof"][:-2] + "00")
    assert world.anon().post("/api/market/zk/verify", json=tampered).json()["verified"] is False
    assert world.anon().get(f"/api/market/findings/{rid}/{fids['delay']}/verify").json()["track"] == "attested"

    # The revealed summary opens the commitment made at delivery.
    report = world.anon().get(f"/api/market/reports/{rid}/summary").json()
    assert report["verification"]["matches_commitment"] is True and report["technical"] is None
    assert report["commitment"] == world.public(rid)["commitments"]["report_commitment"]
    assert report["summary"]["findings_by_tier"]["critical"] == 1 and report["summary"]["findings_attested"] == 1
    assert any("not a cryptographic proof" in l for l in report["summary"]["limitations"])


def test_escrow_pays_rewards_and_refunds_what_is_left(world):
    rid, op = world.rid_a, world.as_("operator")
    assert op.post(f"/api/market/requests/{rid}/settle").status_code == 409                 # findings still pending
    assert len(op.post(f"/api/market/requests/{rid}/finalize").json()["waiting"]) == 2
    op.post("/api/market/dev/time-travel", json={"seconds": 4 * DAY})
    assert len(world.as_("donorA").post(f"/api/market/requests/{rid}/finalize").json()["finalized"]) == 2
    assert world.as_("donorA").post(f"/api/market/requests/{rid}/settle").status_code == 403
    s = op.post(f"/api/market/requests/{rid}/settle").json()["settlement"]
    # Every figure below is the contract's: 30% base fee, critical 40% + high 15% of the goal.
    assert (s["phase"], s["base_fee"], s["reward_budget"], s["leftover"]) == \
        ("SETTLED", str(300 * USDC), str(550 * USDC), str(150 * USDC))
    before = world.usdc.functions.balanceOf(world.addr("claimant")).call()
    paid = world.as_("donorB").post(f"/api/market/requests/{rid}/withdraw-rewards").json()
    assert len(paid["paid"]) == 2 and paid["base_fee"]["tx"] and paid["settlement"]["base_fee_paid"] is True
    assert world.usdc.functions.balanceOf(world.addr("claimant")).call() - before == 550 * USDC
    assert world.usdc.functions.balanceOf(world.addr("treasury")).call() == 300 * USDC
    view = world.as_("donorA").get(f"/api/market/requests/{rid}").json()
    assert view["phase"] == "SETTLED" and view["viewer"]["contribution"]["refund"] == str(90 * USDC)
    world.tx("donorA", world.escrow.functions.claimRefund(1, world.addr("donorA")))
    assert world.public(rid)["refunds"] == [{"to": world.addr("donorA"), "amount": str(90 * USDC), "tx": world.public(rid)["refunds"][0]["tx"]}]


# ----------------------------------------------------------------------------- jobs and restarts
def test_jobs_are_deduplicated_and_survive_a_restart(world):
    import threading

    gate, started = threading.Event(), threading.Event()

    def slow(_job):
        started.set()
        gate.wait(10)
        return {"ok": True}

    first, created = world.market.jobs.submit("agent", "agent:dup", slow, request_id=world.rid_b)
    started.wait(5)
    second, created_again = world.market.jobs.submit("agent", "agent:dup", slow, request_id=world.rid_b)
    assert created and not created_again and first == second
    # A process that dies mid-job leaves a record; the next start closes it out instead of losing it.
    from breachzero.marketplace.jobs import JobManager

    assert JobManager(world.market.db).get(first)["status"] == "interrupted"
    gate.set()
    world.market.jobs.wait(first, 5)
    assert world.market.jobs.get(first)["status"] == "finished"
    third, created = world.market.jobs.submit("agent", "agent:dup", lambda j: {}, request_id=world.rid_b, wait=True)
    assert created and world.market.jobs.get(third)["attempt"] == 2
