"""Walk the community-audit flow through the HTTP API of a running BreachZero server.

    breachzero market dev-chain                       # terminal 1: private Anvil on :8546 + contracts
    BREACHZERO_DEPLOYMENT=runs/market/dev/31337.json AI_PROVIDER=scripted \
        BREACHZERO_MARKET_PIPELINE=none breachzero serve --port 8788      # terminal 2
    .venv/bin/python examples/market/seed_demo.py --api http://127.0.0.1:8788

It plays every actor: wallets sign in with Sign-In with Ethereum, "wallet" transactions are sent
through the local node's unlocked development accounts, and the operator steps go through the
API. It leaves three requests behind, in different phases, so the web app has something to show:

    1. settled      funded, audited, fixes reviewed, findings disclosed, rewards and refunds paid
    2. delivered    report committed; waiting for the controller (open /fund/<id>/controller)
    3. funding      60% funded, controller verified, scope not registered yet

Local development chains only: it refuses any chain other than 31337 on a loopback RPC. The keys
below come from Anvil's public development mnemonic and are worthless anywhere else.
"""

from __future__ import annotations

import argparse
import datetime as dt
import sys
import time

import httpx
from eth_account import Account
from eth_account.messages import encode_defunct, encode_typed_data
from siwe import SiweMessage
from web3 import Web3

MNEMONIC = "test test test test test test test test test test test junk"
ROLES = ["deployer", "operator", "treasury", "arbiter", "requester", "controller", "donorA", "donorB", "sponsor", "claimant"]
DAY = 86400
ERC20 = [{"type": "function", "name": "approve", "stateMutability": "nonpayable",
          "inputs": [{"name": "s", "type": "address"}, {"name": "v", "type": "uint256"}], "outputs": [{"type": "bool"}]}]

Account.enable_unaudited_hdwallet_features()
KEYS = {r: Account.from_mnemonic(MNEMONIC, account_path=f"m/44'/60'/0'/0/{i}") for i, r in enumerate(ROLES)}


def say(text: str) -> None:
    print(f"\033[1;36m==>\033[0m {text}", flush=True)


class Demo:
    def __init__(self, api: str):
        self.api = api.rstrip("/")
        self.host = self.api.split("//", 1)[1]
        self.sessions: dict[str, httpx.Client] = {}
        cfg = httpx.get(f"{self.api}/api/market/config", timeout=30).json()
        chain = cfg.get("chain")
        if not chain or not chain["local"] or chain["chain_id"] != 31337:
            sys.exit("this script only runs against a local development chain (31337 on a loopback RPC)")
        self.w3 = Web3(Web3.HTTPProvider(chain["rpc_url"]))
        self.escrow_address = chain["escrow"]
        self.escrow = self.w3.eth.contract(address=chain["escrow"], abi=chain["abi"])
        self.usdc = self.w3.eth.contract(address=chain["tokens"][0]["address"], abi=ERC20)
        self.target = chain["demo_target"]
        say(f"chain {chain['chain_id']} at {chain['rpc_url']}, escrow {chain['escrow']} ({chain['escrow_kind']} verifier), "
            f"model: {cfg['llm']['vendor']} / {cfg['llm']['model']}")

    # ------------------------------------------------------------------ actors
    def as_(self, role: str) -> httpx.Client:
        if role not in self.sessions:
            c = httpx.Client(base_url=self.api, timeout=600)
            nonce = c.get("/api/auth/nonce").json()["nonce"]
            message = SiweMessage(
                domain=self.host, address=KEYS[role].address, statement="Sign in to BreachZero.",
                uri=f"http://{self.host}", version="1", chain_id=31337, nonce=nonce,
                issued_at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            ).prepare_message()
            signature = KEYS[role].sign_message(encode_defunct(text=message)).signature.hex()
            self.ok(c.post("/api/auth/verify", json={"message": message, "signature": "0x" + signature.removeprefix("0x")}))
            self.sessions[role] = c
        return self.sessions[role]

    @staticmethod
    def ok(res: httpx.Response) -> dict:
        if res.status_code >= 400:
            sys.exit(f"{res.request.method} {res.request.url.path} -> {res.status_code}: {res.text[:400]}")
        return res.json()

    def tx(self, role: str, fn, value: int = 0) -> str:
        receipt = self.w3.eth.wait_for_transaction_receipt(fn.transact({"from": KEYS[role].address, "value": value}))
        if receipt["status"] != 1:
            sys.exit(f"transaction {fn.fn_name} reverted")
        return "0x" + bytes(receipt["transactionHash"]).hex()

    @staticmethod
    def sign_typed(role: str, typed: dict) -> str:
        return "0x" + KEYS[role].sign_message(encode_typed_data(full_message=typed)).signature.hex().removeprefix("0x")

    # ------------------------------------------------------------------ steps
    def open_request(self, title: str, description: str) -> tuple[str, int]:
        c = self.as_("requester")
        draft = self.ok(c.post("/api/market/requests", json={
            "title": title, "description": description, "repo": "fixture:demo-vault", "target": self.target,
            "goal": "1000", "min_donation": "1", "token": "usdc", "funding_days": 7, "disclosure_delay_days": 30}))
        t = draft["terms"]
        terms = (bytes.fromhex(t["repoCommit"][2:]), t["target"], t["targetChainId"], t["token"], int(t["goal"]),
                 int(t["minDonation"]), t["fundingDeadline"], t["lockDeadline"], t["startWindow"], t["ackWindow"],
                 t["disclosureDelay"], t["challengeWindow"], t["baseFeeBps"], t["tierBps"], t["leftover"])
        tx = self.tx("requester", self.escrow.functions.createRequest(terms, draft["metadata_uri"]))
        view = self.ok(c.post(f"/api/market/requests/{draft['id']}/confirm", json={"tx": tx}))
        say(f"request {draft['id']} opened on-chain as #{view['onchain_id']}: {title}")
        return draft["id"], view["onchain_id"]

    def verify_controller(self, rid: str) -> None:
        c = self.as_("controller")
        challenge = self.ok(c.post(f"/api/market/controller/{rid}/challenge"))
        signature = KEYS["controller"].sign_message(encode_defunct(text=challenge["message"])).signature.hex()
        self.ok(c.post(f"/api/market/controller/{rid}/verify",
                       json={"method": "signed_message", "signature": "0x" + signature.removeprefix("0x")}))
        view = self.ok(self.as_("operator").post(f"/api/market/controller/{rid}/verify", json={
            "method": "operator_attested", "address": KEYS["controller"].address,
            "note": "demo fixture: maintainer identity confirmed out of band"}))
        say(f"controller {KEYS['controller'].address[:10]}… verified ({view['status']}); set on-chain in {view['onchain_tx'][:12]}…")

    def register_pact(self, rid: str) -> None:
        c = self.as_("controller")
        view = self.ok(c.post(f"/api/market/controller/{rid}/pact", json={}))
        self.ok(c.post(f"/api/market/controller/{rid}/pact/sign",
                       json={"signature": self.sign_typed("controller", view["typed_data"])}))
        a = view["register_args"]
        self.tx("controller", self.escrow.functions.registerPact(
            a["id"], bytes.fromhex(a["setupHash"][2:]), bytes.fromhex(a["targetCodeHash"][2:]),
            [(bytes.fromhex(s["selector"][2:]), s["tier"]) for s in a["specs"]]))
        view = self.ok(c.post(f"/api/market/controller/{rid}/pact/confirm"))
        names = ", ".join(f"{i['name']} ({i['tier_name']})" for i in view["pact"]["invariants"])
        say(f"scope pact registered: {names}")

    def donate(self, onchain_id: int, role: str, amount: int) -> None:
        self.tx(role, self.usdc.functions.approve(self.escrow_address, amount * 10 ** 6))
        self.tx(role, self.escrow.functions.donate(onchain_id, amount * 10 ** 6))
        say(f"{role} donated {amount} mUSDC")

    def audit(self, rid: str) -> None:
        op = self.as_("operator")
        job = self.ok(op.post(f"/api/market/requests/{rid}/start-audit"))["job"]
        say(f"audit started (job {job}); the agent is working through the findings…")
        while True:
            state = self.ok(op.get(f"/api/market/jobs/{job}"))
            if state["status"] != "running":
                break
            time.sleep(2)
        if state["status"] != "finished":
            sys.exit(f"audit job ended as {state['status']}: {state['error']}")
        private = self.ok(self.as_("controller").get(f"/api/market/controller/{rid}/findings"))
        for f in private["findings"]:
            say(f"  finding: {f['title'][:54]:54s} track={f['track']:8s} tier={f['tier_name'] or '-':8s} "
                f"zk={f['zk_status']:13s} fix={f['fix_status']}")
        public = self.ok(httpx.get(f"{self.api}/api/market/requests/{rid}"))
        say(f"public view: phase {public['phase']}, findings root {public['commitments']['findings_root'][:14]}… "
            "(nothing about findings is public yet)")

    def warp(self, days: int) -> None:
        self.ok(self.as_("operator").post("/api/market/dev/time-travel", json={"seconds": days * DAY}))
        say(f"local clock moved forward {days} days")

    def remediate_and_disclose(self, rid: str, onchain_id: int) -> None:
        c, op = self.as_("controller"), self.as_("operator")
        self.tx("controller", self.escrow.functions.acknowledge(onchain_id))
        say("controller acknowledged the private report; the embargo clock is running")
        findings = self.ok(c.get(f"/api/market/controller/{rid}/findings"))["findings"]
        for f in findings:
            base = f"/api/market/findings/{rid}/{f['id']}"
            if f["fix_status"] in ("locally_tested", "proposed"):
                self.ok(c.post(f"{base}/fix-review", json={"approve": True, "note": "reviewed by the maintainers"}))
                # The controller ships the fix themselves; here they only report where it went.
                self.ok(c.post(f"{base}/deployed", json={"chain_id": 31337, "address": KEYS["treasury"].address}))
                self.ok(c.post(f"{base}/approve-disclosure", json={"approve": True}))
            else:
                self.ok(op.post(f"{base}/attest", json={"note": "reviewed manually by an operator"}))
                self.ok(c.post(f"{base}/approve-disclosure", json={"approve": True, "waive_fix": True}))
        say("fixes approved and reported as deployed; disclosure approved for every finding")
        early = self.ok(op.post(f"/api/market/requests/{rid}/disclose"))
        say(f"disclosure attempted before the embargo ends: {len(early['published'])} published (as it should be)")
        self.warp(31)
        out = self.ok(op.post(f"/api/market/requests/{rid}/disclose"))
        say(f"disclosed {len(out['published'])} finding(s); report summary revealed: {out['report']['revealed']}")
        first = next(p for p in out["published"] if p["tx"])
        check = self.ok(httpx.get(f"{self.api}/api/market/findings/{rid}/{first['id']}/verify", timeout=120))
        say(f"independent verification of a published finding: verified={check['verified']} status={check['status']} "
            f"demonstration={check['demonstration']} on-chain verifier accepted={check['onchain_verifier']['accepted']}")

    def settle(self, rid: str, onchain_id: int) -> None:
        op = self.as_("operator")
        self.warp(4)
        self.ok(op.post(f"/api/market/requests/{rid}/finalize"))
        s = self.ok(op.post(f"/api/market/requests/{rid}/settle"))["settlement"]
        self.ok(op.post(f"/api/market/requests/{rid}/withdraw-rewards"))
        for role in ("donorA", "donorB"):
            self.tx(role, self.escrow.functions.claimRefund(onchain_id, KEYS[role].address))
        say(f"settled by the escrow: base fee {int(s['base_fee']) / 1e6:.0f}, rewards {int(s['reward_budget']) / 1e6:.0f}, "
            f"returned to contributors {int(s['leftover']) / 1e6:.0f} mUSDC")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--api", default="http://127.0.0.1:8788", help="base URL of a running `breachzero serve`")
    parser.add_argument("--only-first", action="store_true", help="run only the complete flow (request 1)")
    args = parser.parse_args()
    d = Demo(args.api)

    say("--- request 1: the complete flow ---")
    rid, n = d.open_request("DemoCommunityVault audit", "Community-funded audit of the demo savings vault.")
    d.verify_controller(rid)
    d.register_pact(rid)
    d.donate(n, "donorA", 600)
    d.donate(n, "donorB", 400)
    d.audit(rid)
    d.remediate_and_disclose(rid, n)
    d.settle(rid, n)
    say(f"request 1 is settled: {args.api}/fund/{rid}  |  registry: {args.api}/registry/{d.target}")
    if args.only_first:
        return

    say("--- request 2: report delivered, waiting for the controller ---")
    rid2, n2 = d.open_request("DemoCommunityVault re-audit", "Second audit round after the first fixes.")
    d.verify_controller(rid2)
    d.register_pact(rid2)
    d.donate(n2, "sponsor", 1000)
    d.audit(rid2)
    say(f"request 2 is delivered: sign in as the controller and open {args.api}/fund/{rid2}/controller")

    say("--- request 3: still collecting funds ---")
    rid3, n3 = d.open_request("Vault v2 pre-launch audit", "Help fund an audit before the new vault goes live.")
    d.verify_controller(rid3)
    d.donate(n3, "donorA", 350)
    d.donate(n3, "donorB", 250)
    say(f"request 3 is 60% funded: {args.api}/fund/{rid3}")


if __name__ == "__main__":
    main()
