"""The later-phase pieces of the firewall, played once on a throwaway chain.

The drill (`drill.py`) shows the five layers. This run shows what was built around them
afterwards, each piece small and on real contracts: an attestation fetched through EIP-3668
(CCIP Read), an ERC-7512 style audit record tied to the live guard configuration, hold verdicts
delivered as Chainlink CRE reports, the proxy retrofit of a contract that was deployed without
the guard, attestations co-signed by a quorum of nodes, a replay of a contract's history against
its guarded twin, and the export of a guard spec's invariants as Phylax assertions.

It follows the drill's rules. `run_extras` starts its own Anvil node and nothing is assumed:
every step sends its transactions to that chain (or asks the tool it shows) and reports what
came back, as `expected`, `observed` and `ok`. A step that does not behave as described is
reported as failed, with what happened instead, and the run goes on. The result lists what in the
run was a mock or a test helper and what the run does not show; read those two lists before
repeating any of it to someone. It never says a contract is secure.

It is a separate run with its own entry point (`breachzero firewall extras`). It is not part of
the drill and does not change the drill's events. It emits the same event types with the same
payloads (`drill.setup`, `firewall.started`, `drill.act`, `drill.step`, `firewall.tx`,
`firewall.clock`, `drill.result`, `firewall.finished`, plus the services' own `firewall.decision`,
`firewall.hold`, `firewall.verdict` and, from `cre.py`, `firewall.cre` {delivery}), so the same UI
could show it later. Two differences: `firewall.started` has the keys of the drill's with
`extras: true` added, and the `summary` of `firewall.finished` is this run's own:
`{wording, pieces: [{id, act, title, layer, steps, shown, detail}], mocks: [{what, where, note}],
ccip, audit_record, history, phylax, limits: [str]}`.
"""

from __future__ import annotations

import contextlib
import json
import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import httpx
from eth_account import Account
from web3 import Web3
from web3.contract import Contract

from breachzero import events
from breachzero.firewall import abi as A
from breachzero.firewall import audit_record as AR
from breachzero.firewall import ccip as C
from breachzero.firewall import cre as CRE
from breachzero.firewall import deploy as D
from breachzero.firewall import retrofit as RF
from breachzero.firewall.attestation import Attestation, encode_attested_call
from breachzero.firewall.drill import (ATTACK_GAS, LAYERS, StepResult, _Drill, _plain, _Stopped, eth, forwarder_init,
                                       outcome)
from breachzero.firewall.screener import Screener
from breachzero.firewall.verdicts import HOLD_STATUS, VerdictService, chain_now
from breachzero.sandbox.chain import SandboxChain
from breachzero.sandbox.workspace import ROOT

ETH = D.ETH
ATTESTED = 6 * ETH            # at or above the attestation threshold of the demo, below the hold threshold
# Two deposit-and-withdrawal pairs, each in one block. Guard v2 applies its same-block rule to an
# account that added the attestation threshold (5 ETH in the twin's configuration) or more during
# the block: the first pair is at or above it and its withdrawal is refused, the second is below it
# and passes. A flash-loan round trip is large by nature; a small one is ordinary traffic.
ROUND_TRIP_IN, ROUND_TRIP_OUT = 6 * ETH, 1 * ETH
SMALL_IN, SMALL_OUT = 2 * ETH, 1 * ETH
HELD = 30 * ETH               # at or above the hold threshold
SMALL_HOLD = 10 * ETH
STAKE = 20 * ETH              # the re-entrancy attacker's deposit: large, so the drain is a dozen calls deep
SPEC_RULES = [                # the scripted auditor's two proposals for the sample: one is validated, one rejected
    {"id": "fee-recipient-set", "description": "The fee recipient is never the zero address, so fees are never burned.",
     "condition": "feeRecipient != address(0)", "captures": []},
    {"id": "caller-balance-bound", "description": "One call takes out no more ETH than the caller had on deposit before it.",
     "condition": "address(this).balance + callerDeposit >= vaultBefore",
     "captures": [{"name": "callerDeposit", "expression": "balances[msg.sender]", "type": "uint256"},
                  {"name": "vaultBefore", "expression": "address(this).balance", "type": "uint256"}]},
]
SAMPLE = "CommunityVault"

ACTS = [
    {"act": 1, "layer": 3, "id": "ccip", "title": "An attestation through one eth_call (EIP-3668)",
     "summary": "A lookup contract answers with OffchainLookup, a client fetches the attestation from the gateway "
                "and the contract's callback returns calldata that is ready to send. The gateway is a real HTTP "
                "server on this machine and asks the same screener as the attest route."},
    {"act": 2, "layer": 1, "id": "audit_record", "title": "An audit record tied to the live guard configuration",
     "summary": "The result of an audit run is signed and registered in the ERC-7512 style registry. The registry "
                "says whether the guard configuration that is live is still the audited one. It says nothing "
                "about the contract's code."},
    {"act": 3, "layer": 4, "id": "cre", "title": "Verdicts delivered as reports, not signed with a key",
     "summary": "The guard's verdict signer becomes a report receiver contract. The verdict service only decides; "
                "its decision reaches the guard as a report through a forwarder. THE FORWARDER IS A MOCK: this "
                "shows the on-chain half and the report format, not Chainlink."},
    {"act": 4, "layer": 2, "id": "retrofit", "title": "The retrofit: a deployed proxy gets the guard",
     "summary": "A vault behind an ERC-1967 proxy, deployed without the guard, is put behind the firewall by one "
                "upgrade. Its logic contract is not touched. The vault is a test helper with deliberate defects. "
                "There is no hold path behind the retrofit, governance can undo it at once, and only selectors "
                "with a policy are checked."},
    {"act": 5, "layer": 3, "id": "quorum", "title": "Attestations from two of three nodes",
     "summary": "A second set of contracts wants two of three attesters. Three nodes hold one key each and decide "
                "for themselves; a coordinator without a key collects their signatures."},
    {"act": 6, "layer": 1, "id": "history", "title": "A contract's history against its guarded twin",
     "summary": "Transactions are sent to the unprotected vault and then replayed, in the same blocks and at the "
                "same times, against the guarded twin on a private fork. The result is one measured number."},
    {"act": 7, "layer": 1, "id": "phylax", "title": "Invariants exported as Phylax assertions",
     "summary": "The validated invariants of a guard spec are written out as a Credible Layer assertion contract. "
                "It is an export of text: it was not compiled against Phylax's library and not run on its network."},
]
WORDING = ("This run shows what each of these pieces did once, on a local test chain with demo contracts. It lists "
           "what was a mock or a test helper and what it does not show. It is not a statement that any contract "
           "has no defects.")
MOCKS = [
    {"what": "MockKeystoneForwarder", "where": "act 3",
     "note": "A test helper standing in for Chainlink's KeystoneForwarder. It verifies no signature and forwards "
             "whatever workflow identity it is handed. No Chainlink forwarder, DON or CRE workflow was involved."},
    {"what": "RetrofitVaultLogic and RetrofitVaultInvariants", "where": "act 4",
     "note": "Test helpers from contracts/test: an upgradeable vault with deliberate defects and the invariant "
             "module written for it."},
    {"what": "ReentrancyAttacker and the 52-byte forwarding contract", "where": "acts 3, 4 and 6",
     "note": "Attack and stand-in contracts written for the demonstrations."},
    {"what": "The audit run", "where": "acts 2 and 7",
     "note": f"The guard spec is real: the audit pipeline's guard phase run on the {SAMPLE} sample. No full audit "
             "ran, so report.json is a stand-in file written by this run, and the spec is not of the contract the "
             "record is registered for (the demo GuardedVault)."},
    {"what": "The auditor key", "where": "act 2",
     "note": f"A development key (index {AR.AUDITOR_DEV_INDEX} of Anvil's public mnemonic), trusted by a registry "
             "this run deployed itself."},
    {"what": "The gateway and its client", "where": "act 1",
     "note": "The gateway is a real HTTP server, but on loopback and over plain http. web3.py's own client only "
             "reaches it with its loopback host check lifted for the call."},
    {"what": "The attester nodes", "where": "act 5",
     "note": "Three nodes with fresh keys, in this one process and on the same RPC endpoint, called directly: no "
             "network sits between them and the coordinator."},
]
LIMITS = [
    "Local Anvil chain and demo contracts; every key is a development key or was made for this run.",
    "Gas numbers are single transactions on a fresh chain, first-use storage writes included; not a benchmark.",
    "CRE: the forwarder is a mock. Nothing here has met a Chainlink forwarder, a DON or a workflow, and nobody "
    "but this process decided the verdicts.",
    "CCIP Read: no browser wallet, ethers or viem client was used, and no HTTPS. The by-hand client follows the "
    "EIP's steps; web3.py's client was used with one check replaced.",
    "Audit record: the record does not cover the contract's code, and in this run the guard spec is of another "
    "contract than the one at the registered address. The registry cannot tell.",
    *RF.LIMITS,
    "Retrofit: a transparent proxy, a token as the guarded asset and a change of the logic contract are not shown. "
    "The chain was rewound once in act 4, to install the retrofit on the vault as it was before the attack.",
    "Quorum: the nodes share a process and an RPC endpoint, so nothing is shown about nodes that disagree about "
    "the chain or about transport failures between machines.",
    "History replay: the history is the few transactions this run sent itself, all of them after the twin's first "
    "outflow window. The number says how the guard treats exactly those; it is not a false-positive rate for real "
    "traffic.",
    "Phylax: the generated file was not compiled against credible-std and not run against Phylax's network.",
    "The guard configuration of the demo vault is changed in act 2 (attestation threshold doubled) and stays "
    "changed for the acts after it.",
]


@dataclass
class ExtrasResult:
    ok: bool
    steps: list[StepResult]
    summary: dict
    stopped: bool = False
    info: dict = field(default_factory=dict)

    def step(self, step_id: str) -> StepResult:
        return next(s for s in self.steps if s.id == step_id)

    def to_json(self) -> dict:
        return {"ok": self.ok, "stopped": self.stopped, "steps": [s.to_json() for s in self.steps],
                "summary": self.summary, "info": self.info}


@contextlib.contextmanager
def _quiet(logger: str):
    """No warnings from `logger` for the length of a block: a node that is switched off on purpose
    is the point of a step, not something to warn about."""
    log = logging.getLogger(logger)
    level = log.level
    log.setLevel(logging.ERROR)
    try:
        yield
    finally:
        log.setLevel(level)


def net(amount: int) -> int:
    """What a withdrawal pays after the demo vaults' 0.5% fee."""
    return amount - amount * 50 // 10_000


# Compiled contracts this run deploys beyond the demo set: (artifact, source file when it differs).
ARTIFACTS = [("AttestationLookup", None), ("AuditRegistry", None), (CRE.RECEIVER, None), (CRE.MOCK_FORWARDER, None),
             (RF.FIREWALL, None), (RF.PROXY, None), (RF.LOGIC, RF.HELPER_SOURCE), (RF.MODULE, RF.HELPER_SOURCE),
             ("ReentrancyAttacker", None), ("GuardedVault", None)]


def missing_artifacts() -> list[str]:
    """Names of the compiled contracts this run needs and `contracts/out` does not have."""
    return [name for name, source in ARTIFACTS if not (A.OUT / f"{source or name}.sol" / f"{name}.json").exists()]


def generate_sample_spec(run_dir: Path, run_id: str = "extras-demo") -> Path:
    """An audit run directory with a real guard spec, without running an audit.

    The guard phase of the pipeline (`generate.generate_guard`) is run on the CommunityVault sample
    with the scripted auditor's two rule proposals, the way the Phylax export's tests do. It needs
    Foundry and takes a few seconds. `report.json` is then written as a labelled stand-in, because
    no audit ran: its only job is to exist for the audit record's hash.
    """
    from breachzero.firewall import generate as G
    from breachzero.sandbox.workspace import Workspace
    from breachzero.tools.base import which

    if which("forge") is None:
        raise RuntimeError("forge (Foundry) is not installed: the guard spec cannot be generated")
    examples = ROOT / "examples"
    ws = Workspace.create(Path(run_dir), [examples / "contracts" / f"{SAMPLE}.sol"],
                          [examples / "tests" / f"{SAMPLE}.functional.t.sol"])
    ws.snapshot(0)
    spec = G.generate_guard(run_dir=ws.run_dir, ws=ws, run_id=run_id, mode="scripted", findings=[], rules=SPEC_RULES)
    if spec.status != "generated":
        raise RuntimeError(f"the guard spec was not generated ({spec.status}: {spec.reason})")
    (ws.run_dir / "report.json").write_text(json.dumps({
        "run_id": run_id, "target": f"{SAMPLE}.sol", "stand_in": True,
        "note": "Stand-in written by the firewall extras demonstration. No audit ran: only the guard phase of the "
                "pipeline was run on the sample contract. This file exists so that an audit record has a report "
                "to hash.", "guard": spec.to_dict()}, indent=2) + "\n")
    return ws.run_dir


# ------------------------------------------------------------------ the run
class _Extras(_Drill):
    """The drill's plumbing (steps, transaction reports, the clock) with this run's own acts."""

    def act(self, number: int) -> None:
        if self.stop.is_set():
            raise _Stopped()
        self._act_now = number
        a = ACTS[number - 1]
        events.emit("drill.act", act=a["act"], title=a["title"], layer=a["layer"], summary=a["summary"])
        self._wait()

    def hold_of(self, guard: Contract, hold_id: int) -> dict:
        """One hold by field name, whatever order the ABI has the fields in."""
        item = next(i for i in A.guard_abi() if i.get("type") == "function" and i.get("name") == "getHold")
        raw = dict(zip((c["name"] for c in item["outputs"][0]["components"]), guard.functions.getHold(hold_id).call()))
        return {"account": raw["account"], "amount": int(raw["amount"]), "status": HOLD_STATUS[int(raw["status"])],
                "forced": bool(raw["forced"]), "approved": bool(raw["approved"]),
                "requested_at": int(raw["requestedAt"]), "release_at": int(raw["releaseAt"])}

    def report_all(self, receipts: list[dict], labels: list[str], **kw: Any) -> None:
        for receipt, label in zip(receipts, labels):
            self.report(label, receipt["transactionHash"], **kw)

    def spec_run(self) -> Path:
        """The audit run directory acts 2 and 7 work on, generated once."""
        if getattr(self, "_spec_run", None) is None:
            events.emit("drill.setup", label=f"Generating a guard spec for the {SAMPLE} sample (the audit "
                                             "pipeline's guard phase, no full audit)")
            self._spec_run = generate_sample_spec(self.run_dir / "audit-run")
        return self._spec_run

    # ------------------------------------------------------------------ setup
    def setup(self, chain: SandboxChain) -> None:
        self.url = chain.url
        self.w3 = w3 = Web3(Web3.HTTPProvider(chain.url, request_kwargs={"timeout": 60}))
        self.dep = dep = D.deploy_demo(w3, chain.url)
        roles = dep.roles
        self.owner, self.alice, self.bob, self.whale = roles["governance"], roles["alice"], roles["bob"], roles["whale"]
        self.attacker, self.treasury = roles["attacker"], roles["spare"]
        self.open_vault = D.contract(w3, "OpenVault", dep.contracts["OpenVault"])
        self.vault = D.contract(w3, "GuardedVault", dep.contracts["GuardedVault"])
        self.guard = D.guard(w3, self.vault.address)
        actors = {"governance": "owner", "alice": "alice", "bob": "bob", "whale": "whale", "attacker": "attacker",
                  "spare": "treasury", "attester": "attester", "verdictSigner": "verdict key (report transmitter)",
                  "guardian": "guardian", "routerOperator": "router operator"}
        for role, address in roles.items():
            self.names[address.lower()] = actors.get(role, role)
        for name, address in dep.contracts.items():
            self.names[address.lower()] = name
        kinds = {"OpenVault": ("vault", "open"), "GuardedVault": ("vault", "guarded"), "OpenLender": ("lender", "open"),
                 "GuardedLender": ("lender", "guarded"), "DemoRouter": ("router", "guarded")}
        guard_roles = D.roles_dict(self.guard.functions.guardRoles().call())
        self.info = {
            "extras": True, "chain_id": dep.chain_id, "rpc": "local sandbox (anvil)", "sandbox": True,
            "contracts": [{"name": n, "address": a, "kind": kinds.get(n, (n, None))[0], "twin": kinds.get(n, (n, None))[1]}
                          for n, a in dep.contracts.items()],
            "actors": {actors[r]: roles[r] for r in ("governance", "alice", "bob", "whale", "attacker", "spare")},
            "guards": [{"name": g["name"], "address": g["address"], "kind": g["kind"],
                        "scopes": [A.scope_name(s) for s in D.guard(w3, g["address"]).functions.guardScopes().call()]}
                       for g in dep.guards],
            "config": {k: _plain(v) for k, v in dep.config.items()}, "config_delay": dep.config_delay,
            "signers": {"attester": list(guard_roles["attesters"]), "verdict_signer": guard_roles["verdictSigner"],
                        "guardian": guard_roles["guardian"]},
            "monitor_thresholds": {}, "layers": LAYERS,
            "acts": [{"act": a["act"], "title": a["title"], "layer": a["layer"]} for a in ACTS],
        }
        events.emit("firewall.started", **self.info)
        if self.on_ready:
            self.on_ready(self.info)
        self._wait()

    # ------------------------------------------------------------------ act 1: CCIP Read
    def act1(self) -> None:
        self.act(1)
        w3, vault, alice, whale = self.w3, self.vault, self.alice, self.whale
        screener = Screener.from_deployment(self.dep, log_path=self.run_dir / "decisions.jsonl")
        gateway = C.CcipGateway(screener.screen, self.dep.chain_id)
        withdraw = vault.encode_abi("withdraw", [ATTESTED])
        self._ccip: dict[str, Any] = {}
        with C.serve(C.gateway_app(gateway)) as base:
            templates = C.url_templates(base)

            @self.step("1.1", "The lookup contract answers with OffchainLookup", "alice",
                       f"A direct withdrawal of {eth(ATTESTED)} reverts with AttestationRequired. Asked about the same "
                       "call, the lookup contract reverts with the EIP-3668 error: it names itself as sender, the "
                       "gateway's two URL templates, the question for the gateway and its own callback.")
            def _():
                self.lookup = lookup = self.deploy("AttestationLookup", self.owner, self.owner, templates,
                                                   alias="AttestationLookup")
                gateway.serve_sender(lookup.address)
                direct = self.tx(f"withdraw {eth(ATTESTED)} with no attestation", alice, vault.address, withdraw,
                                 twin="guarded", call="withdraw(6 ETH)")
                found = C.read_lookup(w3, lookup.address, vault.address, alice, withdraw)
                asked = C.decode_request(found.call_data)
                callback = bytes(Web3.keccak(text="lookupCallback(bytes,bytes)"))[:4]
                facts = {"direct_status": direct.payload["status"], "direct_error": direct.error,
                         "sender": found.sender, "urls": found.urls, "callback": "0x" + found.callback.hex(),
                         "request": {"chain_id": asked.chain_id, "guard": asked.guard, "account": asked.account,
                                     "data": "0x" + asked.data.hex(), "value": str(asked.value)}}
                ok = (not direct.ok and direct.error == "AttestationRequired" and found.sender == lookup.address
                      and found.urls == templates and found.callback == callback
                      and (asked.chain_id, asked.guard, asked.account, asked.value) == (self.dep.chain_id, vault.address, alice, 0)
                      and "0x" + asked.data.hex() == withdraw)
                return ok, (f"The direct withdrawal {outcome(direct)}. The lookup reverted with OffchainLookup: sender "
                            f"{self.name(found.sender)}, {len(found.urls)} URLs, callback 0x{found.callback.hex()}, and a "
                            f"request for chain {asked.chain_id}, {self.name(asked.guard)}, {self.name(asked.account)}."), facts

            @self.step("1.2", "A client follows the lookup by hand and the withdrawal is mined", "alice",
                       "The client fetches the first URL with GET, hands the answer to the callback and gets the "
                       f"calldata of attestedCall back. Sent by alice it is mined and she is paid {eth(net(ATTESTED))}.")
            def _():
                found = C.resolve(w3, self.lookup.address, vault.address, alice, withdraw)
                tx = self.tx("send the calldata the lookup returned", alice, vault.address, found.calldata, twin="guarded",
                             call="attestedCall(attestation, signatures, withdraw(6 ETH))", legit=True)
                served = gateway.requests(1)[0]
                facts = {"method": found.method, "http_status": found.status, "url": found.url, "served_via": served["via"],
                         "calldata_bytes": (len(found.calldata) - 2) // 2, "status": tx.payload["status"], "error": tx.error,
                         "received_wei": str(tx.delta(alice)), "vault_delta_wei": str(tx.delta(vault.address))}
                self._ccip.update(by_hand={"method": found.method, "status": found.status})
                ok = (found.method == "GET" and found.status == 200 and served["via"] == "GET" and tx.ok
                      and tx.delta(alice) == net(ATTESTED) and tx.delta(vault.address) == -ATTESTED)
                return ok, (f"The gateway answered {found.method} with {found.status}. The callback returned "
                            f"{facts['calldata_bytes']} bytes of calldata; sent by alice it {outcome(tx)} and she "
                            f"received {eth(tx.delta(alice))}."), facts

            @self.step("1.3", "web3.py's own EIP-3668 client does the same, over POST", "whale",
                       "The lookup contract is switched to its POST URL. web3.py follows OffchainLookup on eth_call by "
                       "itself, but refuses a gateway on a loopback address; with that one check lifted for the call "
                       f"it returns the calldata, and sent by the whale it is mined for {eth(net(ATTESTED))}.")
            def _():
                client = C.web3_client_facts()
                try:   # as installed: plain http allowed, the host check left alone
                    C.resolve_with_web3(self.url, self.lookup.address, vault.address, whale, withdraw, allow_http=True)
                    as_installed = "reached the gateway"
                except Exception as e:
                    as_installed = f"{type(e).__name__} ({str(e).rstrip('.')})"
                self.tx("point the lookup at the POST URL only", self.owner, self.lookup.address,
                        self.lookup.encode_abi("setGatewayUrls", [[templates[1]]]), call="setGatewayUrls([POST url])")
                calldata = C.resolve_with_web3(self.url, self.lookup.address, vault.address, whale, withdraw,
                                               allow_http=True, loopback=True)
                served = gateway.requests(1)[0]
                tx = self.tx("send the calldata web3.py returned", whale, vault.address, calldata, twin="guarded",
                             call="attestedCall(attestation, signatures, withdraw(6 ETH))", legit=True)
                facts = {**client, "as_installed": as_installed, "served_via": served["via"], "status": tx.payload["status"],
                         "error": tx.error, "received_wei": str(tx.delta(whale))}
                self._ccip.update(web3={**client, "as_installed": as_installed, "served_via": served["via"]})
                ok = served["via"] == "POST" and served["status"] == 200 and tx.ok and tx.delta(whale) == net(ATTESTED)
                return ok, (f"web3.py {client['web3_version']} as installed: {as_installed}. With the loopback check "
                            f"lifted its client asked the gateway by {served['via']} and returned calldata; sent by the "
                            f"whale it {outcome(tx)} and paid {eth(tx.delta(whale))}."), facts

            @self.step("1.4", "A declined call, a malformed request and a foreign lookup contract", "whale",
                       f"The screener declines a withdrawal of {eth(HELD)} (it is over the hold threshold): the gateway "
                       "answers 403 with the reasons, the client stops and there is no calldata to send. A malformed "
                       "request gets 400 and a request naming another lookup contract 404. The decisions are the "
                       "screener's own: its log has two approvals and one decline.")
            def _():
                before = w3.eth.get_balance(vault.address)
                status, body = None, {}
                try:
                    C.resolve(w3, self.lookup.address, vault.address, whale, vault.encode_abi("withdraw", [HELD]))
                except C.LookupFailed as e:
                    status, body = e.status, e.body or {}
                codes = [r["code"] for r in body.get("reasons", [])]
                with httpx.Client(timeout=15) as http:
                    bad = http.post(base + C.GATEWAY_PATH, json={"sender": self.lookup.address, "data": "0x1234"})
                    request = "0x" + C.encode_request(self.dep.chain_id, vault.address, alice, withdraw).hex()
                    foreign = http.post(base + C.GATEWAY_PATH, json={"sender": self.owner, "data": request})
                counts = screener.status()["decisions"]
                facts = {"http_status": status, "code": body.get("code"), "route": body.get("route"), "codes": codes,
                         "message": body.get("message"), "bad_request_status": bad.status_code,
                         "foreign_sender_status": foreign.status_code, "screener_decisions": counts,
                         "vault_delta_wei": str(w3.eth.get_balance(vault.address) - before)}
                self._ccip.update(declined={"status": status, "codes": codes}, requests=len(gateway.requests(200)))
                ok = (status == 403 and "hold_required" in codes and body.get("route") == "hold"
                      and bad.status_code == 400 and foreign.status_code == 404
                      and counts == {"approve": 2, "decline": 1} and w3.eth.get_balance(vault.address) == before)
                return ok, (f"The gateway answered {status} ({', '.join(codes) or 'no reasons'}; route: "
                            f"{body.get('route') or 'none'}) and the client stopped. Malformed request: "
                            f"{bad.status_code}. Another lookup contract: {foreign.status_code}. The screener's log: "
                            f"{counts['approve']} approved, {counts['decline']} declined."), facts

    # ------------------------------------------------------------------ act 2: audit record
    def act2(self) -> None:
        self.act(2)
        w3, vault, guard = self.w3, self.vault, self.guard
        self._audit: dict[str, Any] = {}

        @self.step("2.1", "The audit run's result is signed and registered", "auditor",
                   "A summary is built from the run's report and guard spec and from the guard's configuration as "
                   "the chain has it, signed with the auditor key and registered. Anyone may submit it: the "
                   "signature is the authority.")
        def _():
            run = self.spec_run()
            auditor = AR.auditor_account(self.url, self.dep.chain_id)
            self.names[auditor.address.lower()] = "auditor key (development)"
            self.registry = registry = self.deploy("AuditRegistry", self.owner, self.owner, alias="AuditRegistry")
            self.tx("trust the auditor key", self.owner, registry.address,
                    registry.encode_abi("setAuditor", [auditor.address, True]), call="setAuditor(auditor, true)")
            draft = AR.build(run, w3, vault.address)
            out = AR.register(w3, self.url, registry.address, draft, sender=self.bob)
            tx = self.report("register the signed record (sent by bob)", out["tx"],
                             call="register(audit, signedAt, signature)")
            state = AR.status(w3, registry.address, vault.address)
            record = state["record"] or {}
            spec_hash = Web3.to_hex(Web3.keccak((run / "guard" / "guard-spec.json").read_bytes()))
            report_hash = Web3.to_hex(Web3.keccak((run / "report.json").read_bytes()))
            facts = {"index": out["index"], "auditor_key": out["auditor"], "auditor_dev_index": AR.AUDITOR_DEV_INDEX,
                     "digest": out["digest"], "records": state["records"], "trusted": state["trusted"],
                     "guard_spec_hash": record.get("guard_spec_hash"), "audit_hash": record.get("audit_hash"),
                     "guard_config_hash": record.get("guard_config_hash"), "spec_is_of": draft.contract_name,
                     "registered_for": "GuardedVault", "report_is_stand_in": True, "status": tx.payload["status"]}
            self._audit.update(registered=True, auditor=out["auditor"], spec_is_of=draft.contract_name)
            ok = (tx.ok and out["index"] == 0 and state["records"] == 1 and state["trusted"]
                  and record.get("auditor_key") == auditor.address and record.get("guard_spec_hash") == spec_hash
                  and record.get("audit_hash") == report_hash)
            return ok, (f"Record {out['index']} for GuardedVault is registered, signed by {out['auditor']} (a development "
                        f"key). It carries the hash of the run's report (a stand-in file in this run), the hash of its "
                        f"guard spec (written for {draft.contract_name}, which is not the contract at this address) and "
                        "the hash of the guard's configuration. Nothing in it identifies the contract's code."), facts

        @self.step("2.2", "The registry says the live configuration is the audited one", "anyone",
                   "guardConfigMatches is true: the hash of the guard's configuration and roles, read now, equals "
                   "the hash in the record.")
        def _():
            state = AR.status(w3, self.registry.address, vault.address)
            local = "0x" + AR.live_config_hash(w3, vault.address).hex()
            direct = bool(self.registry.functions.guardConfigMatches(vault.address).call())
            facts = {"config_matches": state["config_matches"], "audited_config_hash": state["audited_config_hash"],
                     "live_config_hash": state["live_config_hash"], "computed_here": local, "reading": state["reading"]}
            self._audit.update(matched=state["config_matches"])
            ok = (state["config_matches"] and direct and state["live_config_hash"] == state["audited_config_hash"] == local)
            return ok, (f"guardConfigMatches: {str(direct).lower()}. Live hash {state['live_config_hash'][:18]}... equals "
                        f"the audited one, and the same hash computed off-chain from the guard's own answers."), facts

        @self.step("2.3", "A different configuration is scheduled", "owner",
                   "Governance schedules a change that doubles the attestation threshold. Until the timelock has "
                   "run, the live configuration is still the audited one; the registry shows the pending change "
                   "and that it is not the audited one.")
        def _():
            config = D.config_dict(guard.functions.guardConfig().call())
            roles = D.roles_dict(guard.functions.guardRoles().call())
            changed = {**config, "attestThreshold": 2 * int(config["attestThreshold"])}
            self._change = (D.config_tuple(changed), D.roles_tuple(roles), int(changed["attestThreshold"]))
            tx = self.tx("scheduleConfig (attestation threshold doubled)", self.owner, vault.address,
                         guard.encode_abi("scheduleConfig", list(self._change[:2])), twin="guarded",
                         call="scheduleConfig(config, roles)")
            state = AR.status(w3, self.registry.address, vault.address)
            expected = "0x" + AR.guard_config_hash(changed, roles).hex()
            facts = {"status": tx.payload["status"], "error": tx.error, "config_matches": state["config_matches"],
                     "pending_config_hash": state["pending_config_hash"], "pending_matches": state["pending_matches"],
                     "expected_pending_hash": expected, "new_attest_threshold_wei": str(self._change[2])}
            ok = (tx.ok and state["config_matches"] and state["pending_config_hash"] == expected
                  and not state["pending_matches"])
            return ok, (f"The change {outcome(tx)}. guardConfigMatches is still {str(state['config_matches']).lower()}; "
                        f"a pending configuration is recorded and it is "
                        f"{'the audited one' if state['pending_matches'] else 'not the audited one'}."), facts

        @self.step("2.4", "After the timelock the record no longer matches", "anyone",
                   "The clock is moved past the configuration delay and the change is applied (anyone may). "
                   "guardConfigMatches is now false. The record is still there and still trusted: it says what "
                   "was audited, and the registry says the limits have been changed since.")
        def _():
            self.warp(self.dep.config_delay, "past the guard's configuration delay")
            tx = self.tx("applyConfig (sent by bob)", self.bob, vault.address,
                         guard.encode_abi("applyConfig", list(self._change[:2])), twin="guarded",
                         call="applyConfig(config, roles)")
            state = AR.status(w3, self.registry.address, vault.address)
            live = int(D.config_dict(guard.functions.guardConfig().call())["attestThreshold"])
            facts = {"status": tx.payload["status"], "error": tx.error, "config_matches": state["config_matches"],
                     "trusted": state["trusted"], "records": state["records"],
                     "audited_config_hash": state["audited_config_hash"], "live_config_hash": state["live_config_hash"],
                     "attest_threshold_wei": str(live), "reading": state["reading"]}
            self._audit.update(mismatch_after_change=not state["config_matches"])
            ok = (tx.ok and not state["config_matches"] and state["trusted"] and state["records"] == 1
                  and live == self._change[2] and state["live_config_hash"] != state["audited_config_hash"])
            return ok, (f"The change {outcome(tx)}; the attestation threshold is now {eth(live)}. guardConfigMatches: "
                        f"{str(state['config_matches']).lower()}. {state['reading']}"), facts

    # ------------------------------------------------------------------ act 3: CRE-delivered verdicts
    def act3(self) -> None:
        self.act(3)
        w3, vault, guard, whale = self.w3, self.vault, self.guard, self.whale

        @self.step("3.1", "The verdict role is handed to a report receiver, through the timelock", "owner",
                   "A MOCK forwarder and a CREVerdictReceiver pinned to it are deployed. Governance schedules a "
                   "roles change that makes the receiver the guard's verdict signer, and after the configuration "
                   "delay it is applied.")
        def _():
            self.forwarder = fwd = self.deploy(CRE.MOCK_FORWARDER, self.owner, alias="MockKeystoneForwarder (MOCK)")
            workflow = CRE.Workflow(owner=self.owner)
            self.receiver = rcv = self.deploy(CRE.RECEIVER, self.owner, fwd.address, workflow.owner, workflow.name,
                                              workflow.id, [vault.address], alias="CREVerdictReceiver")
            config, roles = CRE.handover_arguments(w3, vault.address, rcv.address)
            self.tx("scheduleConfig (verdict signer: the receiver)", self.owner, vault.address,
                    guard.encode_abi("scheduleConfig", [config, roles]), twin="guarded", call="scheduleConfig(config, roles)")
            self.warp(self.dep.config_delay, "past the guard's configuration delay")
            tx = self.tx("applyConfig (sent by bob)", self.bob, vault.address,
                         guard.encode_abi("applyConfig", [config, roles]), twin="guarded", call="applyConfig(config, roles)")
            signer = D.roles_dict(guard.functions.guardRoles().call())["verdictSigner"]
            self.runner = CRE.CreVerdictRunner.from_deployment(self.dep, fwd.address, rcv.address)
            facts = {"status": tx.payload["status"], "error": tx.error, "verdict_signer": signer, "receiver": rcv.address,
                     "forwarder": fwd.address, "forwarder_kind": CRE.MOCK_FORWARDER_KIND,
                     "receiver_forwarder": rcv.functions.FORWARDER().call(),
                     "serves_guard": bool(rcv.functions.servesGuard(vault.address).call()),
                     "workflow_pinned": bool(rcv.functions.workflowPinned().call()),
                     "former_key": self.dep.roles["verdictSigner"]}
            ok = (tx.ok and signer == rcv.address and facts["receiver_forwarder"] == fwd.address
                  and facts["serves_guard"] and facts["workflow_pinned"])
            return ok, (f"The guard's verdict signer is now {self.name(signer)}, a contract that accepts reports only "
                        f"from {self.name(fwd.address)}. That forwarder is a mock: it checks no signature."), facts

        @self.step("3.2", "A hold is approved by a report; the old verdict key is refused", "verdict service",
                   f"The whale opens a hold for {eth(HELD)}. A verdict service that still signs with the old key "
                   "decides to approve and the guard refuses its transaction with NotVerdictSigner. The same "
                   "decision, sent as a report through the mock forwarder, releases the hold and the whale is paid "
                   f"{eth(net(HELD))}. The report names the hold by its id and by the digest of the hold the service "
                   "judged, which the receiver and the guard both compare with the hold that is there.")
        def _():
            with_key = VerdictService.from_deployment(self.dep)
            tx = self.tx(f"request a hold for {eth(HELD)}", whale, vault.address,
                         vault.encode_abi("requestWithdraw", [HELD]), twin="guarded", call="requestWithdraw(30 ETH)",
                         legit=True)
            if not tx.ok:
                return False, f"The hold request reverted with {tx.payload['error_text']}.", {"status": "reverted"}
            hold_id = self.hold_id(tx)
            # Its events stay out of the stream: one hold, shown once. What it did is in this step's facts.
            with events.capture(lambda *_: None):
                by_key = next((v for v in with_key.poll() if v["hold_id"] == hold_id), None) or {"reasons": []}
            refusal = next((r["detail"] for r in by_key["reasons"] if r["code"] == "action_failed"), "")
            untouched = self.hold_of(guard, hold_id)
            verdict = next((v for v in self.runner.poll() if v["hold_id"] == hold_id), None)
            if verdict is None or not verdict.get("delivery"):
                return False, "The verdict service returned no verdict to deliver for the hold.", {"verdict": None}
            delivery, received = verdict["delivery"], 0
            if delivery["tx"]:
                self.report("route(report) through the mock forwarder", delivery["tx"], twin="guarded",
                            call="MockKeystoneForwarder.route(receiver, workflow, reportId, report)",
                            actor="report transmitter")
            if delivery["finalize_tx"]:
                received = self.report("finalizeHold (anyone may send it)", delivery["finalize_tx"], twin="guarded",
                                       call=f"finalizeHold({hold_id})", watch=[whale], actor="report transmitter").delta(whale)
            hold = self.hold_of(guard, hold_id)
            # The digest in the report against the guard's own for this hold: account, amount, request time
            # and scope never change, so it reads the same after the release.
            on_chain = "0x" + bytes(guard.functions.holdDigest(hold_id).call()).hex()
            facts = {"hold_id": hold_id, "key_verdict": by_key.get("verdict"), "key_executed": bool(by_key.get("executed")),
                     "key_refusal": refusal, "approved_after_key": untouched["approved"],
                     "verdict": verdict["verdict"], "service_sent_nothing": not verdict["executed"],
                     "delivered": delivery["delivered"], "report": delivery["report"], "report_action": delivery["action"],
                     "report_reason": delivery["reason"], "forwarder_kind": delivery["forwarder_kind"],
                     "report_hold_digest": delivery["hold_digest"], "report_hold_digest_of": delivery["hold_digest_of"],
                     "guard_hold_digest": on_chain,
                     "hold_status": hold["status"], "approved": hold["approved"], "received_wei": str(received)}
            ok = (by_key.get("verdict") == "approve" and not by_key.get("executed") and "NotVerdictSigner" in refusal
                  and untouched["status"] == "pending" and not untouched["approved"]
                  and verdict["verdict"] == "approve" and not verdict["executed"] and delivery["delivered"]
                  and delivery["hold_digest"] == on_chain and delivery["hold_digest_of"] == CRE.DIGEST_OF_JUDGED
                  and hold["status"] == "released" and hold["approved"] and received == net(HELD))
            return ok, (f"With the old key: verdict {by_key.get('verdict')}, not executed ({refusal or 'no refusal recorded'}). "
                        f"As a report: delivered {str(delivery['delivered']).lower()} through the mock forwarder; hold "
                        f"{hold_id} is {hold['status']} and the whale received {eth(received)}."), facts

        @self.step("3.3", "A hold is cancelled by a report", "verdict service",
                   f"A contract deployed a moment ago deposits {eth(HELD)} and asks for a hold for all of it. The "
                   "verdict service decides to cancel, the report is delivered, and the amount is credited back "
                   "inside the vault. Nothing is paid out.")
        def _():
            tx_hash = w3.eth.send_transaction({"from": self.attacker, "data": forwarder_init(vault.address)})
            caller = w3.eth.wait_for_transaction_receipt(tx_hash)["contractAddress"]
            self.names[caller.lower()] = "forwarding contract (new)"
            self.report("deploy a forwarding contract", tx_hash, twin="guarded", call="new forwarding contract")
            self.tx(f"deposit {eth(HELD)} through the new contract", self.attacker, caller, vault.encode_abi("deposit"),
                    HELD, gas=500_000, twin="guarded", call="forwarding contract -> deposit()")
            tx = self.tx(f"request a hold for {eth(HELD)} through the new contract", self.attacker, caller,
                         vault.encode_abi("requestWithdraw", [HELD]), gas=500_000, twin="guarded",
                         call="forwarding contract -> requestWithdraw(30 ETH)")
            if not tx.ok:
                return False, f"The hold request reverted with {tx.payload['error_text']}.", {"status": "reverted"}
            hold_id = self.hold_id(tx)
            verdict = next((v for v in self.runner.poll() if v["hold_id"] == hold_id), None)
            if verdict is None or not verdict.get("delivery"):
                return False, (f"The verdict service did not decide to approve or cancel: "
                               f"{verdict['verdict'] if verdict else 'no verdict'}."), {"verdict": verdict and verdict["verdict"]}
            delivery = verdict["delivery"]
            if delivery["tx"]:
                self.report("route(report) through the mock forwarder", delivery["tx"], twin="guarded",
                            call="MockKeystoneForwarder.route(receiver, workflow, reportId, report)",
                            actor="report transmitter")
            hold = self.hold_of(guard, hold_id)
            credited, paid = vault.functions.balanceOf(caller).call(), w3.eth.get_balance(caller)
            facts = {"hold_id": hold_id, "verdict": verdict["verdict"], "codes": [r["code"] for r in verdict["reasons"]],
                     "delivered": delivery["delivered"], "report_action": delivery["action"],
                     "report_reason": delivery["reason"], "hold_status": hold["status"],
                     "credited_back_wei": str(credited), "paid_out_wei": str(paid)}
            ok = (verdict["verdict"] == "cancel" and delivery["delivered"] and delivery["action"] == "cancel"
                  and hold["status"] == "cancelled" and credited == HELD and paid == 0)
            return ok, (f"Verdict: {verdict['verdict']} ({delivery['reason']}). The report was delivered "
                        f"{'and accepted' if delivery['delivered'] else 'and REJECTED'}: hold {hold_id} is {hold['status']}, "
                        f"{eth(credited)} is back on the account inside the vault and {eth(paid)} was paid out."), facts

        @self.step("3.4", "Reports the receiver rejects change nothing", "anyone",
                   f"Alice opens a hold for {eth(SMALL_HOLD)}. Three approve reports are refused: one from another "
                   "workflow owner, one that has expired, one whose hold digest is of another hold. A call to the "
                   "receiver that does not come from the forwarder is refused too. The hold stays pending, and the "
                   "verdict service's own report then releases it.")
        def _():
            rcv, delivery = self.receiver, self.runner.delivery
            tx = self.tx(f"request a hold for {eth(SMALL_HOLD)}", self.alice, vault.address,
                         vault.encode_abi("requestWithdraw", [SMALL_HOLD]), twin="guarded", call="requestWithdraw(10 ETH)",
                         legit=True)
            if not tx.ok:
                return False, f"The hold request reverted with {tx.payload['error_text']}.", {"status": "reverted"}
            hold_id = self.hold_id(tx)
            digest = bytes(rcv.functions.holdDigest(vault.address, hold_id).call())
            other = bytes(rcv.functions.holdDigest(vault.address, hold_id - 1).call())
            now, chain = chain_now(w3), self.dep.chain_id
            good = CRE.encode_report(chain, vault.address, hold_id, "approve", "clean", digest, now + CRE.DEFAULT_VALIDITY)
            cases = [("another workflow owner", good, CRE.Workflow(owner=self.attacker), "WorkflowNotAllowed"),
                     ("expired", CRE.encode_report(chain, vault.address, hold_id, "approve", "clean", digest, now - 1),
                      None, "VerdictExpired"),
                     ("digest of another hold", CRE.encode_report(chain, vault.address, hold_id, "approve", "clean", other,
                                                                  now + CRE.DEFAULT_VALIDITY), None, "HoldMismatch")]
            rejected, all_refused = [], True
            for label, report, workflow, wanted in cases:
                d = delivery.deliver_report(report, workflow=workflow)
                self.report(f"route(report: {label})", d["tx"], twin="guarded",
                            call="MockKeystoneForwarder.route(receiver, workflow, reportId, report)",
                            actor="report transmitter")
                state = self.hold_of(guard, hold_id)
                name = (d["rejected_with"] or {}).get("name")
                rejected.append({"case": label, "delivered": d["delivered"], "rejected_with": name,
                                 "hold_status": state["status"], "approved": state["approved"]})
                all_refused &= (not d["delivered"] and name == wanted and state["status"] == "pending"
                                and not state["approved"])
            metadata = self.forwarder.functions.metadataOf(delivery.workflow.as_tuple(), b"\x00\x00").call()
            direct = self.tx("onReport called directly, not by the forwarder", self.attacker, rcv.address,
                             rcv.encode_abi("onReport", [metadata, good]), call="onReport(metadata, report)")
            verdict = next((v for v in self.runner.poll() if v["hold_id"] == hold_id), None)
            accepted = verdict["delivery"] if verdict and verdict.get("delivery") else {"delivered": False, "tx": None,
                                                                                         "finalize_tx": None}
            received = 0
            if accepted["tx"]:
                self.report("route(report) through the mock forwarder", accepted["tx"], twin="guarded",
                            call="MockKeystoneForwarder.route(receiver, workflow, reportId, report)",
                            actor="report transmitter")
            if accepted["finalize_tx"]:
                received = self.report("finalizeHold (anyone may send it)", accepted["finalize_tx"], twin="guarded",
                                       call=f"finalizeHold({hold_id})", watch=[self.alice],
                                       actor="report transmitter").delta(self.alice)
            hold = self.hold_of(guard, hold_id)
            facts = {"hold_id": hold_id, "rejected": rejected, "direct_status": direct.payload["status"],
                     "direct_error": direct.error, "verdict": verdict and verdict["verdict"],
                     "delivered": accepted["delivered"], "hold_status": hold["status"], "received_wei": str(received)}
            ok = (all_refused and not direct.ok and direct.error == "NotForwarder" and accepted["delivered"]
                  and hold["status"] == "released" and received == net(SMALL_HOLD))
            return ok, ("Refused: " + "; ".join(f"{r['case']} ({r['rejected_with']})" for r in rejected)
                        + f". The direct call {outcome(direct)}. After each of them the hold was still pending. The "
                        f"verdict service's report was then delivered: hold {hold_id} is {hold['status']} and alice "
                        f"received {eth(received)}."), facts

    # ------------------------------------------------------------------ act 4: the proxy retrofit
    def act4(self) -> None:
        self.act(4)
        w3, alice, bob, whale = self.w3, self.alice, self.bob, self.whale
        members = [whale, alice, bob]
        withdrawn_topic = Web3.to_hex(Web3.keccak(text="Withdrawn(address,uint256,uint256)"))
        # The events the vault's own code can emit: what a user of the vault could have relied on.
        vault_topics = {Web3.to_hex(Web3.keccak(text=A._signature(i))) for i in A.abi(RF.LOGIC, RF.HELPER_SOURCE)
                        if i.get("type") == "event"}

        def traffic(r: RF.Retrofit, when: str) -> dict:
            """A deposit and, a block later, a withdrawal, both far below every limit."""
            v = r.vault
            deposit = self.tx(f"deposit {eth(ETH)} ({when} the retrofit)", alice, r.proxy, v.encode_abi("deposit"), ETH,
                              twin="guarded" if when == "after" else "open", call="deposit()", legit=when == "after")
            out = self.tx(f"withdraw {eth(2 * ETH)} ({when} the retrofit)", alice, r.proxy, v.encode_abi("withdraw", [2 * ETH]),
                          twin="guarded" if when == "after" else "open", call="withdraw(2 ETH)", watch=[self.treasury],
                          legit=when == "after")
            topics = [Web3.to_hex(log["topics"][0]) for log in w3.eth.get_transaction_receipt(out.hash)["logs"]] if out.ok else []
            return {"deposit": deposit.payload["status"], "withdraw": out.payload["status"], "error": out.error,
                    "paid_wei": str(out.delta(alice)), "fee_wei": str(out.delta(self.treasury)),
                    "events": [t for t in topics if t in vault_topics],
                    "other_events": len([t for t in topics if t not in vault_topics]), "gas": out.gas}

        @self.step("4.1", "An upgradeable vault without the guard, and its exploit", "attacker",
                   "A vault behind an ERC-1967 proxy is deployed and funded with 200 ETH (a test helper with a "
                   "re-entrancy defect). Ordinary traffic works. The attack contract then withdraws its stake again "
                   "and again from inside the payout and takes other members' deposits. The chain is rewound to "
                   "just before the attack, so the next steps start from the same funded proxy.")
        def _():
            self.retro, receipts = RF.deploy_vault(w3, self.url, self.dep.roles)
            r = self.retro
            self.names[r.logic.lower()] = "RetrofitVaultLogic (test helper)"
            self.names[r.proxy.lower()] = "RetrofitVault proxy"
            self.report_all(receipts, ["deploy the vault logic (test helper)", "deploy the ERC-1967 proxy",
                                       "whale deposits 150 ETH", "alice deposits 30 ETH", "bob deposits 20 ETH"],
                            twin="open")
            self._traffic_before = traffic(r, "before")
            self.thief = thief = self.deploy("ReentrancyAttacker", self.attacker, r.proxy,
                                             alias="ReentrancyAttacker (proxy vault)", twin="open")
            self.tx(f"deposit a {eth(STAKE)} stake", self.attacker, thief.address, thief.encode_abi("prime"), STAKE,
                    twin="open", call="prime()")
            self._members = members + [thief.address]
            self._before = r.state(self._members)
            snapshot = w3.provider.make_request("evm_snapshot", [])["result"]
            block = w3.eth.block_number
            tx = self.tx("attack", self.attacker, thief.address, thief.encode_abi("attack"), gas=ATTACK_GAS, twin="open",
                         call="attack()", watch=[r.proxy])
            taken = max(0, tx.before(r.proxy) - tx.after(r.proxy))
            payouts = thief.functions.reentries().call() + 1
            rewound = bool(w3.provider.make_request("evm_revert", [snapshot]).get("result"))
            same = r.state(self._members) == self._before and w3.eth.block_number == block
            facts = {"status": tx.payload["status"], "error": tx.error, "proxy_before_wei": str(tx.before(r.proxy)),
                     "proxy_after_wei": str(tx.after(r.proxy)), "taken_wei": str(taken),
                     "lost_wei": str(max(0, taken - STAKE)), "payouts": payouts, "rewound": rewound,
                     "state_restored": same, "traffic_before": self._traffic_before,
                     "implementation_is_logic": r.implementation() == r.logic}
            ok = (tx.ok and taken > STAKE and rewound and same and self._traffic_before["withdraw"] == "mined"
                  and r.implementation() == r.logic)
            return ok, (f"The attack {outcome(tx)}: the vault behind the proxy went from {eth(tx.before(r.proxy))} to "
                        f"{eth(tx.after(r.proxy))}, the stake was paid out {payouts} times and {eth(max(0, taken - STAKE))} "
                        f"of other members' deposits were gone. The chain was then rewound to the block before the "
                        f"attack ({'state restored' if same else 'STATE NOT RESTORED'})."), facts

        @self.step("4.2", "The retrofit is one upgrade, and nothing the vault stored moved", "owner",
                   "The firewall and the vault's invariant module are deployed, and the vault's owner upgrades the "
                   "proxy to the firewall and initialises it in the same transaction. The proxy now points at the "
                   "firewall, the firewall at the same logic contract, and the vault's storage slots, every "
                   "member's balance and its ETH are what they were.")
        def _():
            r = self.retro
            receipts = RF.install(r)
            self.names[r.firewall.lower()] = "BreachZeroProxyFirewall"
            self.names[r.module.lower()] = "RetrofitVaultInvariants (test helper)"
            self.report_all(receipts, ["deploy the firewall", "deploy the invariant module (test helper)",
                                       "upgradeToAndCall(firewall, firewallInitialize(...))"], twin="guarded")
            after = r.state(self._members)
            policies, _hash = r.fw.functions.firewallPolicies().call()
            config = D.config_dict(r.guard.functions.guardConfig().call())
            facts = {"implementation": r.implementation(), "firewall": r.firewall, "logic": r.logic,
                     "firewall_logic": r.fw.functions.firewallLogic().call(), "state_unchanged": after == self._before,
                     "slots": after["slots"], "eth_wei": after["eth_wei"], "policies": len(policies[0]),
                     "module": policies[1], "hold_path": int(config["holdThreshold"]) != RF.HOLD_OFF,
                     "guard_version": r.guard.functions.guardVersion().call(),
                     "attest_threshold_wei": str(config["attestThreshold"])}
            D.mine(w3)   # the upgrade is now in an earlier block than anything a member does next
            ok = (r.installed() and facts["firewall_logic"] == r.logic and after == self._before
                  and facts["policies"] == len(RF.POLICIES) and policies[1] == r.module and not facts["hold_path"])
            return ok, (f"The proxy's implementation is the firewall and the firewall forwards to the same logic "
                        f"contract. Storage slots 0 to 4, the members' balances and the {eth(after['eth_wei'])} are "
                        f"{'unchanged' if after == self._before else 'CHANGED'}. {facts['policies']} selectors have a "
                        "policy. There is no hold path."), facts

        @self.step("4.3", "The same exploit now reverts", "attacker",
                   "The attack contract, a member since before the retrofit, attacks again. The second entry is "
                   "refused with GuardReentrancy and the vault's balance does not change.")
        def _():
            r = self.retro
            tx = self.tx("attack", self.attacker, self.thief.address, self.thief.encode_abi("attack"), gas=ATTACK_GAS,
                         twin="guarded", call="attack()", watch=[r.proxy])
            facts = {"status": tx.payload["status"], "error": tx.error, "error_text": tx.payload["error_text"],
                     "expected_error": "GuardReentrancy", "proxy_delta_wei": str(tx.delta(r.proxy)),
                     "attacker_balance_wei": str(w3.eth.get_balance(self.thief.address))}
            ok = not tx.ok and tx.error == "GuardReentrancy" and tx.delta(r.proxy) == 0
            return ok, f"The attack {outcome(tx)}; {eth(abs(tx.delta(r.proxy)))} left the vault.", facts

        @self.step("4.4", "Ordinary traffic behaves as before, and a view passes through", "alice",
                   "The same deposit and withdrawal as before the retrofit are mined, pay the same amounts and the "
                   "vault emits the same events. A view function reaches the logic unchanged: it sees the real "
                   "caller and has no policy.")
        def _():
            r = self.retro
            now, was = traffic(r, "after"), self._traffic_before
            caller, itself = r.vault.functions.whoAmI().call({"from": bob})
            mode, _scope = r.fw.functions.firewallPolicyOf(bytes(Web3.keccak(text="balanceOf(address)"))[:4]).call()
            facts = {"after": now, "before": was, "same_payout": now["paid_wei"] == was["paid_wei"],
                     "same_fee": now["fee_wei"] == was["fee_wei"], "same_events": now["events"] == was["events"],
                     "view_caller": caller, "view_self": itself, "version": r.vault.functions.version().call(),
                     "view_policy_mode": int(mode), "gas_before": was["gas"], "gas_after": now["gas"]}
            ok = (now["withdraw"] == "mined" and now["deposit"] == "mined" and facts["same_payout"] and facts["same_fee"]
                  and facts["same_events"] and withdrawn_topic in now["events"] and int(now["paid_wei"]) == net(2 * ETH)
                  and caller == bob and itself == r.proxy and int(mode) == 0)
            return ok, (f"Deposit and withdrawal were mined. Alice was paid {eth(now['paid_wei'])} (before: "
                        f"{eth(was['paid_wei'])}), the vault emitted "
                        f"{'the same events' if facts['same_events'] else 'DIFFERENT events'} (the firewall added "
                        f"{now['other_events']} of its own), and the withdrawal used {now['gas']} gas (before: "
                        f"{was['gas']}). The view saw {self.name(caller)} as its caller."), facts

        @self.step("4.5", "The screener serves the retrofitted proxy", "whale",
                   f"A withdrawal of {eth(ATTESTED)} from the proxy now needs an attestation. The screener simulates "
                   "the call on the proxy and signs an attestation that names the proxy as target; with it the "
                   f"withdrawal is mined and pays {eth(net(ATTESTED))}.")
        def _():
            r = self.retro
            data = r.vault.encode_abi("withdraw", [ATTESTED])
            direct = self.tx(f"withdraw {eth(ATTESTED)} with no attestation", whale, r.proxy, data, twin="guarded",
                             call="withdraw(6 ETH)")
            decision = RF.screener_for(r, log_path=self.run_dir / "decisions.jsonl").screen(r.proxy, whale, data)
            if not decision.approved:
                return False, (f"The screener declined: {', '.join(x.code for x in decision.reasons)}."), {
                    "decision": decision.decision, "codes": [x.code for x in decision.reasons]}
            tx = self.tx("send the attested calldata", whale, r.proxy, decision.attested_calldata, twin="guarded",
                         call="attestedCall(attestation, signatures, withdraw(6 ETH))", legit=True)
            facts = {"direct_error": direct.error, "decision": decision.decision, "target": decision.attestation["target"],
                     "proxy": r.proxy, "status": tx.payload["status"],
                     "error": tx.error, "received_wei": str(tx.delta(whale)), "latency_ms": decision.latency_ms}
            ok = (not direct.ok and direct.error == "AttestationRequired" and decision.attestation["target"] == r.proxy
                  and tx.ok and tx.delta(whale) == net(ATTESTED))
            return ok, (f"Without an attestation the withdrawal {outcome(direct)}. The screener approved and its "
                        f"attestation names the proxy as target; the attested call {outcome(tx)} and paid "
                        f"{eth(tx.delta(whale))}."), facts

        @self.step("4.6", "The invariant module blocks a call that breaks its post-condition", "bob",
                   "The vault's rebate function pays out of the pool without booking it. Behind the retrofit the "
                   "module's solvency check runs after the call and the claim reverts with InvariantViolated.")
        def _():
            r = self.retro
            tx = self.tx("claim the loyalty rebate", bob, r.proxy, r.vault.encode_abi("claimLoyaltyRebate"), twin="guarded",
                         call="claimLoyaltyRebate()")
            invariant = tx.args.get("id")
            facts = {"status": tx.payload["status"], "error": tx.error, "invariant": invariant,
                     "proxy_delta_wei": str(tx.delta(r.proxy))}
            ok = not tx.ok and tx.error == "InvariantViolated" and invariant == "solvency" and tx.delta(r.proxy) == 0
            return ok, f"The claim {outcome(tx)}; {eth(abs(tx.delta(r.proxy)))} left the vault.", facts

        @self.step("4.7", "Uninstalling restores the original, at once", "owner",
                   "Governance points the proxy back at the logic contract in one transaction, with no delay. The "
                   "guard's functions are gone from the proxy, the members' balances are what they were, and the "
                   "rebate defect pays out again: the protection was the firewall, the logic never changed.")
        def _():
            r = self.retro
            balances = r.state(members)["balances_wei"]
            tx = self.report("firewallUninstall(logic)", RF.uninstall(r)["transactionHash"], twin="guarded",
                             call="firewallUninstall(logic)")
            try:
                r.guard.functions.guardVersion().call()
                guard_gone = False
            except Exception:
                guard_gone = True
            claim = self.tx("claim the loyalty rebate", bob, r.proxy, r.vault.encode_abi("claimLoyaltyRebate"), twin="open",
                            call="claimLoyaltyRebate()")
            facts = {"status": tx.payload["status"], "implementation": r.implementation(), "logic": r.logic,
                     "guard_surface_gone": guard_gone, "balances_unchanged": r.state(members)["balances_wei"] == balances,
                     "rebate_status": claim.payload["status"], "rebate_paid_wei": str(claim.delta(bob))}
            ok = (tx.ok and r.implementation() == r.logic and guard_gone and facts["balances_unchanged"]
                  and claim.ok and claim.delta(bob) > 0)
            return ok, (f"The uninstall {outcome(tx)} in one transaction. The proxy points at the logic contract again, "
                        f"the guard's functions are {'gone' if guard_gone else 'STILL THERE'}, and the rebate claim "
                        f"{outcome(claim)} and paid {eth(claim.delta(bob))}."), facts

    # ------------------------------------------------------------------ act 5: a quorum of attesters
    def act5(self) -> None:
        self.act(5)
        from breachzero.firewall.quorum import NodeOffline, QuorumCoordinator, ScreenerNode

        w3, alice, whale = self.w3, self.alice, self.whale
        events.emit("drill.setup", label="Deploying a second demo set whose guards want two of three attesters")
        keys = [Account.create() for _ in range(3)]     # fresh: nobody but its node holds one
        dep = D.deploy_demo(w3, self.url, attesters=[k.address for k in keys], quorum=2)
        for name, address in dep.contracts.items():
            self.names[address.lower()] = f"{name} (2 of 3)"
        vault = D.contract(w3, "GuardedVault", dep.contracts["GuardedVault"])
        nodes = [ScreenerNode.from_deployment(dep, key, name=f"node-{i + 1}") for i, key in enumerate(keys)]
        for node in nodes:
            self.names[node.address.lower()] = f"attester of {node.name}"
        coordinator = QuorumCoordinator.from_deployment(dep, nodes)
        data = vault.encode_abi("withdraw", [ATTESTED])
        statuses = lambda decision: {a["node"]: a["status"] for a in decision.quorum["answers"]}   # noqa: E731

        @self.step("5.1", "One node is down and two signatures are enough", "alice",
                   f"node-3 is switched off. The coordinator collects signatures from the other two for a withdrawal "
                   f"of {eth(ATTESTED)}, and the guard, which wants two of its three attesters, accepts them: the "
                   "withdrawal is mined.")
        def _():
            roles = D.roles_dict(D.guard(w3, vault.address).functions.guardRoles().call())
            nodes[2].enabled = False
            with _quiet("breachzero.firewall.quorum"):
                decision = coordinator.screen(vault.address, alice, data)
            facts = {"on_chain_quorum": int(roles["attesterQuorum"]), "attesters": len(roles["attesters"]),
                     "decision": decision.decision, "nodes": statuses(decision), "used": decision.quorum["used"],
                     "codes": [r.code for r in decision.reasons], "latency_ms": decision.latency_ms}
            if not decision.approved:
                return False, f"The coordinator declined: {', '.join(facts['codes'])}.", facts
            tx = self.tx("send the co-signed calldata", alice, vault.address, decision.attested_calldata, twin="guarded",
                         call="attestedCall(attestation, 2 signatures, withdraw(6 ETH))", legit=True)
            facts.update(status=tx.payload["status"], error=tx.error, received_wei=str(tx.delta(alice)),
                         signatures=(len(decision.signatures) - 2) // 130)
            ok = (facts["on_chain_quorum"] == 2 and facts["attesters"] == 3 and len(decision.quorum["used"]) == 2
                  and facts["nodes"]["node-3"] == "unreachable" and tx.ok and tx.delta(alice) == net(ATTESTED))
            return ok, (f"The guard wants {facts['on_chain_quorum']} of {facts['attesters']}. Nodes: "
                        + ", ".join(f"{n} {s}" for n, s in facts["nodes"].items())
                        + f". The call with {facts['signatures']} signatures {outcome(tx)} and paid "
                        f"{eth(tx.delta(alice))}."), facts

        @self.step("5.2", "Two nodes are down and nothing is signed", "whale",
                   "node-2 is switched off as well. The coordinator declines with quorum_unavailable and points to "
                   "the hold path. The one signature that can still be had is not enough for the contract either: "
                   "sent to the guard it reverts with AttestationBadSignature.")
        def _():
            nodes[1].enabled = False
            with _quiet("breachzero.firewall.quorum"):
                decision = coordinator.screen(vault.address, whale, data)
            codes = [r.code for r in decision.reasons]
            # One node's signature, taken to the chain directly: the quorum is the contract's rule.
            block = w3.eth.get_block("latest")
            att = Attestation.for_call(whale, vault.address, data, 0, nonce=coordinator.nonces.next(vault.address),
                                       deadline=int(block["timestamp"]) + 120, max_block=int(block["number"]) + 20)
            try:
                answer = nodes[0].cosign({"guard": vault.address, "sender": whale, "data": data, "value": "0",
                                          "attestation": att.to_json()})
            except NodeOffline:
                answer = {"decision": "refuse", "signature": None}
            single = None
            if answer.get("signature"):
                single = self.tx("send the call with one signature", whale, vault.address,
                                 "0x" + encode_attested_call(att, answer["signature"], data).hex(), twin="guarded",
                                 call="attestedCall(attestation, 1 signature, withdraw(6 ETH))")
            facts = {"decision": decision.decision, "codes": codes, "route": decision.route, "nodes": statuses(decision),
                     "single_signature": answer.get("decision"), "single_status": single.payload["status"] if single else None,
                     "single_error": single.error if single else None}
            ok = (not decision.approved and "quorum_unavailable" in codes and decision.attested_calldata is None
                  and single is not None and not single.ok and single.error == "AttestationBadSignature")
            return ok, (f"The coordinator's answer: {decision.decision} ({', '.join(codes)}), route: "
                        f"{decision.route or 'none'}. "
                        + (f"The call carrying node-1's signature alone {outcome(single)}." if single
                           else "node-1 did not sign, so nothing could be sent.")), facts

    # ------------------------------------------------------------------ act 6: history replay
    def act6(self) -> None:
        self.act(6)
        from breachzero.firewall import history as H

        w3, vault, alice, bob, whale = self.w3, self.open_vault, self.alice, self.bob, self.whale
        self._history: dict[str, Any] = {}
        wanted: dict[str, str] = {}      # tx hash -> the class the replay should put it in

        def send(label: str, sender: str, to: str, data: str, value: int, result: str, **kw: Any):
            tx = self.tx(label, sender, to, data, value, twin="open", **kw)
            wanted[tx.hash] = result
            return tx

        def same_block_txs(sender: str, amount_in: int, amount_out: int) -> list:
            """A deposit and a withdrawal of one sender, mined together in ONE block. Returns the two hashes."""
            w3.provider.make_request("evm_setAutomine", [False])
            try:
                pair = [w3.eth.send_transaction({"from": sender, "to": vault.address, "data": vault.encode_abi("deposit"),
                                                 "value": amount_in, "gas": 3_000_000}),
                        w3.eth.send_transaction({"from": sender, "to": vault.address, "gas": 3_000_000,
                                                 "data": vault.encode_abi("withdraw", [amount_out])})]
                w3.provider.make_request("evm_mine", [])
            finally:
                w3.provider.make_request("evm_setAutomine", [True])
            return pair

        @self.step("6.1", "Traffic on the unprotected vault", "members and an attacker",
                   "Members deposit and withdraw small amounts and the whale takes out 6 ETH and then 30 ETH. Alice "
                   f"deposits {eth(SMALL_IN)} and withdraws {eth(SMALL_OUT)} in one block, and bob does the same with a "
                   f"deposit of {eth(ROUND_TRIP_IN)}. An attack contract drains the vault by re-entrancy. The open vault "
                   "mines all of it.")
        def _():
            v = vault
            txs = [send("alice deposits 2 ETH", alice, v.address, v.encode_abi("deposit"), 2 * ETH, "passes", call="deposit()"),
                   send("alice withdraws 1 ETH", alice, v.address, v.encode_abi("withdraw", [ETH]), 0, "passes",
                        call="withdraw(1 ETH)"),
                   send("bob withdraws 3 ETH", bob, v.address, v.encode_abi("withdraw", [3 * ETH]), 0, "passes",
                        call="withdraw(3 ETH)"),
                   send("whale withdraws 6 ETH", whale, v.address, v.encode_abi("withdraw", [ATTESTED]), 0,
                        "needs_attestation", call="withdraw(6 ETH)"),
                   send("whale withdraws 30 ETH", whale, v.address, v.encode_abi("withdraw", [HELD]), 0, "needs_hold",
                        call="withdraw(30 ETH)")]
            # Two transactions of one sender in ONE block, twice: the shape the same-block rule exists
            # for, once below the amount at which the rule applies and once at or above it.
            same_block = True
            for name, who, amount_in, amount_out, result in (("alice", alice, SMALL_IN, SMALL_OUT, "passes"),
                                                             ("bob", bob, ROUND_TRIP_IN, ROUND_TRIP_OUT, "blocked")):
                pair = same_block_txs(who, amount_in, amount_out)
                for tx_hash, label, call, cls in zip(
                        pair, (f"{name} deposits {eth(amount_in)}", f"{name} withdraws {eth(amount_out)} in the same block"),
                        ("deposit()", f"withdraw({eth(amount_out)})"), ("passes", result)):
                    tx = self.report(label, tx_hash, twin="open", call=call)
                    wanted[tx.hash] = cls
                    txs.append(tx)
                    if cls == "blocked":
                        self._round_trip = tx.hash       # the withdrawal step 6.2 looks up by name
                same_block &= (w3.eth.get_transaction_receipt(pair[0])["blockNumber"]
                               == w3.eth.get_transaction_receipt(pair[1])["blockNumber"])
            thief = self.deploy("ReentrancyAttacker", self.attacker, v.address, alias="ReentrancyAttacker (open vault)",
                                twin="open")
            txs.append(send(f"the attack contract deposits a {eth(STAKE)} stake", self.attacker, thief.address,
                            thief.encode_abi("prime"), STAKE, "passes", call="prime()"))
            attack = send("attack", self.attacker, thief.address, thief.encode_abi("attack"), 0, "blocked",
                          gas=ATTACK_GAS, call="attack()", watch=[v.address])
            txs.append(attack)
            self._attack = attack.hash
            facts = {"transactions": len(txs), "mined": sum(1 for t in txs if t.ok), "same_block_pair": same_block,
                     "same_block_pairs": 2, "small_pair_in_wei": str(SMALL_IN), "large_pair_in_wei": str(ROUND_TRIP_IN),
                     "vault_after_wei": str(attack.after(v.address)),
                     "taken_by_attack_wei": str(max(0, attack.before(v.address) - attack.after(v.address)))}
            ok = all(t.ok for t in txs) and same_block and int(facts["taken_by_attack_wei"]) > STAKE
            return ok, (f"{facts['mined']} of {facts['transactions']} calls were mined on the open vault. The "
                        f"attack took {eth(facts['taken_by_attack_wei'])} and left {eth(facts['vault_after_wei'])}."), facts

        @self.step("6.2", "The same history against the guarded twin", "history replay",
                   "Every transaction that ever touched the open vault is replayed against a GuardedVault on a "
                   "private fork, in the same blocks and at the same times. The attack is blocked, and so is bob's "
                   f"withdrawal: he added {eth(ROUND_TRIP_IN)} in that block, which is at or above the attestation "
                   "threshold, and an account that did so cannot take assets out in the same block. Alice's pair in "
                   "one block is below that threshold and passes. The 6 ETH withdrawal would have needed an "
                   "attestation and the 30 ETH one a hold, and everything else passes untouched.")
        def _():
            report = H.replay_demo_vault(self.url, vault.address, labels=dict(self.dep.contracts))
            try:
                (self.run_dir / "history-replay.json").write_text(json.dumps(report.to_json(), indent=2) + "\n")
            except OSError:
                pass
            c, rows = report.counts, {r.hash: r for r in report.transactions}
            classes = {h: rows[h].result if h in rows else "missing" for h in wanted}
            wrong = {h: (classes[h], wanted[h]) for h in wanted if classes[h] != wanted[h]}
            seeds = [r for r in report.transactions if r.hash not in wanted]
            # Which rule stopped which transaction, and at what amount the same-block rule applies on the twin.
            threshold = int(report.guard["config"]["attestThreshold"])
            blocked_by = {name: getattr(rows.get(getattr(self, attr, "")), "guard_error", None)
                          for name, attr in (("round_trip", "_round_trip"), ("attack", "_attack"))}
            facts = {"headline": report.headline["text"], "blocked": report.headline["blocked"], "of": report.headline["of"],
                     "rate": report.headline["rate"], "counts": dict(c), "guard_errors": dict(report.guard_errors),
                     "placement": report.twin["placement"], "seed_transactions": len(seeds),
                     "misclassified": len(wrong), "caveats": len(report.caveats), "blocked_by": blocked_by,
                     "round_trip_applies_from_wei": str(threshold), "guard_version": report.guard.get("version")}
            self._history.update(headline=report.headline["text"], counts=dict(c), guard_errors=dict(report.guard_errors))
            ok = (not wrong and all(r.result == "passes" for r in seeds) and c["blocked"] == 2
                  and blocked_by == {"round_trip": "SameBlockRoundTrip", "attack": "GuardReentrancy"}
                  and SMALL_IN < threshold <= ROUND_TRIP_IN
                  and sum(c[k] for k in H.CLASSES) == c["succeeded_originally"] == len(report.transactions)
                  and report.headline["of"] == c["succeeded_originally"])
            return ok, (f"{report.headline['text']} Passes {c['passes']}, needs an attestation {c['needs_attestation']}, "
                        f"needs a hold {c['needs_hold']}, blocked {c['blocked']}: bob's withdrawal by "
                        f"{blocked_by['round_trip'] or 'nothing'} (the rule applies from {eth(threshold)} added in a block) "
                        f"and the attack by {blocked_by['attack'] or 'nothing'}. "
                        + (f"{len(wrong)} transaction(s) were classified differently than expected." if wrong
                           else "Every transaction is in the class the step names.")), facts

    # ------------------------------------------------------------------ act 7: Phylax export
    def act7(self) -> None:
        self.act(7)
        from breachzero.firewall.export_phylax import export_run

        self._phylax: dict[str, Any] = {}

        @self.step("7.1", "The guard spec's invariants as Phylax assertions", "export",
                   f"The guard spec of the {SAMPLE} sample is exported. Every invariant of the spec is accounted for: "
                   "exported as an assertion, listed as not exported with the reason, or listed as not validated "
                   "by the audit. The file is text: it was not compiled against Phylax's library.")
        def _():
            run = self.spec_run()
            out = export_run(run)
            m = out.manifest
            spec = json.loads((run / "guard" / "guard-spec.json").read_text())
            exported = [e["invariant"] for e in m["exported"]]
            not_exported = [{"invariant": n["invariant"], "reason": n["reason"]} for n in m["not_exported"]]
            not_validated = [n["invariant"] for n in m["not_validated"]]
            files = sorted(p.name for p in (run / "guard" / "phylax").iterdir())
            reasons = sorted({n["reason"].split(". ")[0].rstrip(".") for n in not_exported})
            checked = m.get("checked", {})
            facts = {"contract": m["contract"]["name"], "invariants": len(spec["invariants"]), "exported": exported,
                     "not_exported": not_exported, "not_validated": not_validated, "files": files,
                     "compiled_against_credible_std": checked.get("compiled_against_credible_std"),
                     "run_against_phylax": checked.get("run_against_phylax"), "folder": str(run / "guard" / "phylax")}
            self._phylax.update(exported=len(exported), not_exported=len(not_exported), not_validated=len(not_validated),
                                reasons=reasons, files=files)
            ok = (len(exported) >= 1 and len(exported) + len(not_exported) + len(not_validated) == len(spec["invariants"])
                  and out.filename in files and len(files) == 2 and checked.get("compiled_against_credible_std") is False)
            return ok, (f"{len(exported)} invariant(s) exported as assertions ({', '.join(exported)}). "
                        f"{len(not_exported)} validated invariant(s) not exported ({'; '.join(reasons) or 'none'}). "
                        f"{len(not_validated)} not validated by the audit and so not exported"
                        + (f" ({', '.join(not_validated)})" if not_validated else "")
                        + f". Written: {', '.join(files)}. Not compiled against credible-std, not run on Phylax."), facts

    # ------------------------------------------------------------------ summary and run
    def summary(self) -> dict:
        by_act: dict[int, list[StepResult]] = {}
        for s in self.steps:
            by_act.setdefault(s.act, []).append(s)
        expected = {1: 4, 2: 4, 3: 4, 4: 7, 5: 2, 6: 2, 7: 1}
        pieces = []
        for a in ACTS:
            steps = by_act.get(a["act"], [])
            shown = len(steps) == expected[a["act"]] and all(s.ok for s in steps)
            failed = [s.id for s in steps if not s.ok]
            detail = (a["summary"] if shown else
                      "Not shown in this run: " + (f"step(s) {', '.join(failed)} did not behave as described."
                                                   if failed else "its steps did not all run."))
            pieces.append({"id": a["id"], "act": a["act"], "title": a["title"], "layer": a["layer"],
                           "steps": [s.id for s in steps], "shown": shown, "detail": detail})
        return {"wording": WORDING, "pieces": pieces, "mocks": [dict(m) for m in MOCKS],
                "ccip": dict(getattr(self, "_ccip", {})), "audit_record": dict(getattr(self, "_audit", {})),
                "history": dict(getattr(self, "_history", {})), "phylax": dict(getattr(self, "_phylax", {})),
                "limits": list(LIMITS)}

    def run(self) -> ExtrasResult:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        events.emit("drill.setup", label="Starting a local chain and deploying the demo contracts")
        with SandboxChain() as chain:
            self.setup(chain)
            try:
                for act in (self.act1, self.act2, self.act3, self.act4, self.act5, self.act6, self.act7):
                    act()
            except _Stopped:
                self.stopped = True
        summary = self.summary()
        ok = not self.stopped and bool(self.steps) and all(s.ok for s in self.steps) and all(p["shown"] for p in summary["pieces"])
        result = ExtrasResult(ok=ok, steps=self.steps, summary=summary, stopped=self.stopped, info=self.info)
        events.emit("firewall.finished", ok=ok, stopped=self.stopped, steps_total=len(self.steps),
                    steps_passed=sum(1 for s in self.steps if s.ok), summary=summary)
        try:
            (self.run_dir / "result.json").write_text(json.dumps(result.to_json(), indent=2, default=str) + "\n")
        except OSError:
            pass   # the result is returned and was emitted; a copy on disk is a convenience
        return result


def run_extras(run_dir: Path, *, pace_s: float = 0.0, stop: threading.Event | None = None,
               on_ready: Callable[[dict], None] | None = None) -> ExtrasResult:
    """Play every later-phase piece once on a fresh sandbox chain and return what happened.

    `pace_s` pauses after each step for an audience, `stop` ends the run between two steps (the
    result then says `stopped`), `on_ready` gets the `firewall.started` payload. The run's files go
    to `run_dir`: `result.json`, the screener's `decisions.jsonl`, `history-replay.json` and
    `audit-run/` with the generated guard spec and the Phylax export. Raises when the sandbox
    itself cannot be set up (no Anvil, contracts not built).
    """
    return _Extras(Path(run_dir), pace_s, stop or threading.Event(), on_ready).run()


# ------------------------------------------------------------------ terminal rendering
def console_sink(console: Any, verbose: bool = False) -> Callable[[str, dict], None]:
    """An event sink that prints the run as it happens (`breachzero firewall extras`).

    Steps, transactions, the clock and the services' own events are printed by the drill's sink,
    which this run's events were made to fit; the opening and the closing summary are its own.
    """
    from rich.markup import escape
    from rich.table import Table

    from breachzero.firewall.drill import console_sink as drill_sink

    base = drill_sink(console, verbose=verbose)

    def on_event(kind: str, d: dict) -> None:
        if kind == "firewall.started":
            t = Table("contract", "what", "twin", "address", title=f"Sandbox chain {d['chain_id']} (local Anvil)")
            for c in d["contracts"]:
                t.add_row(c["name"], c["kind"], c["twin"] or "", c["address"])
            console.print(t)
        elif kind == "firewall.cre":
            delivery = d["delivery"]
            mark = "[green]delivered[/]" if delivery["delivered"] else f"[yellow]rejected[/] {escape(delivery['rejected_text'] or '')}"
            console.print(f"     [dim]report (MOCK forwarder)[/]  {delivery['action'] or 'report'} hold "
                          f"{delivery['hold_id']} [dim]->[/] {mark}", highlight=False)
        elif kind == "firewall.finished":
            _print_summary(console, d)
        else:
            base(kind, d)

    return on_event


def _print_summary(console: Any, d: dict) -> None:
    from rich.table import Column, Table

    s = d["summary"]
    console.print()
    console.rule("Summary")
    t = Table("piece", "layer", "steps", "shown", Column("what it is", overflow="fold"), title="Later-phase pieces in this run")
    for p in s["pieces"]:
        t.add_row(p["title"], str(p["layer"]), ", ".join(p["steps"]) or "-",
                  "[green]yes[/]" if p["shown"] else "[red]no[/]", p["detail"])
    console.print(t)
    if s["history"].get("headline"):
        console.print(f"History replay: {s['history']['headline']}", highlight=False)
    if s["phylax"]:
        console.print(f"Phylax export: {s['phylax']['exported']} exported, {s['phylax']['not_exported']} not exported, "
                      f"{s['phylax']['not_validated']} not validated.", highlight=False)
    m = Table("mock or test helper", "where", Column("what that means", overflow="fold"),
              title="What in this run was a mock or a test helper")
    for item in s["mocks"]:
        m.add_row(item["what"], item["where"], item["note"])
    console.print(m)
    console.print("[dim]What this run does not show:[/]")
    for item in s["limits"]:
        console.print(f"[dim]  - {item}[/]", highlight=False)
    verdict = "[green]every step behaved as described[/]" if d["ok"] else \
        ("[yellow]stopped early[/]" if d["stopped"] else "[red]some steps did not behave as described[/]")
    console.print(f"\n{d['steps_passed']} of {d['steps_total']} steps passed: {verdict}.", highlight=False)
    console.print(s["wording"], highlight=False)
