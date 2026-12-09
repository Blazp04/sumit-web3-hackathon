"""Scripted stand-in for the model: a playbook of agent actions written in advance.

Used for demos and for the web app when no Anthropic credentials are configured. Only the
agent's decisions are scripted. Everything the harness does with them is real: files go
through the sandbox policy, the project is rebuilt, contracts are deployed to a local
Anvil node, Slither/Mythril/Foundry/Echidna/Medusa run, and every claimed finding is
verified by re-running its regression test.

Runs driven by a playbook are labelled as such in events and in the report.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Callable

from anthropic.types.beta import BetaMessage

from breachzero.sandbox.workspace import ROOT

LABEL = "scripted playbook"

Block = tuple  # ("say", text) | ("call", tool_name, input_dict)


@dataclass
class Ctx:
    """What a playbook step can look at: the task text of this agent pass and the last tool results."""
    task: str
    results: list[dict] = field(default_factory=list)

    def deployed(self, name: str) -> str | None:
        m = re.search(r'"%s":\s*"(0x[0-9a-fA-F]{40})"' % re.escape(name), self.task)
        return m.group(1) if m else None

    def tool_findings(self) -> list[dict]:
        out = []
        for line in self.task.splitlines():
            line = line.strip()
            if line.startswith('{"id": "') and '"tool"' in line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out


Step = Callable[[Ctx], list[Block]]


def say(text: str) -> Block:
    return ("say", text)


def call(name: str, **inp) -> Block:
    return ("call", name, inp)


def step(*blocks: Block) -> Step:
    return lambda ctx: list(blocks)


@dataclass
class Playbook:
    name: str
    auditor: list[list[Step]]      # one list of steps per audit pass (iteration 0, 1, ...)
    remediator: list[list[Step]]   # one list of steps per remediation round


class ScriptedClient:
    """LLMClient that replays a Playbook. `pace_s` adds a short pause per turn so a viewer can follow."""

    def __init__(self, playbook: Playbook, pace_s: float = 0.0):
        self.playbook = playbook
        self.pace_s = pace_s
        self.passes = {"auditor": -1, "remediator": -1}
        self.queue: dict[str, list[Step]] = {"auditor": [], "remediator": []}
        self.n = 0

    def create(self, **params):
        agent = "remediator" if "remediation agent" in params["system"][0]["text"] else "auditor"
        messages = params["messages"]
        if len(messages) == 1:  # a new agent pass starts with just the task
            self.passes[agent] += 1
            passes = getattr(self.playbook, agent)
            self.queue[agent] = list(passes[self.passes[agent]]) if self.passes[agent] < len(passes) else []
        task = messages[0]["content"] if isinstance(messages[0]["content"], str) else ""
        last = messages[-1].get("content")
        ctx = Ctx(task=task, results=last if isinstance(last, list) else [])

        blocks: list[Block] = []
        while self.queue[agent] and not any(b[0] == "call" for b in blocks):
            blocks += self.queue[agent].pop(0)(ctx)
        if not any(b[0] == "call" for b in blocks):
            blocks.append(self._out_of_script(agent))

        if self.pace_s:
            time.sleep(self.pace_s)
        content = []
        for b in blocks:
            if b[0] == "say":
                content.append({"type": "text", "text": b[1]})
            else:
                self.n += 1
                content.append({"type": "tool_use", "id": f"toolu_script_{self.n:04d}", "name": b[1], "input": b[2]})
        return BetaMessage.model_validate({
            "id": f"msg_script_{self.n:04d}", "type": "message", "role": "assistant", "model": params["model"],
            "content": content, "stop_reason": "tool_use", "stop_sequence": None,
            "usage": {"input_tokens": 0, "output_tokens": 0},
        })

    @staticmethod
    def _out_of_script(agent: str) -> Block:
        if agent == "auditor":
            return call("finish_audit", summary="The playbook has no further steps for this version.",
                        coverage_notes="No additional review was performed in this pass.",
                        residual_risks=["This version was not re-audited: the scripted playbook ended."])
        return call("finish_remediation", summary="The playbook has no further fixes to apply.", changes=[])


# --------------------------------------------------------------------------------------
# CommunityVault playbook
# --------------------------------------------------------------------------------------

ATTACKER = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"  # Anvil dev account #2 (sandbox only)
_PB = ROOT / "examples" / "playbooks" / "community_vault"

_REENTRANT_V0 = ("true_positive", "F-003",
                 "Reproduced by test_withdrawCannotBeReentered: withdraw() accepts a nested call before "
                 "balances are updated.")
_TRIAGE_V0 = {
    "reentrancy-eth": _REENTRANT_V0,
    "State access after external call": _REENTRANT_V0,
    "External Call To User-Supplied Address": _REENTRANT_V0,
    "tx-origin": ("true_positive", "F-002",
                  "Reproduced by test_ownerCallingThirdPartyKeepsOwnership: tx.origin lets a contract the "
                  "owner calls move ownership."),
    "Dependence on tx.origin": ("true_positive", "F-002", "Same root cause as the Slither tx-origin result."),
}
_GUARDED_V1 = ("false_positive", None,
               "On v1 the only writes after the external calls are the release of the reentrancy guard and "
               "the pendingFees accrual. Balances are final before the calls and withdraw(), claimFees() and "
               "sweepExcess() are nonReentrant: test_withdrawCannotBeReentered and "
               "test_feeRecipientCannotReenterDuringPayout show a nested call is rejected.")
_TRIAGE_V1 = {
    "State access after external call": _GUARDED_V1,
    "External Call To User-Supplied Address": _GUARDED_V1,
    "reentrancy-eth": _GUARDED_V1,
}


def _triage(rules: dict) -> Step:
    """Triage the High/Medium tool results this playbook has an answer for. Anything else stays open."""
    def run(ctx: Ctx) -> list[Block]:
        out = []
        for tf in ctx.tool_findings():
            rule = rules.get(tf.get("check", ""))
            if rule and tf.get("impact") in ("High", "Medium"):
                out.append(call("triage_tool_finding", tool_finding_id=tf["id"], verdict=rule[0],
                                finding_id=rule[1], justification=rule[2]))
        return out
    return run


def _vault_call(ctx: Ctx, *args: str, role: str = "observer") -> list[Block]:
    addr = ctx.deployed("CommunityVault")
    return [call("sandbox_cast", args=[args[0], addr, *args[1:]], role=role)] if addr else []


def _proposal_outcome(ctx: Ctx) -> list[Block]:
    """What the scripted auditor says about its last guard-rule proposal. Read from the harness's answer,
    so the narration cannot claim a result the harness did not give."""
    text = " ".join(str(r.get("content", "")) for r in ctx.results if isinstance(r, dict))
    if '"status": "rejected"' in text:
        why = (" The owner's sweepExcess legitimately takes out ETH the owner never deposited, so the rule is too "
               "strict for this vault." if "test_sweepOnlyTakesExcess" in text else "")
        return [say("The harness rejected that rule: an intended-behaviour test fails with it compiled in." + why
                    + " It stays out of the guard; the guard's own reentrancy lock covers the nested call.")]
    if '"status": "candidate"' in text:
        return [say("Accepted as a candidate. It is validated again when the guard is generated.")]
    return []


def community_vault() -> Playbook:
    sec = lambda n: (_PB / "security" / n).read_text()
    audit_v0: list[Step] = [
        step(say("Reading the vault and its intended-behaviour tests before touching anything."),
             call("list_workspace"), call("read_file", path="src/CommunityVault.sol")),
        step(call("read_file", path="test/functional/CommunityVault.functional.t.sol")),
        step(say("setFeeRecipient has no modifier. Checking on the sandbox deployment whether an "
                 "account with no role can really call it.")),
        lambda c: _vault_call(c, "call", "feeRecipient()(address)"),
        lambda c: _vault_call(c, "send", "setFeeRecipient(address)", ATTACKER, role="attacker"),
        lambda c: _vault_call(c, "call", "feeRecipient()(address)"),
        step(say("It went through: the fee recipient is now the attacker account. Writing the safe "
                 "behaviour down as a regression test."),
             call("write_test", path="test/security/F001_FeeRecipientAccess.t.sol",
                  content=sec("F001_FeeRecipientAccess.t.sol"))),
        step(call("record_finding", title="Anyone can redirect protocol fees", severity="high",
                  category="access-control", affected=["CommunityVault.setFeeRecipient"],
                  description="setFeeRecipient has no authorization check, so any account can choose "
                              "where withdrawal fees are sent.",
                  impact="Every later withdrawal pays its fee (0.5% now, up to 10% if the owner raises it) "
                         "to an attacker-chosen address. Together with F-004 the same call can block "
                         "every withdrawal.",
                  exploit_scenario="1. Attacker calls setFeeRecipient(attacker).\n"
                                   "2. Each withdraw() now sends its fee to the attacker.",
                  recommendation="Restrict setFeeRecipient to the owner and reject the zero address.",
                  regression_test_path="test/security/F001_FeeRecipientAccess.t.sol",
                  regression_test_name="test_outsiderCannotRedirectFees",
                  source_tools=["manual", "sandbox transaction"])),
        step(say("The same property can be enforced on-chain by the guard BreachZero generates from this "
                 "audit. Proposing one more rule for it: fees must never be pointed at the zero address."),
             call("propose_guard_rule", id="fee-recipient-set",
                  description="The fee recipient is never the zero address, so fees are never burned.",
                  condition="feeRecipient != address(0)", captures=[], finding_id="F-001")),
        _proposal_outcome,
        step(say("transferOwnership checks tx.origin instead of msg.sender. Slither flagged it too. "
                 "Testing whether a contract the owner merely calls can take the vault."),
             call("write_test", path="test/security/F002_TxOriginOwnership.t.sol",
                  content=sec("F002_TxOriginOwnership.t.sol"))),
        step(call("record_finding", title="Ownership can be taken through tx.origin", severity="high",
                  category="access-control", affected=["CommunityVault.transferOwnership"],
                  description="transferOwnership authorizes with tx.origin == owner. Any contract the "
                              "owner calls runs with the owner's tx.origin and can transfer ownership.",
                  impact="A new owner can pause the vault (there is no unpause, so deposits and "
                         "withdrawals stop for good), raise the fee to 10% and sweep excess ETH. It needs "
                         "the owner to send one transaction to an attacker-controlled contract.",
                  exploit_scenario="1. Attacker deploys a contract whose claim() calls "
                                   "vault.transferOwnership(attacker).\n"
                                   "2. The owner is lured into calling claim().\n"
                                   "3. tx.origin is the owner, so the check passes and the attacker owns the vault.",
                  recommendation="Authorize with msg.sender (the existing onlyOwner modifier).",
                  regression_test_path="test/security/F002_TxOriginOwnership.t.sol",
                  regression_test_name="test_ownerCallingThirdPartyKeepsOwnership",
                  source_tools=["slither:tx-origin", "mythril:SWC-115", "manual"])),
        step(say("withdraw() pays out before it updates balances. Checking what a receiving contract "
                 "can do inside that window."),
             call("write_test", path="test/security/F003_WithdrawReentrancy.t.sol",
                  content=sec("F003_WithdrawReentrancy.t.sol"))),
        step(call("record_finding", title="withdraw() can be re-entered before balances are updated",
                  severity="medium", category="reentrancy", affected=["CommunityVault.withdraw"],
                  description="withdraw() sends ETH to the caller and to the fee recipient before it "
                              "reduces balances and totalDeposits. A receiving contract can call back "
                              "into the vault while its recorded balance is still the old value.",
                  impact="A nested withdrawal is accepted against a balance that is already being paid "
                         "out. Checked arithmetic reverts the outer call when the total exceeds the "
                         "deposit, so no direct theft was demonstrated. Balances and totalDeposits are "
                         "stale for the whole callback, and the fee recipient gets the same window.",
                  exploit_scenario="1. A contract deposits 2 ETH and calls withdraw(1 ETH).\n"
                                   "2. In receive() it calls withdraw(1 ETH) again.\n"
                                   "3. The nested call passes the balance check and pays out.",
                  recommendation="Update balances before the external calls and add a reentrancy guard.",
                  regression_test_path="test/security/F003_WithdrawReentrancy.t.sol",
                  regression_test_name="test_withdrawCannotBeReentered",
                  source_tools=["slither:reentrancy-eth", "manual"])),
        step(say("A candidate guard rule for the stale-balance window: one call should not take out more "
                 "than the caller had on deposit. Letting the harness check it against the intended behaviour."),
             call("propose_guard_rule", id="caller-balance-bound",
                  description="One call takes out no more ETH than the caller had on deposit before it.",
                  condition="address(this).balance + callerDeposit >= vaultBefore",
                  captures=[{"name": "callerDeposit", "expression": "balances[msg.sender]", "type": "uint256"},
                            {"name": "vaultBefore", "expression": "address(this).balance", "type": "uint256"}],
                  finding_id="F-003")),
        _proposal_outcome,
        step(say("The fee transfer is required to succeed. If the recipient rejects ETH, does the "
                 "member still get their money?"),
             call("write_test", path="test/security/F004_FeeRecipientDoS.t.sol",
                  content=sec("F004_FeeRecipientDoS.t.sol"))),
        step(call("record_finding", title="A fee recipient that rejects ETH blocks all withdrawals",
                  severity="high", category="denial-of-service", affected=["CommunityVault.withdraw"],
                  description="withdraw() requires the fee transfer to succeed. If the fee recipient "
                              "reverts when it receives ETH, every withdrawal with a non-zero fee reverts.",
                  impact="Members cannot withdraw their deposits. Because of F-001 any account can set "
                         "such a recipient, and can set it again after the owner repairs it.",
                  exploit_scenario="1. Attacker deploys a contract that reverts in receive().\n"
                                   "2. Attacker calls setFeeRecipient(thatContract).\n"
                                   "3. Every withdraw() reverts with 'fee transfer failed'.",
                  recommendation="Do not let the fee transfer block the withdrawal: on failure, keep the "
                                 "fee in the vault and let the recipient claim it later.",
                  regression_test_path="test/security/F004_FeeRecipientDoS.t.sol",
                  regression_test_name="test_rejectingFeeRecipientCannotBlockWithdrawals",
                  source_tools=["manual"])),
        step(say("Adding a property harness so the fuzzers keep checking fee control, ownership and "
                 "solvency on every version."),
             call("write_test", path="test/fuzz/VaultProps.sol", content=(_PB / "fuzz" / "VaultProps.sol").read_text())),
        _triage(_TRIAGE_V0),
        step(call("finish_audit",
                  summary="Four issues confirmed with regression tests: unprotected fee recipient, "
                          "tx.origin ownership, re-entrant withdraw and a fee transfer that can block "
                          "withdrawals.",
                  coverage_notes="All external functions read. setFeeRecipient exercised on the sandbox "
                                 "deployment. Access control, reentrancy, external calls and fee accounting "
                                 "covered by regression tests; fee control, ownership and solvency by a "
                                 "property harness.",
                  residual_risks=[])),
    ]
    audit_v1: list[Step] = [
        step(say("v1 is deployed to a fresh sandbox. First: do the four original tests pass now?"),
             call("run_forge_tests", match_path="test/security/*")),
        step(say("Repeating the original sandbox transaction against v1.")),
        lambda c: _vault_call(c, "send", "setFeeRecipient(address)", ATTACKER, role="attacker"),
        lambda c: _vault_call(c, "call", "feeRecipient()(address)"),
        step(say("Rejected. Now variants: the fee recipient calling back during its payout, a direct "
                 "ownership grab, an outsider triggering the new fee claim, and solvency after a "
                 "blocked fee."),
             call("write_test", path="test/security/R1_FixProbes.t.sol", content=sec("R1_FixProbes.t.sol"))),
        step(call("run_forge_tests", match_path="test/security/R1_FixProbes.t.sol")),
        _triage(_TRIAGE_V1),
        step(call("finish_audit",
                  summary="All four fixes hold on v1 and four further probes found no bypass. No new "
                          "findings.",
                  coverage_notes="Original regression tests re-run on v1. New probes: reentrancy through "
                                 "the fee recipient, direct ownership transfer by an outsider, access to "
                                 "claimFees, solvency with undelivered fees.",
                  residual_risks=[
                      "A single owner key still controls fees, pausing and ownership; there is no "
                      "timelock or two-step transfer.",
                      "pause() has no unpause(), so pausing stops deposits and withdrawals permanently.",
                      "Fees that cannot be delivered stay in the vault until claimFees() is called.",
                  ])),
    ]
    fix_v0: list[Step] = [
        step(say("Four findings in one file. Planning the smallest change for each."),
             call("read_file", path="src/CommunityVault.sol")),
        step(say("Owner-only setters, msg.sender instead of tx.origin, state updates before the "
                 "transfers plus a reentrancy guard, and a fee transfer that can no longer block a "
                 "withdrawal."),
             call("write_source", path="src/CommunityVault.sol",
                  content=(_PB / "fixed" / "CommunityVault.sol").read_text())),
        step(call("run_forge_tests")),
        step(call("finish_remediation",
                  summary="Restricted setFeeRecipient and transferOwnership to the owner, reordered "
                          "withdraw() to update state first with a reentrancy guard, and made the fee "
                          "transfer non-blocking.",
                  changes=[
                      {"finding_id": "F-001", "change": "setFeeRecipient is onlyOwner and rejects the zero address.",
                       "rationale": "Only the owner may decide where fees go."},
                      {"finding_id": "F-002", "change": "transferOwnership uses onlyOwner (msg.sender).",
                       "rationale": "tx.origin can be borrowed by any contract the owner calls."},
                      {"finding_id": "F-003", "change": "withdraw() updates balances before paying and is nonReentrant.",
                       "rationale": "Checks-effects-interactions removes the stale-balance window."},
                      {"finding_id": "F-004", "change": "A failed fee transfer is recorded in pendingFees instead of reverting.",
                       "rationale": "A recipient must not be able to block members' withdrawals."},
                  ],
                  notes="Interface additions: pendingFees() and claimFees(). The fee transfer forwards "
                        "50,000 gas. sweepExcess no longer counts undelivered fees as excess.")),
    ]
    return Playbook(name="CommunityVault", auditor=[audit_v0, audit_v1], remediator=[fix_v0])


PLAYBOOKS: dict[str, Callable[[], Playbook]] = {"CommunityVault.sol": community_vault}
