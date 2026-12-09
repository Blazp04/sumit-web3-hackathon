"""Playbook for the scripted provider: the agent's decisions for the DemoCommunityVault fixture.

Selected with `AI_PROVIDER=scripted`. It lets the whole workflow run on a machine with no model
credentials, and it is what the test suite drives. Only the "model" side is canned: every tool
call it makes goes through the real registry, the scenarios it plans are encoded and executed by
`bzprove`, and the patches it proposes are compiled and tested by `forge`.

For a finding it does not recognise, the playbook says so and the finding goes to human review.
It never pretends to have analysed something.
"""

from __future__ import annotations

import json
import re

from breachzero.llm.scripted import Playbook
from breachzero.llm.types import CompletionRequest, LLMResponse, ToolCall

VAULT = "src/DemoCommunityVault.sol"
ETHER = str(10 ** 18)

KNOWN = {
    "claimLoyaltyRebate": {
        "analysis": {
            "title": "Loyalty rebate drains the shared pool",
            "description": "claimLoyaltyRebate() sends 1% of the caller's deposit out of the vault but does not "
                           "reduce the caller's balance or totalDeposits, and does not record the claim.",
            "root_cause": "The rebate is paid from the pooled ETH without being booked against any liability, and "
                          "nothing limits repeated claims.",
            "affected_contracts": ["DemoCommunityVault"], "affected_functions": ["claimLoyaltyRebate"],
            "evidence": ["After deposit() and claimLoyaltyRebate() the vault holds less ETH than totalDeposits."],
            "recommended_invariant_id": 0, "proof_eligible": True, "confidence": 0.95,
            "reasoning_summary": "inv_solvent compares the vault's balance with totalDeposits. A rebate lowers the "
                                 "balance and leaves totalDeposits unchanged, so one claim makes it false.",
        },
        "mapping": {"eligibility": "registered_invariant", "invariant_id": 0,
                    "justification": "inv_solvent requires balance >= totalDeposits; an unbooked rebate breaks it "
                                     "with two ordinary calls from any depositor."},
        "plan": {"invariant_id": 0, "rationale": "Become a member with a deposit, then claim the rebate: the pool "
                                                 "pays out ETH that is still owed to members.",
                 "steps": [{"contract": "target", "function": "deposit()", "args": [], "value_wei": ETHER},
                           {"contract": "target", "function": "claimLoyaltyRebate()", "args": [], "value_wei": "0"}]},
        "patch": [("        emit RebateClaimed(msg.sender, rebate);\n        _send(msg.sender, rebate);",
                   "        // The rebate leaves the pool, so it is booked against what the pool owes the caller.\n"
                   "        balanceOf[msg.sender] -= rebate;\n        totalDeposits -= rebate;\n"
                   "        emit RebateClaimed(msg.sender, rebate);\n        _send(msg.sender, rebate);")],
        "proposal": {
            "summary": "Book the loyalty rebate against the caller's deposit and the total liabilities before paying it.",
            "root_cause": "claimLoyaltyRebate() paid out pooled ETH without reducing balanceOf or totalDeposits.",
            "affected_functions": ["claimLoyaltyRebate"],
            "notes": "This keeps the vault solvent but changes what the rebate is: it becomes a fee-free partial "
                     "withdrawal of the caller's own deposit. A rebate that adds value needs a separately funded "
                     "reserve; that is a product decision for the maintainers.",
        },
        "test": ("test/security/RebateSolvency.t.sol", "test_rebateKeepsVaultSolvent",
                 "A member deposits and claims the rebate; the vault must still hold what it owes.",
                 "        vm.startPrank(member);\n        vault.deposit{value: 1 ether}();\n"
                 "        try vault.claimLoyaltyRebate() {} catch {}\n        vm.stopPrank();\n"
                 "        assertTrue(setup.inv_solvent(), \"vault must hold at least what it owes members\");"),
    },
    "setFeeRecipient": {
        "analysis": {
            "title": "Anyone can redirect withdrawal fees",
            "description": "setFeeRecipient() has no access control, so any account can make itself the recipient "
                           "of every future withdrawal fee.",
            "root_cause": "The onlyOwner modifier is missing on setFeeRecipient().",
            "affected_contracts": ["DemoCommunityVault"], "affected_functions": ["setFeeRecipient"],
            "evidence": ["setFee() is restricted to the owner; setFeeRecipient() is not."],
            "recommended_invariant_id": 1, "proof_eligible": True, "confidence": 0.97,
            "reasoning_summary": "inv_feeRecipientUnchanged requires the recipient to stay the launch treasury. "
                                 "One unprivileged call changes it.",
        },
        "mapping": {"eligibility": "registered_invariant", "invariant_id": 1,
                    "justification": "inv_feeRecipientUnchanged is exactly the property a single call from any "
                                     "account breaks."},
        "plan": {"invariant_id": 1, "rationale": "Call the unprotected setter from an outside account.",
                 "steps": [{"contract": "target", "function": "setFeeRecipient(address)", "args": ["$ACTOR"],
                            "value_wei": "0"}]},
        "patch": [("function setFeeRecipient(address next) external {",
                   "function setFeeRecipient(address next) external onlyOwner {")],
        "proposal": {
            "summary": "Restrict setFeeRecipient() to the owner.",
            "root_cause": "setFeeRecipient() was callable by any account.",
            "affected_functions": ["setFeeRecipient"],
            "notes": "Uses the existing onlyOwner modifier. No interface change.",
        },
        "test": ("test/security/FeeRecipientAccess.t.sol", "test_outsiderCannotChangeFeeRecipient",
                 "An outside account tries to change the fee recipient; it must stay the launch treasury.",
                 "        vm.prank(member);\n        try vault.setFeeRecipient(member) {} catch {}\n"
                 "        assertTrue(setup.inv_feeRecipientUnchanged(), \"fee recipient must stay the launch treasury\");"),
    },
    "setFee": {
        "analysis": {
            "title": "Fee changes take effect immediately",
            "description": "The owner can raise the withdrawal fee to the 10% cap in one transaction, with no "
                           "delay for members to react.",
            "root_cause": "setFee() applies the new fee at once; there is no timelock or announcement period.",
            "affected_contracts": ["DemoCommunityVault"], "affected_functions": ["setFee"],
            "evidence": ["setFee() writes feeBps directly."],
            "recommended_invariant_id": None, "proof_eligible": False, "confidence": 0.8,
            "reasoning_summary": "This is a trust assumption about the owner, not a state property an outside "
                                 "account can violate. inv_feeWithinBounds still holds after any setFee() call.",
        },
        "mapping": {"eligibility": "not_representable", "invariant_id": None,
                    "justification": "A missing delay is a design and trust question. No registered invariant can "
                                     "become false because of it, and an outside account cannot trigger it."},
    },
}
_TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {{Test}} from "forge-std/Test.sol";
import {{DemoCommunityVault}} from "../../src/DemoCommunityVault.sol";
import {{DemoVaultSetup}} from "../../src/DemoVaultSetup.sol";

/// Security regression test written for a BreachZero finding. It asserts the safe behaviour:
/// it fails while the issue exists and passes once it is fixed.
contract {contract} is Test {{
    DemoVaultSetup internal setup;
    DemoCommunityVault internal vault;
    address internal member = address(0xA11CE);

    function setUp() public {{
        setup = new DemoVaultSetup{{value: 10 ether}}();
        vault = DemoCommunityVault(setup.target());
        vm.deal(member, 2 ether);
    }}

    function {name}() public {{
{body}
    }}
}}
"""


def _call(n: int, name: str, args: dict | None = None) -> ToolCall:
    return ToolCall(id=f"scripted_{n}", name=name, arguments=args or {})


def _source() -> str:
    from breachzero.aiagent.sources import load_snapshot

    return load_snapshot("fixture:demo-vault").files[VAULT]


def _proposal(k: dict) -> dict:
    src = _source()
    for old, new in k["patch"]:
        if old not in src:
            raise ValueError("the fixture source no longer matches the scripted patch")
        src = src.replace(old, new, 1)
    return {**k["proposal"], "files": [{"path": VAULT, "content": src}]}


def _test(k: dict) -> dict:
    path, name, description, body = k["test"]
    contract = path.rsplit("/", 1)[1].split(".")[0] + "Test"
    return {"path": path, "test_name": name, "description": description,
            "content": _TEST.format(contract=contract, name=name, body=body)}


def demo_playbook() -> Playbook:
    def play(req: CompletionRequest) -> LLMResponse:
        system = next((m.content for m in req.messages if m.role == "system"), "")
        stage = (re.match(r"Stage: (\w+)", system) or [None, ""])[1]
        text = "\n".join(m.content for m in req.messages if m.role == "user")
        # The finding is identified by its affected function, whether it arrived in the task brief
        # or as the JSON result of get_audit_finding.
        seen = "\n".join(m.content for m in req.messages if m.role in ("user", "tool"))
        affected = " ".join(re.findall(r'Affected: ([^\n]*)|"affected":\s*\[([^\]]*)\]', seen)[0]) \
            if re.search(r'Affected: |"affected":', seen) else ""
        fn = next((name for name in ("claimLoyaltyRebate", "setFeeRecipient", "setFee")
                   if re.search(rf"\.{name}\b", affected)), None)
        k = KNOWN.get(fn or "")
        turn = sum(m.role == "assistant" for m in req.messages)
        schema = (req.response_format or {}).get("name")
        if not schema and (req.response_format is not None or "must validate against this JSON Schema" in text):
            # JSON-object and prompt modes carry no schema name: the stage says which value is wanted.
            schema = {"finding_analysis": "FindingAnalysis", "invariant_mapping": "InvariantMapping",
                      "scenario_preparation": "ScenarioPlan",
                      "remediation": "RegressionTest" if "Give the regression test" in text else "RemediationProposal",
                      }.get(stage)

        def calls(*items) -> LLMResponse:
            return LLMResponse(tool_calls=[_call(turn * 10 + i, *it) for i, it in enumerate(items)],
                               finish_reason="tool_calls")

        def say(obj) -> LLMResponse:
            return LLMResponse(text=obj if isinstance(obj, str) else json.dumps(obj))

        unknown_analysis = {
            "title": "Not analysed", "description": "The scripted playbook only knows the demonstration fixture.",
            "root_cause": "unknown", "affected_contracts": [], "affected_functions": [], "evidence": [],
            "recommended_invariant_id": None, "proof_eligible": False, "confidence": 0.0,
            "reasoning_summary": "No model analysed this finding. Configure an LLM provider or review it manually."}

        if schema == "FindingAnalysis":
            return say(k["analysis"] if k else unknown_analysis)
        if schema == "InvariantMapping":
            return say(k["mapping"] if k else {"eligibility": "human_review", "invariant_id": None,
                                               "justification": "Not analysed by a model."})
        if schema == "ScenarioPlan":
            return say(k["plan"] if k and "plan" in k else {"invariant_id": 0, "steps": [], "rationale": ""})
        if schema == "RemediationProposal" and k and "patch" in k:
            return say(_proposal(k))
        if schema == "RegressionTest" and k and "test" in k:
            return say(_test(k))

        if stage == "finding_analysis":
            if turn == 0:
                return calls(("get_audit_finding",), ("get_repository_context",), ("get_registered_invariants",))
            if turn == 1:
                return calls(("analyze_finding", k["analysis"] if k else unknown_analysis))
            return say("Analysis submitted.")
        if stage == "scenario_preparation" and k and "plan" in k:
            steps = [("get_registered_invariants",), ("prepare_verification_scenario", k["plan"]),
                     ("validate_scenario",), ("execute_verification",)]
            return calls(steps[turn]) if turn < len(steps) else say("The scenario takes the invariant from true to false.")
        if stage == "remediation":
            if not k or "patch" not in k:
                return say("A change here is a design decision for the maintainers (for example a timelock). "
                           "I am not proposing a patch.")
            steps = [("get_contract_source", {"file": VAULT}), ("generate_remediation", _proposal(k)),
                     ("generate_regression_test", _test(k)), ("run_regression_test",)]
            return calls(steps[turn]) if turn < len(steps) else say("The fix and its regression test are in place.")
        if stage == "report":
            facts = json.loads(text[text.index("{"):]) if "{" in text else {}
            v, f = facts.get("verification", {}), facts.get("finding", {})
            how = ("The scenario was executed in the isolated environment; the proof artifact is a demonstration "
                   "(a mock, not a cryptographic proof)." if v.get("demonstration")
                   else f"Verification result: {v.get('label', 'not verified')}.")
            return say(f"{f.get('title', 'This finding')} affects {', '.join(f.get('affected') or [])}. "
                       f"{facts.get('root_cause', '')} {how} Remediation: {str(facts.get('fix_label', '')).lower()}. "
                       f"{facts.get('fix_summary', '')}".replace("  ", " ").strip())
        return say("Nothing further to do for this stage.")

    return play
