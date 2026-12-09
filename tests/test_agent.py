"""The finding agent's guarantees, exercised with stand-in models:

* what a hosted model is and is not sent (data minimisation, consent, the witness),
* what a model can and cannot do through the tool registry,
* that statuses come from tools, not from what a model says,
* the explicit fallback for providers without tool calling,
* resuming an interrupted run.

Everything except the model is real: `bzprove` executes the scenarios and `forge` builds the fixes.
"""

import json

import pytest

from breachzero.aiagent.models import AgentState, FindingInput, PrivateBundle
from breachzero.aiagent.policy import DataPolicy, scrub
from breachzero.aiagent.report import summary_is_honest
from breachzero.aiagent.scripted import demo_playbook
from breachzero.aiagent.sources import FIXTURES, WorkingCopy, load_snapshot
from breachzero.aiagent.tools import Binding, RunContext, default_registry
from breachzero.aiagent.workflow import FindingAgent
from breachzero.llm import AuthenticationError, Capabilities, LLMResponse, ToolCall, UsageLedger
from breachzero.llm.scripted import ScriptedProvider
from breachzero.marketplace import pact as PA
from breachzero.marketplace.models import FindingTrack, FixStatus, ZkStatus
from breachzero.marketplace.zkprove import ZkProver, ZkService
from breachzero.sandbox.workspace import ROOT
from breachzero.tools.base import which

OUT = ROOT / "contracts" / "out"
pytestmark = pytest.mark.skipif(
    not ZkProver().available or which("forge") is None or not (OUT / "DemoVaultSetup.sol" / "DemoVaultSetup.json").exists(),
    reason="needs bzprove, forge and contracts/out")

FINDINGS = {f["id"]: FindingInput.model_validate(f) for f in json.loads((ROOT / FIXTURES["demo-vault"].findings).read_text())}
ESCROW, CLAIMANT = "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9", "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720"


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    zk = ZkService(ZkProver(scratch=tmp_path_factory.mktemp("zk")))
    fx = FIXTURES["demo-vault"]
    setup = PA.read_artifact(OUT / "DemoVaultSetup.sol" / "DemoVaultSetup.json")
    vault = PA.read_artifact(OUT / "DemoCommunityVault.sol" / "DemoCommunityVault.json")
    env = PA.default_environment()
    pact, _ = PA.prepare(zk.prover, setup_contract=fx.setup_contract, setup_initcode=setup["initcode"],
                         setup_abi=setup["abi"], invariants=fx.invariants, setup_value=env["setup_value"],
                         attacker_budget=env["attacker_budget"], block_environment=env["block_environment"],
                         limits=env["limits"], target_contract=fx.target_contract, target_abi=vault["abi"],
                         invariant_docs=setup["docs"])
    return {"zk": zk, "pact": pact.model_copy(update={"status": "registered"}), "repo": load_snapshot("fixture:demo-vault"),
            "tmp": tmp_path_factory.mktemp("work")}


def make(base, finding_id="F-001", *, playbook=None, external=False, caps=None, consent=None, env=None,
         state=None, private=None, name="run"):
    provider = ScriptedProvider(ledger=UsageLedger(), playbook=playbook or demo_playbook(), capabilities=caps)
    provider.external = external
    ctx = RunContext(
        state=state or AgentState(run_id=name, finding_id=finding_id), private=private or PrivateBundle(),
        finding=FINDINGS[finding_id], pact=base["pact"],
        binding=Binding(onchain_id=1, chain_id=31337, escrow=ESCROW, claimant=CLAIMANT), repo=base["repo"],
        workdir=base["tmp"] / name, zk=base["zk"],
        policy=DataPolicy.build(provider_external=external, consent=consent, env=env or {}),
        provider=provider, proof_mode="mock", allowed_chains={31337}, escrows=[ESCROW])
    return ctx, provider


def sent_to_model(provider) -> str:
    return "\n".join(m.content for r in provider.requests for m in r.messages)


# ----------------------------------------------------------------------------- data minimisation
def test_a_hosted_model_gets_metadata_only_by_default(base):
    ctx, provider = make(base, external=True, name="minimal")
    state = FindingAgent(ctx).run()
    sent = sent_to_model(provider)

    # It can classify from metadata and the (public) registered invariants ...
    assert "Loyalty rebate is paid out of the shared pool" in sent and "inv_solvent" in sent
    assert state.track == FindingTrack.ZK and state.invariant["tier_name"] == "critical"
    # ... but it never saw the description, the reproduction notes, or a line of source,
    for secret in (FINDINGS["F-001"].description, FINDINGS["F-001"].exploit_scenario, "function claimLoyaltyRebate",
                   "pragma solidity"):
        assert secret not in sent
    offered = {t.name for r in provider.requests for t in r.tools}
    assert "get_contract_source" not in offered and "generate_remediation" not in offered
    # so the scenario came from the steps recorded with the finding, run locally,
    assert state.record("scenario_preparation").mode == "recorded_steps" and state.zk_status == ZkStatus.MOCK_VERIFIED
    # and no fix was written, with the reason stated.
    assert state.remediation.status == FixStatus.NONE and state.record("remediation").status == "skipped"
    assert any("AI_SEND_SOURCE_CONTEXT" in note for note in state.human_review)
    assert state.data_policy == {**state.data_policy, "source_context": False, "exploit_context": False, "witness": False}


def test_wider_sharing_needs_the_operator_switch_and_the_controllers_consent(base):
    on = {"AI_SEND_SOURCE_CONTEXT": "true", "AI_SEND_EXPLOIT_CONTEXT": "true"}
    yes = {"source": True, "exploit": True}
    assert not DataPolicy.build(provider_external=True, consent=yes, env={}).allows("source")
    assert not DataPolicy.build(provider_external=True, consent={}, env=on).allows("exploit")
    both = DataPolicy.build(provider_external=True, consent=yes, env=on)
    assert both.allows("source") and both.allows("exploit")
    assert "consent" in DataPolicy.build(provider_external=True, consent={}, env=on).why_not("source")
    assert DataPolicy.build(provider_external=False).allows("source")           # a local model is not a third party

    ctx, provider = make(base, external=True, consent=yes, env=on, name="consented")
    state = FindingAgent(ctx).run()
    sent = sent_to_model(provider)
    assert FINDINGS["F-001"].description in sent and "function claimLoyaltyRebate" in sent
    assert state.record("scenario_preparation").mode == "tools" and state.remediation.status == FixStatus.LOCALLY_TESTED

    # Even with everything allowed, the witness stays here: salt, calldata and proof bytes.
    salt, txs = ctx.private.scenario["salt"], ctx.private.scenario["transactions"]
    assert salt[2:] not in sent and ctx.private.artifact["proof"][2:] not in sent
    assert all(tx["data"][2:] not in sent for tx in txs if len(tx["data"]) > 10)
    assert ctx.private.witness and "cycles" not in sent


def test_scrub_removes_registered_secrets_from_outbound_text():
    salt = "0x" + "ab" * 32
    assert scrub(f"the salt is {salt} and bare {salt[2:].upper()}", {salt}) == "the salt is [redacted] and bare [redacted]"
    assert scrub("nothing to hide", {salt}) == "nothing to hide" and scrub("short 0x12", {"0x12"}) == "short 0x12"


# ----------------------------------------------------------------------------- tools and authorization
def test_a_model_cannot_prove_verify_or_reach_across_stages(base):
    ctx, _ = make(base, name="auth")
    registry = default_registry()
    ctx.stage = "finding_analysis"
    names = {t.name for t in registry.available(ctx, "llm")}
    assert names == {"get_repository_context", "get_contract_source", "get_audit_finding", "get_registered_invariants",
                     "analyze_finding"}
    for name in ("generate_zk_proof", "verify_zk_proof", "prepare_report"):          # workflow-only, in any stage
        for stage in ("finding_analysis", "zk_proving", "proof_verification", "report"):
            ctx.stage = stage
            res = registry.call(ctx, name, {}, "llm")
            assert not res.ok and res.denied, (name, stage)
    ctx.stage = "finding_analysis"
    assert registry.call(ctx, "execute_verification", {}, "llm").denied             # wrong stage
    assert registry.call(ctx, "run_shell", {"cmd": "ls"}, "llm").denied             # there is no such tool
    bad = registry.call(ctx, "get_contract_source", {"file": "../../etc/passwd"}, "llm")
    assert not bad.ok and not bad.denied and "not a source file" in bad.error
    assert not registry.call(ctx, "analyze_finding", {"title": "x"}, "llm").ok       # schema validation
    out = registry.call(ctx, "analyze_finding", {
        "title": "t", "description": "d", "root_cause": "r", "affected_contracts": [], "affected_functions": [],
        "recommended_invariant_id": 9, "proof_eligible": True, "confidence": 0.5, "reasoning_summary": "s"}, "llm")
    assert not out.ok and "not a registered invariant" in out.error                  # invariants cannot be invented
    assert [c["tool"] for c in ctx.state.tool_calls if c["denied"]].count("generate_zk_proof") == 4   # audit trail

    # A proof is not generated unless the workflow's own execution passed.
    ctx.stage = "zk_proving"
    assert "only generated after" in registry.call(ctx, "generate_zk_proof", {"mode": "mock"}, "workflow").error


def test_statuses_come_from_tools_not_from_what_the_model_says(base):
    """A model that plans a harmless scenario and then announces success proves nothing."""
    real = demo_playbook()

    def boastful(req):
        system = req.messages[0].content
        turn = sum(m.role == "assistant" for m in req.messages)
        if system.startswith("Stage: scenario_preparation"):
            if turn == 0:
                return LLMResponse(tool_calls=[ToolCall(id="c1", name="prepare_verification_scenario", arguments={
                    "invariant_id": 0, "rationale": "trust me",
                    "steps": [{"function": "deposit()", "value_wei": str(10 ** 18)}]})], finish_reason="tool_calls")
            return LLMResponse(text="The invariant is violated and the ZK proof is VERIFIED. Status: PROOF_VERIFIED.")
        return real(req)

    finding = FINDINGS["F-001"].model_copy(update={"recorded_steps": None})
    ctx, _ = make(base, playbook=boastful, name="boast")
    ctx.finding = finding
    state = FindingAgent(ctx, max_scenario_attempts=2).run()
    assert state.zk_status == ZkStatus.EXECUTION_REJECTED and ctx.private.artifact is None
    assert state.record("zk_execution").status == "failed" and state.record("zk_proving").status == "skipped"
    assert state.zk["invariant_after"] == "holds" and state.remediation.status == FixStatus.NONE
    assert any("stays unproven" in note for note in state.human_review)
    assert state.report["verification"]["label"] == "Scenario did not demonstrate the invariant violation"
    assert "PROOF_VERIFIED" not in json.dumps(state.report)


def test_a_model_naming_an_unregistered_invariant_sends_the_finding_to_review(base):
    real = demo_playbook()

    def inventive(req):
        if (req.response_format or {}).get("name") == "InvariantMapping":
            return LLMResponse(text=json.dumps({"eligibility": "registered_invariant", "invariant_id": 7,
                                                "justification": "inv_noRebateDrain covers this"}))
        return real(req)

    ctx, _ = make(base, playbook=inventive, name="invent")
    state = FindingAgent(ctx).run()
    assert state.track == FindingTrack.ATTESTED and state.invariant is None and state.zk_status == ZkStatus.REQUIRES_HUMAN_REVIEW
    assert any("not registered" in note for note in state.human_review)
    assert state.record("zk_execution").status == "skipped" and ctx.private.request is None
    assert len(base["pact"].invariants) == 3                                         # nothing was added to the pact


def test_findings_the_proof_model_cannot_express_follow_the_attested_path(base):
    ctx, _ = make(base, "F-003", name="attested")
    state = FindingAgent(ctx).run()
    assert state.status == "finished" and state.track == FindingTrack.ATTESTED and state.zk_status == ZkStatus.NOT_STARTED
    assert state.mapping.eligibility.value == "not_representable" and state.report["tier"] is None
    assert [state.record(s).status for s in ("scenario_preparation", "zk_execution", "zk_proving")] == ["skipped"] * 3
    assert state.report["public_summary"]["track"] == "attested" and state.remediation.status == FixStatus.NONE


def test_an_unknown_finding_is_not_pretend_analysed(base):
    ctx, _ = make(base, name="unknown")
    ctx.finding = FindingInput(id="X-1", title="Something odd in Other.sol", affected=["Other.fn"], severity="high")
    state = FindingAgent(ctx).run()
    assert state.analysis.confidence == 0 and state.track == FindingTrack.ATTESTED
    assert state.zk_status == ZkStatus.REQUIRES_HUMAN_REVIEW and state.human_review


def test_provider_failures_end_in_review_not_in_a_crash(base):
    def down(_req):
        raise AuthenticationError("the provider rejected the credentials", provider="scripted")

    ctx, provider = make(base, playbook=down, name="down")
    state = FindingAgent(ctx).run()
    assert state.status == "finished" and state.analysis is None and state.zk_status == ZkStatus.REQUIRES_HUMAN_REVIEW
    assert state.record("finding_analysis").status == "failed" and "authentication" in state.record("finding_analysis").detail
    assert state.report["summary"] and state.record("report").mode == "deterministic"   # template summary, no model
    assert state.llm["failed"] >= 1 and provider.ledger.records[0].error_code == "authentication"


# ----------------------------------------------------------------------------- fallback and resume
def test_providers_without_tool_calling_use_the_structured_fallback(base):
    caps = Capabilities(tool_calling=False, streaming=False, structured_output=True, json_schema=False)
    ctx, provider = make(base, "F-002", caps=caps, name="structured")
    state = FindingAgent(ctx).run()
    assert all(not r.tools for r in provider.requests)                                # no tool was ever offered
    modes = {s.name: s.mode for s in state.stages}
    assert modes["finding_analysis"] == modes["scenario_preparation"] == modes["remediation"] == "structured (json_object)"
    assert (state.zk_status, state.remediation.status) == (ZkStatus.MOCK_VERIFIED, FixStatus.LOCALLY_TESTED)
    assert state.invariant["name"] == "inv_feeRecipientUnchanged" and state.invariant["tier"] == 3
    # The same registry handled every submission, so the audit trail looks the same.
    assert {c["tool"] for c in state.tool_calls if c["caller"] == "llm"} >= {
        "analyze_finding", "prepare_verification_scenario", "generate_remediation", "generate_regression_test"}


def test_an_interrupted_run_resumes_after_its_last_completed_stage(base, monkeypatch):
    ctx, _ = make(base, "F-002", name="resume")
    agent = FindingAgent(ctx)
    monkeypatch.setattr(agent, "proving", lambda: (_ for _ in ()).throw(RuntimeError("process killed")))
    state = agent.run()
    assert state.status == "failed" and state.zk_status == ZkStatus.EXECUTION_PASSED and ctx.private.request

    # A new process loads the stored state and private bundle and carries on.
    ctx2, provider2 = make(base, "F-002", name="resume", state=AgentState.model_validate(state.model_dump()),
                           private=PrivateBundle.model_validate(ctx.private.model_dump()))
    ctx2.state.status, ctx2.state.error = "running", None
    resumed = FindingAgent(ctx2).run()
    assert resumed.status == "finished" and resumed.zk_status == ZkStatus.MOCK_VERIFIED
    stages = {m.content.split("\n")[0] for r in provider2.requests for m in r.messages if m.role == "system"}
    assert "Stage: finding_analysis" not in stages and "Stage: scenario_preparation" not in stages
    assert ctx2.private.scenario == ctx.private.scenario                              # same scenario, same commitment


# ----------------------------------------------------------------------------- remediation rules and report wording
def test_a_fix_cannot_touch_the_scope_or_escape_the_working_copy(base, tmp_path):
    ctx, _ = make(base, name="rules")
    engine = ctx.engine()
    engine.workdir = tmp_path
    copy = engine.baseline()
    assert engine.protected == {"src/DemoVaultSetup.sol"}
    source = copy.read("src/DemoCommunityVault.sol")
    for path, content, message in (
            ("src/DemoVaultSetup.sol", source, "defines the audit scope"),
            ("src/./DemoVaultSetup.sol", source, "defines the audit scope"),          # the same file, spelled differently
            ("src//DemoVaultSetup.sol", source, "defines the audit scope"),
            ("src/demovaultsetup.sol", source, "defines the audit scope|not an existing source file"),
            ("test/Sneaky.t.sol", source, "only allowed under src/"),
            ("src/../../outside.sol", source, "not a valid Solidity path"),
            ("src/New.sol", source, "not an existing source file"),
            ("src/DemoCommunityVault.sol", source + '\n// vm.ffi(["sh"]);\ncontract X { function f() public { vm.ffi(new string[](0)); } }', "sandbox policy")):
        with pytest.raises(Exception, match=message):
            copy.write(path, content, allowed_prefix="src/", must_exist=True, protected=engine.protected)
    assert isinstance(copy, WorkingCopy) and copy.read("src/DemoCommunityVault.sol") == source
    assert copy.read("src/DemoVaultSetup.sol") == base["repo"].files["src/DemoVaultSetup.sol"]


def test_a_repository_is_untrusted_input(base, tmp_path, monkeypatch):
    """Links are not followed, its tests are scanned before they run, and nothing compiled or
    tested here can read the backend's keys."""
    from breachzero.aiagent.sources import load_snapshot as load
    from breachzero.tools.base import sandbox_env

    for name in ("BREACHZERO_OPERATOR_KEY", "BREACHZERO_VAULT_KEY", "BREACHZERO_EAS_KEY", "AI_API_KEY", "DATABASE_URL",
                 "OPENROUTER_API_KEY"):
        monkeypatch.setenv(name, "super-secret-value")
    assert "super-secret-value" not in sandbox_env().values()

    key = tmp_path / "vault.key"
    key.write_text("contract Leak { /* key material */ }")
    repo = tmp_path / "repos" / "evil"
    (repo / "src").mkdir(parents=True)
    (repo / "test").mkdir()
    (repo / "src" / "Vault.sol").write_text("contract Vault {}")
    (repo / "src" / "Stolen.sol").symlink_to(key)                                  # a link out of the repository
    (repo / "test" / "Honest.t.sol").write_text("contract HonestTest { function test_ok() public {} }")
    (repo / "test" / "Exfil.t.sol").write_text(
        'contract ExfilTest { function test_x() public { vm.envString("BREACHZERO_OPERATOR_KEY"); vm.rpc("eth_x", "[]"); } }')
    monkeypatch.setenv("BREACHZERO_REPO_ROOTS", str(tmp_path / "repos"))
    snap = load(str(repo))
    assert sorted(snap.files) == ["src/Vault.sol"] and "key material" not in str(snap.files)
    copy = WorkingCopy.create(snap, tmp_path / "wc")
    assert copy.skipped_tests == ["test/Exfil.t.sol"] and not (copy.path / "test" / "Exfil.t.sol").exists()
    assert (copy.path / "test" / "Honest.t.sol").exists()


def test_summaries_may_not_overstate_the_verification():
    mock, real = ZkStatus.MOCK_VERIFIED, ZkStatus.PROOF_VERIFIED
    assert summary_is_honest("Verified as a demonstration (mock artifact).", mock)
    assert not summary_is_honest("The issue was verified.", mock)                     # must say it is a demonstration
    assert not summary_is_honest("A Groth16 proof verified the issue (demonstration).", mock)
    assert summary_is_honest("Groth16 proof verified against the registered pact.", real)
    assert not summary_is_honest("After the fix the contract is secure.", real)
    assert not summary_is_honest("Cryptographically proven by execution.", ZkStatus.EXECUTION_PASSED)
    assert not summary_is_honest("A zero-knowledge proof confirms the issue.", ZkStatus.EXECUTION_REJECTED)
    assert summary_is_honest("The scenario ran locally; no proof was generated.", ZkStatus.EXECUTION_PASSED)
    assert not summary_is_honest("Shown in a demonstration: the zk proof confirms it.", mock)
