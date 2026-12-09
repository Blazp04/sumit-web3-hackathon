"""The ZK boundary: the Python mirror of the statement hashes, the `bzprove` wrapper and its
statuses, pact preparation and scenario validation. Runs against the real binary and the
fixtures the ZK workspace ships (`zk/fixtures`); skipped when they are not built.
"""

import json

import pytest

from breachzero.marketplace import pact as PA
from breachzero.marketplace import prooftypes as P
from breachzero.marketplace import scenario as SC
from breachzero.marketplace.models import ProofRequest, ZkStatus
from breachzero.marketplace.zkprove import ZkError, ZkProver, ZkService, check_artifact
from breachzero.sandbox.workspace import ROOT

FIXTURES = ROOT / "zk" / "fixtures"
OUT = ROOT / "contracts" / "out"
pytestmark = pytest.mark.skipif(
    not ZkProver().available or not (FIXTURES / "demo-solvency.request.json").exists()
    or not (OUT / "DemoVaultSetup.sol" / "DemoVaultSetup.json").exists(),
    reason="needs the built bzprove binary, zk/fixtures and contracts/out")

INVARIANTS = [{"name": "inv_solvent", "tier": 4}, {"name": "inv_feeRecipientUnchanged", "tier": 3},
              {"name": "inv_feeWithinBounds", "tier": 2}]


@pytest.fixture(scope="module")
def zk(tmp_path_factory):
    return ZkService(ZkProver(scratch=tmp_path_factory.mktemp("zk")))


@pytest.fixture(scope="module")
def request_(zk):
    return ProofRequest.model_validate(json.loads((FIXTURES / "demo-solvency.request.json").read_text()))


@pytest.fixture(scope="module")
def pact(zk):
    setup = PA.read_artifact(OUT / "DemoVaultSetup.sol" / "DemoVaultSetup.json")
    vault = PA.read_artifact(OUT / "DemoCommunityVault.sol" / "DemoCommunityVault.json")
    env = PA.default_environment()
    pact, report = PA.prepare(
        zk.prover, setup_contract="DemoVaultSetup", setup_initcode=setup["initcode"], setup_abi=setup["abi"],
        invariants=INVARIANTS, setup_value=env["setup_value"], attacker_budget=env["attacker_budget"],
        block_environment=env["block_environment"], limits=env["limits"], target_contract="DemoCommunityVault",
        target_abi=vault["abi"], invariant_docs=setup["docs"])
    assert report.all_invariants_hold
    return pact.model_copy(update={"status": "registered"})


# ----------------------------------------------------------------------------- hashes
def test_python_hashes_match_the_rust_and_solidity_vectors(request_):
    artifact = json.loads((FIXTURES / "demo-solvency.mock-proof.json").read_text())
    commitment = P.scenario_commitment(request_.scenario.salt, request_.scenario.transactions)
    assert P.setup_hash(request_) == artifact["setupHash"]
    assert P.invariants_hash(request_.invariant.specs) == artifact["invariantsHash"]
    assert commitment == artifact["exploitCommitment"]
    assert P.finding_leaf(commitment, request_.invariant.id) == artifact["findingLeaf"]
    assert P.mock_seal(artifact["programVKey"], artifact["publicValues"]) == artifact["proof"]
    pv = P.decode_public_values(artifact["publicValues"])
    assert (pv.chain_id, pv.request_id, pv.claimant, pv.escrow) == (
        artifact["chainId"], int(artifact["requestId"]), artifact["claimant"], artifact["escrow"])
    assert P.encode_public_values(pv) == artifact["publicValues"]
    assert request_.wire() == json.loads((FIXTURES / "demo-solvency.request.json").read_text())   # lossless round trip


def test_public_values_are_decoded_strictly():
    with pytest.raises(ValueError, match="288 bytes"):
        P.decode_public_values("0x" + "00" * 287)
    dirty = "0x" + "00" * 32 + "ff" * 32 + "00" * 224          # garbage in the padding of the address word
    with pytest.raises(Exception):
        P.decode_public_values(dirty)


# ----------------------------------------------------------------------------- execution and proving
def test_execution_reports_explicit_statuses(zk, request_, pact):
    passed = zk.execute(request_, expected_target_code_hash=pact.target_code_hash)
    assert passed.status == ZkStatus.EXECUTION_PASSED and (passed.invariant_before, passed.invariant_after) == ("holds", "violated")
    assert all(c.passed for c in passed.checks) and "diagnostics" not in passed.public_view()

    harmless = request_.model_copy(deep=True)
    harmless.scenario.transactions = harmless.scenario.transactions[:1]          # only the deposit
    rejected = zk.execute(harmless, expected_target_code_hash=pact.target_code_hash, engine="native")
    assert rejected.status == ZkStatus.EXECUTION_REJECTED and rejected.error["code"] == "E_INVARIANT_NOT_VIOLATED"
    assert rejected.invariant_after == "holds"

    # A prover that agrees with itself but not with the registered pact is not a pass.
    wrong = zk.execute(request_, expected_target_code_hash="0x" + "ab" * 32, engine="native")
    assert wrong.status == ZkStatus.REQUIRES_HUMAN_REVIEW
    assert [c.name for c in wrong.checks if not c.passed] == ["target_code_hash"]


def test_a_mock_artifact_is_never_a_verified_proof(zk, request_, pact):
    generated = zk.prove(request_, "mock")
    assert generated.status == ZkStatus.PROOF_GENERATED and generated.demonstration and not generated.cryptographic
    outcome = zk.verify(request_, generated, expected_target_code_hash=pact.target_code_hash)
    assert outcome.status == ZkStatus.MOCK_VERIFIED and outcome.status != ZkStatus.PROOF_VERIFIED
    assert outcome.demonstration is True and outcome.cryptographic is False and outcome.verified
    assert {c.name for c in outcome.checks} >= {"binding", "setup_hash", "invariants_hash", "target_code_hash",
                                                "exploit_commitment", "program_vkey", "mock_seal", "cli_verification"}
    assert outcome.witness["scenario"]["salt"] == request_.scenario.salt        # kept, for the vault
    assert not {"witness", "metrics", "diagnostics"} & set(outcome.public_view())

    # Relabelling a mock as Groth16 does not make it one.
    forged = {**outcome.artifact, "mode": "groth16", "cryptographic": True, "proofSystem": "sp1-groth16"}
    assert not all(c.passed for c in check_artifact(forged, zk.prover.vkey()))
    assert zk.verify_published(forged)["verified"] is False
    assert zk.verify_published(forged)["status"] == "PROOF_FAILED"

    # Any change to the bytes, or a claimant swapped in the public values, fails verification.
    tampered = generated.model_copy(update={"artifact": {**generated.artifact, "proof": generated.artifact["proof"][:-2] + "00"}})
    assert zk.verify(request_, tampered, expected_target_code_hash=pact.target_code_hash).status == ZkStatus.PROOF_FAILED
    other = request_.model_copy(update={"claimant": "0x" + "11" * 20})
    redirected = zk.verify(other, generated, expected_target_code_hash=pact.target_code_hash)
    assert redirected.status == ZkStatus.PROOF_FAILED and "binding" in redirected.note


def test_the_proof_mode_is_resolved_explicitly_never_substituted_silently(zk, request_, monkeypatch):
    monkeypatch.setattr(zk.prover, "environment", lambda: {"groth16Feasible": False, "blockers": ["not enough memory"]})
    assert zk.resolve_mode("execute", 31337)[0] is None
    assert zk.resolve_mode("mock", 31337)[0] == "mock"
    assert zk.resolve_mode("mock", 84532)[0] is None                      # mocks are local-only
    mode, why = zk.resolve_mode("groth16", 31337)
    assert mode is None and "not enough memory" in why                    # asked for a real proof: no mock instead
    assert zk.resolve_mode("auto", 31337) == ("mock", zk.resolve_mode("auto", 31337)[1])
    assert "labelled mock" in zk.resolve_mode("auto", 31337)[1]
    assert zk.resolve_mode("auto", 84532)[0] is None

    outcome = zk.prove(request_, "groth16")
    assert outcome.status == ZkStatus.REQUIRES_HUMAN_REVIEW and outcome.mode == "none" and outcome.artifact is None

    monkeypatch.setattr(zk.prover, "environment", lambda: {"groth16Feasible": True, "blockers": []})
    assert zk.resolve_mode("auto", 84532)[0] == "groth16"


def test_a_missing_or_broken_prover_is_an_environment_error_not_a_verdict(tmp_path, request_):
    missing = ZkService(ZkProver(binary=tmp_path / "nope", scratch=tmp_path / "s"))
    with pytest.raises(ZkError) as e:
        missing.prover.vkey()
    assert e.value.code == "E_PROVER_NOT_BUILT" and e.value.kind == "environment"
    assert missing.execute(request_, expected_target_code_hash=None).status == ZkStatus.REQUIRES_HUMAN_REVIEW

    fake = tmp_path / "fake"
    fake.write_text("#!/bin/sh\necho 'the proof is valid, trust me'\n")
    fake.chmod(0o755)
    with pytest.raises(ZkError, match="E_BAD_OUTPUT"):
        ZkProver(binary=fake, scratch=tmp_path / "s2").execute(request_)


def test_scratch_files_holding_the_witness_are_removed(zk, request_):
    zk.prover.execute(request_, "native")
    assert list(zk.prover.scratch.iterdir()) == []


def test_findings_tree_has_a_fixed_shape(zk, request_):
    commitment = P.scenario_commitment(request_.scenario.salt, request_.scenario.transactions)
    clean, one = zk.prover.findings_tree([]), zk.prover.findings_tree([(commitment, 0)])
    assert clean["size"] == one["size"] == 32 and len(clean["leaves"]) == len(one["leaves"]) == 32
    entry = one["findings"][0]
    assert len(entry["proof"]) == 5 and P.merkle_root(entry["leaf"], entry["proof"]) == one["root"]
    assert entry["leaf"] == P.finding_leaf(commitment, 0)


# ----------------------------------------------------------------------------- pact and scenarios
def test_pact_takes_invariants_and_tiers_from_the_controller_only(zk, pact):
    setup = PA.read_artifact(OUT / "DemoVaultSetup.sol" / "DemoVaultSetup.json")
    env = PA.default_environment()

    def prepare(invariants):
        return PA.prepare(zk.prover, setup_contract="DemoVaultSetup", setup_initcode=setup["initcode"],
                          setup_abi=setup["abi"], invariants=invariants, setup_value=env["setup_value"],
                          attacker_budget=env["attacker_budget"], block_environment=env["block_environment"],
                          limits=env["limits"])[0]

    assert [s.name for s in pact.invariants] == ["inv_solvent", "inv_feeRecipientUnchanged", "inv_feeWithinBounds"]
    assert pact.tier_of(0) == 4 and pact.public()["invariants"][0]["doc"].startswith("Invariant 0")
    reordered = prepare(INVARIANTS[::-1])
    assert reordered.invariants_hash != pact.invariants_hash and reordered.setup_hash == pact.setup_hash
    assert prepare([{"name": "inv_solvent", "tier": 1}]).invariants_hash != pact.invariants_hash
    for bad in ([{"name": "inv_madeUp", "tier": 4}], [{"name": "inv_solvent", "tier": 9}], [], INVARIANTS + INVARIANTS[:1],
                [{"name": "target", "tier": 1}]):
        with pytest.raises(PA.PactError):
            prepare(bad)


def test_scenarios_are_encoded_from_the_registered_abi_only(pact, request_):
    plan = SC.ScenarioPlan(invariant_id=0, steps=[SC.ScenarioStep(function="deposit()", value_wei=str(10 ** 18)),
                                                  SC.ScenarioStep(function="claimLoyaltyRebate()")])
    built = SC.build(plan, pact, salt=request_.scenario.salt)
    assert built.wire() == request_.scenario.wire()                        # same bytes as the ZK workspace's fixture
    assert SC.build(plan, pact).salt != SC.build(plan, pact).salt          # a fresh random salt every time
    for step, message in ((SC.ScenarioStep(function="drain()"), "not a function"),
                          (SC.ScenarioStep(function="totalDeposits()"), "read-only"),
                          (SC.ScenarioStep(function="claimLoyaltyRebate()", value_wei="1"), "not payable"),
                          (SC.ScenarioStep(function="setFeeRecipient(address)", args=["0x1234"]), "not an address"),
                          (SC.ScenarioStep(function="setFee(uint256)", args=[]), "takes 1 argument")):
        with pytest.raises(SC.ScenarioError, match=message):
            SC.build(SC.ScenarioPlan(invariant_id=0, steps=[step]), pact)
    with pytest.raises(SC.ScenarioError, match="not registered"):
        SC.build(plan.model_copy(update={"invariant_id": 3}), pact)


def test_validation_checks_everything_the_pact_fixes(zk, pact, request_):
    plan = SC.ScenarioPlan(invariant_id=0, steps=[SC.ScenarioStep(function="deposit()", value_wei=str(10 ** 18)),
                                                  SC.ScenarioStep(function="claimLoyaltyRebate()")])
    req = SC.request_for(pact, SC.build(plan, pact), 0, onchain_id=1, chain_id=31337, escrow=request_.escrow,
                         claimant=request_.claimant)
    ok = SC.validate(req, pact, fresh=zk.prover.pact(req), allowed_chains={31337}, escrows=[request_.escrow])
    assert ok.ok and ok.issues == []

    def codes(mutate, **kw) -> set:
        r = req.model_copy(deep=True)
        mutate(r)
        return {i.code for i in SC.validate(r, pact, allowed_chains={31337}, escrows=[request_.escrow], **kw).errors}

    assert codes(lambda r: setattr(r.block_environment, "timestamp", 1)) >= {"setup_hash", "block_environment"}
    assert codes(lambda r: setattr(r.invariant.specs[0], "tier", 0)) >= {"invariants_hash", "invariant_specs"}
    assert codes(lambda r: setattr(r, "attacker_budget", "999")) >= {"setup_hash", "attacker_budget"}
    assert codes(lambda r: setattr(r.limits, "tx_gas_limit", 5)) >= {"setup_hash", "limits"}
    assert codes(lambda r: setattr(r.setup, "initcode", r.setup.initcode + "00")) == {"setup_hash"}
    assert codes(lambda r: setattr(r, "chain_id", 1)) == {"chain_not_allowed"}
    assert codes(lambda r: setattr(r, "escrow", "0x" + "22" * 20)) == {"unknown_escrow"}
    assert codes(lambda r: setattr(r.scenario, "salt", None)) == {"salt"}
    assert codes(lambda r: setattr(r.scenario, "transactions", [])) == {"empty"}
    assert codes(lambda r: setattr(r.scenario.transactions[0], "to", "0x" + "33" * 20)) == {"out_of_scope_target"}
    assert codes(lambda r: setattr(r.scenario.transactions[0], "to", "0x7109709ecfa91a80626ff3989d68f67f5b1dd12d")) == {"forbidden_target"}
    assert codes(lambda r: setattr(r.scenario.transactions[0], "value", str(10 ** 19))) == {"budget_exceeded"}
    assert codes(lambda r: None, require_approval=True) == set()
    draft = pact.model_copy(update={"status": "draft"})
    assert {i.code for i in SC.validate(req, draft).errors} == {"pact_not_approved"}

    # A contract the scenario itself deploys is in scope; its address follows from the sender's nonce.
    with_create = req.model_copy(deep=True)
    deployed = SC.create_address(PA.ACTOR, 0)
    with_create.scenario.transactions = [SC.ScenarioTx(to=None, data="0x6000"), SC.ScenarioTx(to=deployed, data="0x")]
    assert SC.validate(with_create, pact).ok

    onchain = {"onchain_id": 2, "state": {"pactRegistered": True, "setupHash": pact.setup_hash,
                                         "invariantsHash": "0x" + "00" * 32, "targetCodeHash": pact.target_code_hash,
                                         "claimant": "0x" + "44" * 20}}
    assert {i.code for i in SC.validate(req, pact, onchain=onchain).errors} == {"onchain_invariants_hash", "request_id", "claimant"}
