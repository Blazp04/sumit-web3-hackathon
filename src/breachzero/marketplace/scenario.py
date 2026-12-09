"""Verification scenarios: from a function-level plan to a validated `bzprove` request.

A scenario is an ordered list of ordinary transactions sent by one account inside the isolated
EVM that `bzprove` boots from the pact's setup contract. It is the private witness of a finding.

Two things happen here, both deterministic and free of any model:

* `build` turns a plan ("call `deposit()` on the target with 1 ether, then `claimLoyaltyRebate()`")
  into ABI-encoded transactions. A function that is not in the registered ABI cannot be encoded,
  so a plan cannot smuggle raw calldata to an arbitrary address.
* `validate` checks the resulting request against the approved pact before anything is executed.

Nothing in this module can reach a network. Scenarios run only inside `bzprove`'s EVM, against
the setup the controller approved. There is no code path that sends a scenario to a chain.
"""

from __future__ import annotations

import secrets
from typing import Any, Literal

import rlp
from eth_abi import encode
from eth_abi.exceptions import EncodingError
from eth_utils import keccak, to_checksum_address
from pydantic import BaseModel, Field

from breachzero.marketplace import prooftypes as P
from breachzero.marketplace.models import (MAX_TRANSACTIONS, InvariantInput, ProofRequest, ScenarioInput, ScenarioTx,
                                           Uint256)
from breachzero.marketplace.pact import ACTOR, DEPLOYER, OBSERVER, Pact, signature_of
from breachzero.marketplace.zkprove import PactReport

MAX_INITCODE = 49_152                 # EIP-3860
MAX_CALLDATA = 131_072
# Foundry's cheatcode and console addresses mean nothing in the guest's EVM; a scenario that calls
# them was written for a test harness, not for this environment.
FORBIDDEN_TARGETS = {"0x7109709ecfa91a80626ff3989d68f67f5b1dd12d", "0x000000000000000000636f6e736f6c652e6c6f67",
                     DEPLOYER, ACTOR, OBSERVER}


class ScenarioError(ValueError):
    pass


class ScenarioStep(BaseModel):
    """One transaction, described at the level of a function call."""

    contract: Literal["target", "setup"] = Field("target", description="Which pact contract to call")
    function: str = Field(description="Function signature exactly as in the ABI, e.g. deposit() or setFee(uint256)")
    args: list[Any] = Field(default_factory=list, description="Arguments in order. Use the strings $ACTOR, $TARGET "
                            "or $SETUP for those addresses; integers may be decimal strings")
    value_wei: Uint256 = Field("0", description="Wei sent with the call, as a decimal string")


class ScenarioPlan(BaseModel):
    invariant_id: int = Field(ge=0, description="Index of the registered invariant the scenario violates")
    steps: list[ScenarioStep] = Field(min_length=1, max_length=MAX_TRANSACTIONS)
    rationale: str = Field("", description="Why this sequence breaks the invariant, in one or two sentences")


class Issue(BaseModel):
    level: Literal["error", "warning"]
    code: str
    message: str


class Validation(BaseModel):
    ok: bool
    issues: list[Issue] = Field(default_factory=list)

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.level == "error"]


def new_salt() -> str:
    """32 random bytes from the OS. Generated here, never by a model, and never sent to one."""
    return "0x" + secrets.token_bytes(32).hex()


def create_address(sender: str, nonce: int) -> str:
    return "0x" + keccak(rlp.encode([bytes.fromhex(sender[2:]), nonce]))[12:].hex()


def _coerce(value: Any, typ: str, addresses: dict[str, str]) -> Any:
    if typ.endswith("]"):
        inner = typ[:typ.rindex("[")]
        if not isinstance(value, list):
            raise ScenarioError(f"{typ} needs a list")
        return [_coerce(v, inner, addresses) for v in value]
    if typ == "address":
        value = addresses.get(str(value).upper(), value)
        try:
            return to_checksum_address(str(value))
        except ValueError as e:
            raise ScenarioError(f"{value!r} is not an address") from e
    if typ.startswith(("uint", "int")):
        try:
            return int(value, 0) if isinstance(value, str) else int(value)
        except (TypeError, ValueError) as e:
            raise ScenarioError(f"{value!r} is not an integer") from e
    if typ == "bool":
        if isinstance(value, bool):
            return value
        raise ScenarioError(f"{value!r} is not a boolean")
    if typ.startswith("bytes"):
        try:
            return bytes.fromhex(str(value).removeprefix("0x"))
        except ValueError as e:
            raise ScenarioError(f"{value!r} is not hex") from e
    if typ == "string":
        return str(value)
    raise ScenarioError(f"argument type {typ} is not supported in scenario plans")


def callable_functions(abi: list[dict]) -> dict[str, dict]:
    """State-changing or payable functions a scenario may call, by signature."""
    return {signature_of(f): f for f in abi if f.get("type") == "function"}


def build(plan: ScenarioPlan, pact: Pact, salt: str | None = None) -> ScenarioInput:
    """Encode a plan into scenario transactions. Raises ScenarioError on anything not in the ABI."""
    if plan.invariant_id >= len(pact.invariants):
        raise ScenarioError(f"invariant {plan.invariant_id} is not registered; the pact has "
                            f"{len(pact.invariants)} invariants (ids 0 to {len(pact.invariants) - 1})")
    if len(plan.steps) > pact.limits.max_transactions:
        raise ScenarioError(f"the pact allows at most {pact.limits.max_transactions} transactions")
    addresses = {"$ACTOR": ACTOR, "$TARGET": pact.target_address, "$SETUP": pact.setup_address}
    txs: list[ScenarioTx] = []
    for n, step in enumerate(plan.steps, 1):
        abi = pact.target_abi if step.contract == "target" else pact.setup_abi
        to = pact.target_address if step.contract == "target" else pact.setup_address
        functions = callable_functions(abi)
        fn = functions.get(step.function.replace(" ", ""))
        if fn is None:
            raise ScenarioError(f"step {n}: `{step.function}` is not a function of the {step.contract} contract. "
                                f"Available: {sorted(functions)}")
        if fn.get("stateMutability") in ("view", "pure"):
            raise ScenarioError(f"step {n}: `{step.function}` is read-only and cannot change any invariant")
        if int(step.value_wei) and fn.get("stateMutability") != "payable":
            raise ScenarioError(f"step {n}: `{step.function}` is not payable but the step sends value")
        types = [signature_of({"name": "", "inputs": [i]})[1:-1] for i in fn.get("inputs", [])]
        if len(step.args) != len(types):
            raise ScenarioError(f"step {n}: `{step.function}` takes {len(types)} argument(s), got {len(step.args)}")
        try:
            data = keccak(text=signature_of(fn))[:4] + encode(types, [_coerce(a, t, addresses)
                                                                     for a, t in zip(step.args, types)])
        except (EncodingError, OverflowError, TypeError) as e:
            raise ScenarioError(f"step {n}: arguments do not fit `{step.function}`: {e}") from e
        txs.append(ScenarioTx(to=to, value=step.value_wei, data="0x" + data.hex()))
    return ScenarioInput(transactions=txs, salt=salt or new_salt())


def request_for(pact: Pact, scenario: ScenarioInput, invariant_id: int, *, onchain_id: int | str, chain_id: int,
                escrow: str, claimant: str) -> ProofRequest:
    """The complete proof request: the pact's public statement plus the private scenario."""
    statement = pact.statement(request_id=onchain_id, chain_id=chain_id, escrow=escrow, claimant=claimant)
    return statement.model_copy(update={"invariant": InvariantInput(specs=pact.invariants, id=invariant_id),
                                        "scenario": scenario})


def validate(request: ProofRequest, pact: Pact, *, fresh: PactReport | None = None, onchain: dict | None = None,
             allowed_chains: set[int] | None = None, escrows: list[str] | None = None,
             require_approval: bool = True) -> Validation:
    """Check a request against the approved pact before it reaches the prover.

    `fresh` is a new `bzprove pact` run on this request's setup (re-derives the target code hash);
    `onchain` is the escrow's view of the request, when a chain is available.
    """
    issues: list[Issue] = []

    def err(code: str, message: str) -> None:
        issues.append(Issue(level="error", code=code, message=message))

    def warn(code: str, message: str) -> None:
        issues.append(Issue(level="warning", code=code, message=message))

    # --- the environment is one the controller approved
    if require_approval and not pact.approved:
        err("pact_not_approved", "the scope pact has not been approved by the project controller")
    if allowed_chains is not None and request.chain_id not in allowed_chains:
        err("chain_not_allowed", f"escrow chain {request.chain_id} is not enabled on this backend")
    if escrows is not None and request.escrow.lower() not in {e.lower() for e in escrows}:
        err("unknown_escrow", "the request is addressed to an escrow that is not in the deployment manifest")

    # --- hashes: setup, invariants, target code
    setup_hash, invariants_hash = P.setup_hash(request), P.invariants_hash(request.invariant.specs)
    if setup_hash != pact.setup_hash.lower():
        err("setup_hash", "the setup or execution environment differs from the registered pact")
    if invariants_hash != pact.invariants_hash.lower():
        err("invariants_hash", "the invariant list or its tiers differ from the registered pact")
    if [(s.selector, s.tier) for s in request.invariant.specs] != [(s.selector, s.tier) for s in pact.invariants]:
        err("invariant_specs", "invariant selectors or tiers were changed")
    if fresh is not None:
        if fresh.target_code_hash.lower() != pact.target_code_hash.lower():
            err("target_code_hash", "the setup now deploys different target bytecode than the pact records")
        if not fresh.all_invariants_hold:
            err("invariants_initial", "an invariant does not hold right after setup")
    if onchain is not None:
        state = onchain["state"]
        for code, key, mine in (("onchain_setup_hash", "setupHash", setup_hash),
                                ("onchain_invariants_hash", "invariantsHash", invariants_hash),
                                ("onchain_target_code_hash", "targetCodeHash", pact.target_code_hash.lower())):
            if state.get("pactRegistered") and str(state[key]).lower() != mine:
                err(code, f"{key} differs from the value registered in the escrow")
        if int(onchain["onchain_id"]) != int(request.request_id):
            err("request_id", "the request id does not match the escrow request")
        claimant = str(state.get("claimant") or "")
        if int(claimant or "0x0", 16) and claimant.lower() != request.claimant:
            err("claimant", "the claimant differs from the one fixed when the audit started")

    # --- registered invariant id
    if request.invariant.id >= len(pact.invariants):
        err("invariant_id", f"invariant {request.invariant.id} is not registered")

    # --- execution budget and deterministic block environment
    if int(request.attacker_budget) != int(pact.attacker_budget):
        err("attacker_budget", "the scenario account's budget differs from the pact")
    if request.limits != pact.limits:
        err("limits", "gas or transaction limits differ from the pact")
    if request.block_environment != pact.block_environment:
        err("block_environment", "the block environment differs from the pact (it must be identical: number, "
            "timestamp, gas limit, coinbase, prevrandao, chain id)")
    if request.limits.tx_gas_limit > request.block_environment.gas_limit:
        err("gas_limit", "the per-transaction gas limit exceeds the block gas limit")

    # --- transaction structure and unsupported features
    scenario = request.scenario
    if scenario is None:
        err("no_scenario", "the request has no scenario")
        return Validation(ok=False, issues=issues)
    if not scenario.salt or int(scenario.salt, 16) == 0:
        err("salt", "the scenario needs a random 32-byte salt")
    txs = scenario.transactions
    if not txs:
        err("empty", "a scenario without transactions cannot change an invariant")
    if len(txs) > min(request.limits.max_transactions, MAX_TRANSACTIONS):
        err("too_many_transactions", f"{len(txs)} transactions, the pact allows {request.limits.max_transactions}")
    known = {pact.target_address.lower(), pact.setup_address.lower()}
    spent = 0
    for n, tx in enumerate(txs):
        size = len(P.b(tx.data))
        spent += int(tx.value)
        if tx.to is None:
            if size == 0:
                err("empty_create", f"transaction {n + 1} creates a contract with no code")
            if size > MAX_INITCODE:
                err("initcode_size", f"transaction {n + 1}: initcode of {size} bytes exceeds the EIP-3860 limit")
            known.add(create_address(ACTOR, n))  # the scenario account's nonce is the transaction index
            continue
        if tx.to in FORBIDDEN_TARGETS:
            err("forbidden_target", f"transaction {n + 1} calls {tx.to}, which does not exist in the isolated EVM "
                "(test-harness cheatcodes and system accounts are not available)")
        elif tx.to not in known:
            err("out_of_scope_target", f"transaction {n + 1} calls {tx.to}, which is neither the pact's target or "
                "setup contract nor a contract this scenario created")
        if size > MAX_CALLDATA:
            err("calldata_size", f"transaction {n + 1}: {size} bytes of calldata")
    if txs and int(txs[0].value) > int(request.attacker_budget):
        err("budget_exceeded", "the first transaction sends more than the scenario account holds")
    elif spent > int(request.attacker_budget):
        warn("budget_reuse", "the transactions send more in total than the starting budget; this only works if "
             "earlier transactions return funds to the scenario account")
    return Validation(ok=not any(i.level == "error" for i in issues), issues=issues)
