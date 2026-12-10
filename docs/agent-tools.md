# Agent tools

This document covers the tool registry of the finding agent (`src/breachzero/aiagent/tools.py`):
every tool with its input and output, the stages in which it exists, whether a model (`llm`) or
only the workflow may call it, how a call is authorized and validated, and the things a model
cannot do through any tool. The stages themselves are described in [ai-agent.md](ai-agent.md).

## How a call is handled

A tool is one action with a pydantic input model and a pydantic output model. Every call, from a
model or from the workflow, goes through `ToolRegistry.call(ctx, name, args, caller)`:

1. **Authorization.** The tool must exist; `caller` (`llm` or `workflow`) must be in the tool's
   callers; the run's current stage must be in the tool's stages; and for an `llm` call, the data
   policy must allow what the tool returns (`needs`). A failed check is a denial: the handler
   does not run.
2. **Input validation** against the input model. Invalid input is returned to the caller as an
   error it can correct.
3. **The handler runs.**
4. **Output validation** against the output model.
5. **Audit trail.** The call is appended to `state.tool_calls` and emitted as `agent.tool_call` /
   `agent.tool_result` events on the job stream: tool, caller, stage, outcome and duration, not
   payloads.

```json
"tool_calls": [
  { "tool": "get_repository_context", "caller": "workflow", "stage": "repository_understanding",
    "ok": true, "denied": false, "error": null, "ms": 0 },
  { "tool": "get_audit_finding", "caller": "llm", "stage": "finding_analysis",
    "ok": true, "denied": false, "error": null, "ms": 0 }
]
```

A result is `{ok, output, error, denied}`. Three kinds of failure are told apart:

| Kind | `denied` | Example | What the model sees |
|---|---|---|---|
| Denied | true | `generate_zk_proof can only be called by the workflow` | the reason; nothing ran |
| Tool failed | false | `recommended_invariant_id 9 is not a registered invariant (ids 0 to 2). Use null if no registered invariant fits.` | a message written to be acted on |
| Unexpected exception | false | `validate_scenario failed unexpectedly: KeyError: ...` | the same; the run continues and the finding is reviewed |

A model is only offered the tools it could call: `registry.specs(ctx)` lists the tools whose
callers include `llm`, whose stages include the current one and whose `needs` the policy
satisfies. A hosted model without source consent is never shown `get_contract_source` or the
patch tools. The schema sent to the provider is the input model's JSON Schema with references
inlined.

## The tools

`read stages` below means `repository_understanding`, `finding_analysis`, `invariant_mapping`,
`scenario_preparation` and `remediation`.

| Tool | Stages | Caller | Needs |
|---|---|---|---|
| `get_repository_context` | read stages | llm, workflow | function signatures need `source` |
| `get_contract_source` | read stages | llm, workflow | `source` |
| `get_audit_finding` | read stages | llm, workflow | detail fields need `exploit` |
| `get_registered_invariants` | read stages | llm, workflow | callable functions need `source` or `exploit` |
| `analyze_finding` | `finding_analysis` | llm, workflow | |
| `prepare_verification_scenario` | `scenario_preparation`, `scenario_validation` | llm, workflow | |
| `validate_scenario` | `scenario_preparation`, `scenario_validation` | llm, workflow | |
| `execute_verification` | `scenario_preparation`, `zk_execution` | llm, workflow | |
| `generate_zk_proof` | `zk_proving` | **workflow only** | |
| `verify_zk_proof` | `proof_verification` | **workflow only** | |
| `generate_remediation` | `remediation` | llm, workflow | `source` |
| `generate_regression_test` | `remediation` | llm, workflow | `source` |
| `run_regression_test` | `remediation` | llm, workflow | |
| `prepare_report` | `report` | **workflow only** | |

`source` and `exploit` are the two data-policy permissions
([ai-agent.md](ai-agent.md#what-a-hosted-model-is-sent)). They restrict `llm` calls only; the
workflow reads everything, because its results stay on this machine.

### Reading

| Tool | Input | Output |
|---|---|---|
| `get_repository_context` | none | `repo`, `commit`, `setup_contract`, `target_contract`, `files[]`, `contracts[]` (`name`, `kind`, `file`; with `source` also the function signatures, without bodies), `source_readable`, `note` |
| `get_contract_source` | `file` | `file`, `lines`, `source` with line numbers |
| `get_audit_finding` | none | `id`, `title`, `severity`, `category`, `affected[]`; with `exploit`: `description`, `impact`, `exploit_scenario`, `recommendation`, `evidence[]`, `recorded_steps`; without it: `withheld[]` naming the fields left out, and `note` saying why |
| `get_registered_invariants` | none | `invariants[]` (`id`, `name`, `selector`, `tier`, `tier_name`, `doc`), `target_functions[]`, `setup_functions[]` (state-changing signatures a scenario may call; empty for a model allowed neither `source` nor `exploit`), `max_transactions`, `attacker_budget_wei`, `note` |

Two of these return less to a hosted model under the default policy. Function signatures are
derived from the source, so `get_repository_context` gives such a model the names of files and
contracts only. The invariants and their tiers are public (they are registered on-chain and
shown on the request page), but the contracts' callable functions are only needed to plan a
scenario, so `get_registered_invariants` leaves both function lists empty.

`get_contract_source` looks the file up among the snapshot's source files by name. A path that is
not one of them fails with the list of valid files; there is no file system access behind it.

### Analysis

`analyze_finding` takes a `FindingAnalysis` and returns `{accepted, notes[]}`.

| Field | Type | Rule |
|---|---|---|
| `title`, `description`, `root_cause`, `reasoning_summary` | string | required |
| `affected_contracts`, `affected_functions` | string lists | contracts not in the repository are reported back in `notes` |
| `evidence` | string list | optional |
| `recommended_invariant_id` | integer or null | must be an index of the registered pact, otherwise the call fails |
| `proof_eligible` | boolean | true requires `recommended_invariant_id` |
| `confidence` | number 0 to 1 | |

The analysis only suggests an invariant. The binding decision is the next stage's
`InvariantMapping` (`eligibility`: `registered_invariant`, `needs_new_invariant`,
`not_representable` or `human_review`; `invariant_id`; `justification`; `suggested_invariant` as
free text). It is a structured reply, not a tool, and the workflow checks its id against the pact.

### Scenario

`prepare_verification_scenario` takes a `ScenarioPlan`:

```json
{ "invariant_id": 0,
  "rationale": "Become a member with a deposit, then claim the rebate: the pool pays out ETH that is still owed to members.",
  "steps": [
    { "contract": "target", "function": "deposit()", "args": [], "value_wei": "1000000000000000000" },
    { "contract": "target", "function": "claimLoyaltyRebate()", "args": [], "value_wei": "0" } ] }
```

and returns:

```json
{ "prepared": true, "transactions": 2,
  "invariant": { "id": 0, "name": "inv_solvent", "selector": "0x0c6e5d5a", "tier": 4, "tier_name": "critical" },
  "note": "Encoded and stored privately. Call validate_scenario, then execute_verification." }
```

A step names a function by its ABI signature on the pact's `target` or `setup` contract.
Arguments may use `$ACTOR`, `$TARGET` and `$SETUP` for those addresses; integers may be decimal
strings. The handler rejects a plan whose `invariant_id` differs from the mapped invariant, then
`scenario.build` encodes it: an unknown signature, a read-only function, value sent to a
non-payable function, a wrong argument count or an argument that does not fit its type each fail
with a message naming the step. Tuple arguments are not supported. The salt is drawn from the
operating system inside this call. The encoded transactions, the salt and the complete proof
request go to the private bundle; the model gets the count back.

| Tool | Input | Output |
|---|---|---|
| `validate_scenario` | none | `ok`, `issues[]` (`level`: `error` or `warning`, `code`, `message`) |
| `execute_verification` | none | `status`, `statement_holds`, `invariant_before`, `invariant_after`, `error_code`, `steps[]` (per-step success; only with `exploit`), `hint` |

`validate_scenario` checks the stored request against the pact
([audit-workflow.md](audit-workflow.md#scenario-validation)). When the workflow calls it, it also
re-runs `bzprove pact` on the setup to re-derive the target code hash, and stores the result as
`state.validation`.

`execute_verification` validates again and refuses to execute an invalid request. The two callers
get different engines and different consequences:

| | `llm` | `workflow` |
|---|---|---|
| Engine | `native` (the shared executor, milliseconds) | `sp1` (native, then the guest in the SP1 executor; both must agree) |
| Budget | 6 executions per finding | none |
| Sets `zk_status` | no | yes |
| Diagnostics | discarded | stored in the private bundle |

A model's execution is feedback for the model. Only the workflow's own run, in stage
`zk_execution`, moves the finding to `EXECUTION_PASSED`. When the statement does not hold, `hint`
says what to change: the invariant is still true after the scenario, or it was already false
before it.

### Proving and verification

| Tool | Input | Output |
|---|---|---|
| `generate_zk_proof` | `mode`: the proof mode of the request's escrow (`mock` or `groth16`), or `execute` for no proof | `status`, `mode` (what actually ran: `mock`, `groth16` or `none`), `demonstration`, `note` |
| `verify_zk_proof` | none | `status`, `mode`, `cryptographic`, `demonstration`, `note`, `checks[]` (`name`, `passed`, `detail`) |

Both are workflow-only in every stage. `generate_zk_proof` fails unless the status is
`EXECUTION_PASSED`, which only the workflow's execution can set. The artifact, the witness and
the prover metrics go to the private bundle. `verify_zk_proof` is the only place
`PROOF_VERIFIED` or `MOCK_VERIFIED` is set ([audit-workflow.md](audit-workflow.md#proof-statuses)).

### Remediation

| Tool | Input | Output |
|---|---|---|
| `generate_remediation` | `summary`, `root_cause`, `affected_functions[]`, `files[]` (1 to 6 of `path` and full new `content`), `notes` | `applied`, `build_ok`, `files[]`, `build_output` (compiler errors when the build failed) |
| `generate_regression_test` | `path` (under `test/security/`), `test_name`, `content`, `description` | `written`, `build_ok`, `path`, `build_output` |
| `run_regression_test` | none | `fails_on_original`, `passes_on_fixed`, `existing_tests` (`passed`, `total`, `failing[]`, `not_run[]`), `detail` |

These act on two private working copies and are described in
[remediation-workflow.md](remediation-workflow.md). The write rules are enforced by
`WorkingCopy.write`, not by the prompt.

### Report

`prepare_report` (workflow only) returns `{package}`: the structured finding package assembled
by `aiagent/report.py:build_package` from the run state. The tier comes from the pact and the
verification block from the prover's results.

## What a model cannot do

These hold whatever a model writes, because no tool offers the action or the handler refuses it.

| A model cannot | Because |
|---|---|
| Run a command or start a process | there is no shell or "run command" tool. The only processes behind any tool are `bzprove` (through `ZkService`, fixed argument lists, no shell) and `forge` in the run's working copy |
| Generate, verify or approve a proof | `generate_zk_proof` and `verify_zk_proof` are workflow-only |
| Set or change a status | no input model has a status field; statuses are written by handlers from tool results |
| Add an invariant or change a tier | invariants and tiers are read from the pact; an id outside it is rejected by `analyze_finding` and by the mapping check |
| Send raw calldata or call an arbitrary address | plans name functions; only functions of the registered target and setup ABIs can be encoded |
| Reach a network with a scenario | scenarios run only inside `bzprove`'s isolated EVM; nothing sends one to a chain |
| See the witness | no tool returns the salt, calldata, proof bytes, metrics or diagnostics, and `scrub` removes registered secrets from outbound text |
| Read a file outside the snapshot | `get_contract_source` is a lookup among the snapshot's source files |
| Write outside the working copy, or change the audit scope | fixes replace existing files under `src/`, tests are new files under `test/security/`, the rules are applied to the path the file system resolves, and the setup contract's file is protected and compared byte for byte after a patch |
| Use `ffi`, environment, RPC, fork, broadcast or file cheatcodes | written Solidity is scanned by `policy.check_agent_solidity`; the working copy's `foundry.toml` sets `ffi = false` |
| Use a tool from another stage | the stage check runs before the handler |
| Sign or send a transaction, deploy a fix | no tool reaches `marketplace/chain.py`, and nothing in the backend deploys patches |

Prompts ask for good behaviour; none of the rows above depends on a prompt being followed.

## Adding a tool

A tool is a `Tool(...)` entry in `default_registry()`: name, description, input model, output
model, handler `(ctx, args, caller) -> output`, the stages it exists in, and optionally `callers`
(default: both) and `needs`. The existing handlers follow three conventions worth keeping: they
raise `ToolFailed` with a message a model can act on; anything private goes to `ctx.private` and
is added to `ctx.secrets` when it could appear in text; and a status that asserts a result
(executed, proven, verified) is only written by a workflow-only tool or on a `workflow` call. The
one status a model's call sets is `SCENARIO_PREPARED`, which claims nothing.

## Limitations

- The audit trail records names, callers and outcomes. Arguments and results of a call are not
  kept, except through what the handler stores in the run state.
- `tests/test_agent.py` checks the authorization rules (wrong caller, wrong stage, unknown tool,
  invalid input, unregistered invariant) with stand-in models.
