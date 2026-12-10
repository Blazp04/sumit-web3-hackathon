# The finding agent

This document covers the finding agent in `src/breachzero/aiagent/`: what it is for, the ten
stages it runs for each finding, which parts a language model does and which parts code decides,
the statuses a finding can end in, the outcomes that send a finding to a human reviewer, and how
an interrupted run resumes. The model behind the agent is whatever the operator configures (see
[llm-providers.md](llm-providers.md)); the tools it acts through are listed in
[agent-tools.md](agent-tools.md); the surrounding audit job is in
[audit-workflow.md](audit-workflow.md).

## Purpose

An audit produces findings. The agent takes one finding at a time and works out four things:

1. which invariant of the registered pact, if any, demonstrates it (this fixes the reward tier);
2. whether a scenario of ordinary transactions from an outside account takes that invariant from
   true to false in the isolated EVM;
3. whether that execution can be turned into a proof artifact that verifies;
4. what a fix looks like, and whether it holds up when it is compiled and tested.

A finding does not have to be rediscovered. It enters as a `FindingInput` (from the audit
pipeline, a fixture's seed file or an operator) and starts at analysis.

The entry point is `FindingAgent(ctx).run()` in `aiagent/workflow.py`. It is called by
`Marketplace._agent_run` inside a job, with a `RunContext` that holds the finding, the pact, the
repository snapshot, the prover, the data policy and the provider. The run produces two records,
both stored encrypted with the finding:

| Record | Contents |
|---|---|
| `AgentState` | stage records, analysis, mapping, statuses, remediation report, finding package, tool-call audit trail, model usage |
| `PrivateBundle` | scenario plan, encoded scenario and salt, proof request, witness, prover metrics, diagnostics, proof artifact, patch, regression test |

## The ten stages

The order is fixed in `FindingAgent._run`. A model reasons inside a stage; it does not choose
the next one.

| # | Stage | Who works | Result |
|---|---|---|---|
| 1 | `repository_understanding` | code | file and contract outline; flags a snapshot that lacks the pact's setup or target contract |
| 2 | `finding_analysis` | model | a `FindingAnalysis` submitted through `analyze_finding` |
| 3 | `invariant_mapping` | model, one structured call | an `InvariantMapping`; decides the track (`zk` or `attested`) |
| 4 | `scenario_preparation` | model, or the steps recorded with the finding | a function-level plan, encoded and stored privately |
| 5 | `scenario_validation` | code | the request checked against the pact, with a fresh `bzprove pact` run |
| 6 | `zk_execution` | code | `bzprove execute`: did the invariant go from true to false |
| 7 | `zk_proving` | code | `bzprove prove`: a proof artifact |
| 8 | `proof_verification` | code | `bzprove verify` in a separate process plus the backend's own checks |
| 9 | `remediation` | model proposes, code tests | a `RemediationReport` |
| 10 | `report` | code, plus one model-written paragraph | the finding package |

```
repository_understanding
finding_analysis ──── no analysis ────────▶ stages 3-9 skipped, REQUIRES_HUMAN_REVIEW ──┐
invariant_mapping                                                                       │
  ├─ registered_invariant  (track zk)                                                   │
  │     scenario_preparation ─▶ scenario_validation ─▶ zk_execution     up to 3 attempts│
  │        └─ EXECUTION_PASSED ─▶ zk_proving ─▶ proof_verification                      │
  └─ anything else         (track attested)   stages 4-8 skipped                        │
remediation                                                                             │
report ◀────────────────────────────────────────────────────────────────────────────────┘
```

Stages 4 to 6 repeat as one unit, at most `max_scenario_attempts` (3) times. A validation error or
an execution that leaves the invariant true is fed back to the model as the reason for the next
attempt. When the data policy does not let the model see exploit detail, the model does not plan
at all: the reproduction steps recorded with the finding are encoded and tried once, and there
is no second attempt because nobody could revise them.

Remediation runs for an attested finding and for a ZK finding whose status is
`EXECUTION_PASSED`, `PROOF_GENERATED`, `PROOF_VERIFIED` or `MOCK_VERIFIED`. A ZK finding that
was not confirmed gets no fix proposal: there is nothing established to fix. The report stage
always runs, also after a failed analysis.

## What a model does and what code decides

| Decision | Made by | Enforced in |
|---|---|---|
| Order of stages, whether a stage runs | code | `FindingAgent._run` |
| Analysis text, root cause, confidence | model | validated against `FindingAnalysis`; an invariant id outside the pact is rejected by `analyze_finding` |
| Which invariant demonstrates the finding | model proposes | `invariant_mapping` checks the id against the pact; an unregistered id is replaced by `human_review` |
| Reward tier | the pact | `RunContext.invariant()` reads it; no schema lets a model state a tier |
| Scenario steps | model, or recorded steps | `scenario.build` encodes only functions of the registered ABI; the salt is drawn locally |
| Whether the scenario is admissible | code | `scenario.validate` |
| Whether the invariant was violated | `bzprove execute` | only the workflow's own execution (engine `sp1`) sets the status |
| Proof generation and verification | code | `generate_zk_proof` and `verify_zk_proof` are workflow-only |
| Every `ZkStatus` value | tool results | handlers in `tools.py`, `ZkService` in `marketplace/zkprove.py` |
| Patch and regression test text | model | written to a working copy by `RemediationEngine`, with path and policy checks |
| Fix status | code | `RemediationEngine.finalize` re-runs builds, tests and the scenario |
| Finding package | code | `aiagent/report.py:build_package` |
| Summary paragraph | model, then checked | `summary_is_honest`; a template is used when the check fails or no model answers |
| The verification sentence that ends the summary | code | the workflow appends `Verification status: <label>.` whoever wrote the paragraph |

The summary check exists because the summary is the one piece of model prose that reaches the
report. It is deliberately blunt. A text that calls the contract secure or safe, or uses absolutes
such as "guaranteed" or "cannot be exploited", is rejected. For a `MOCK_VERIFIED` finding the
text must say that this was a demonstration or a mock and must not speak of a verified or
confirming proof. For any status other than a verified proof, the text may mention proofs at all
only when it also says there is none. Whatever passes, the authoritative status line is added by
code.

## How a model runs inside a stage

`aiagent/loop.py` has two modes. The stage record's `mode` field says which one ran.

**Tool loop** (`mode: tools`), when the provider reports tool calling. The model gets the stage's
system prompt (`aiagent/prompts.py`), a task, and the tools the registry allows in that stage. It
calls tools and sees their results for up to `max_turns` turns (10 by default, 12 for scenario
preparation, 14 for remediation). The loop ends when the stage's goal is reached in the run state
(for example `state.analysis` is set), or when the model answers without a tool call twice; after
the first such answer it is told once to continue or to say plainly why it cannot. Tool calls in
a reply that was cut off by the output limit are not executed, because their arguments may be
incomplete. Tool results are clipped to 12,000 characters, keeping the head and the tail.

**Structured fallback** (`mode: structured (json_schema | json_object | prompt)`), when the
provider cannot call tools. The read-only tools are called on the model's behalf, with the
model's own permissions, and their output is given to it as context. For each step the model
returns one value of a schema, and that value is submitted through the same tool a tool-calling
model would have used:

| Stage | Schema | Submitted to |
|---|---|---|
| `finding_analysis` | `FindingAnalysis` | `analyze_finding` |
| `scenario_preparation` | `ScenarioPlan` | `prepare_verification_scenario` |
| `remediation` | `RemediationProposal`, then `RegressionTest` | `generate_remediation`, `generate_regression_test` |

In both modes every submission goes through `ToolRegistry.call`, so authorization, validation and
the audit trail are identical. A provider error ends the stage with `mode: failed` and the error
code; the workflow then decides what that means for the finding. Other mode values are
`recorded_steps` (stage 4 without a model), `deterministic` (code-only stages) and `model` (a
report summary that passed the wording check).

The report summary is requested through `provider.stream`. When the provider supports streaming
(`AI_ENABLE_STREAMING`), the text is emitted as `agent.delta` events while it is written, so the
controller's private job feed shows it arriving; otherwise it is one ordinary request. Either
way the complete text is checked before it is kept.

## What a hosted model is sent

Findings about unpatched contracts are sensitive and a hosted model is a third party, so
`aiagent/policy.py` starts from the minimum a model needs to classify a finding. Two categories
widen that. Each needs the operator's switch **and** the controller's consent recorded on the
request (`POST /api/market/controller/{rid}/llm-consent`).

| Data | Reaches a hosted model |
|---|---|
| Finding id, title, severity, category, affected locations | always |
| Names of the repository's files and contracts | always |
| Registered invariants with their tiers, the transaction limit and the scenario budget (public: they are registered on-chain) | always |
| Function signatures of the repository's contracts | only with `source`: they are derived from the source |
| The functions a scenario may call on the target and setup contracts | only with `source` or `exploit` |
| Source files (`get_contract_source`), and with them the patch and regression-test tools | only with `source` |
| Description, impact, reproduction notes, recommendation, evidence, recorded steps | only with `exploit` |
| Per-step success of an execution | only with `exploit` |
| Root cause, fix summary and the human-review notes among the facts for the report summary | only with `exploit`; otherwise the model gets the number of open review points |
| Salt, encoded calldata, proof bytes, prover metrics, execution diagnostics | never, hosted or local |

`source` means `AI_SEND_SOURCE_CONTEXT=true` plus consent `source`; `exploit` means
`AI_SEND_EXPLOIT_CONTEXT=true` plus consent `exploit`. Both variables are described in
[llm-providers.md](llm-providers.md#data-sent-to-the-provider). A provider on a loopback
endpoint and the scripted provider are not third parties (`provider.external` is false), so they
receive everything except the last row.

Under the default a hosted model can still do useful work: it classifies and maps the finding
from its metadata and the registered invariants, without seeing a line of source or a function
signature. The scenario then comes from the recorded steps and runs locally, and remediation is
skipped with the reason stated in `human_review`. The policy in force is stored with the run:

```json
"data_policy": { "provider_external": false, "source_context": true, "exploit_context": true,
                 "witness": false, "notes": [] }
```

The witness is kept from every model in two ways. No tool returns it: a model that prepares a
scenario gets back a transaction count, never calldata. And `scrub` replaces registered secrets
(the salt, calldata longer than a bare selector, proof bytes) with `[redacted]` in every outbound
message and tool result, with or without the `0x` prefix. The list of secrets is rebuilt from the
private bundle when an agent starts, so a resumed run scrubs the same values as the run that
created them.

## Statuses

A stage record is `pending`, `running`, `done`, `skipped` or `failed`. A run is `running`,
`finished` or `failed`. `finished` means the workflow reached its end, not that the finding was
proven; `failed` means an unhandled exception, recorded in `state.error`.

`ZkStatus` (`marketplace/models.py`) says where the finding stands in the ZK workflow:

| Status | Set when | Label in reports |
|---|---|---|
| `NOT_STARTED` | initial; an attested finding stays here | Not verified through the ZK workflow |
| `SCENARIO_PREPARED` | a plan was encoded | Scenario prepared, not executed |
| `EXECUTION_PASSED` | the workflow's `bzprove execute` held and the recomputed public values match | Scenario executed locally, no proof generated |
| `EXECUTION_REJECTED` | validation failed, or `bzprove` rejected the statement | Scenario did not demonstrate the invariant violation |
| `PROVING` | just before `bzprove prove` starts | Proof generation in progress |
| `PROOF_GENERATED` | an artifact exists, nothing is verified | Proof generated, not verified yet |
| `PROOF_VERIFIED` | a Groth16 artifact passed every check | Groth16 proof verified |
| `MOCK_VERIFIED` | a mock artifact passed every check | Demonstration only: mock artifact, not a cryptographic proof |
| `PROOF_FAILED` | a verification check failed, verification could not run, or `bzprove prove` reported `E_PROVING_FAILED` | Proof verification failed |
| `REQUIRES_HUMAN_REVIEW` | the workflow could not reach a result on its own | Needs human review |

`MOCK_VERIFIED` and `PROOF_VERIFIED` are separate terminal states on purpose; see
[audit-workflow.md](audit-workflow.md#proof-statuses). The fix statuses are in
[remediation-workflow.md](remediation-workflow.md#the-status-ladder).

A trimmed state of a finished run (the attested finding of the demo fixture, scripted provider;
six more stage records and several fields are left out):

```json
{
  "run_id": "run-2745616425a7", "finding_id": "f-27d26d41e182", "status": "finished",
  "track": "attested", "zk_status": "NOT_STARTED",
  "stages": [
    { "name": "repository_understanding", "status": "done", "mode": "deterministic",
      "detail": "2 files, 2 contracts; target DemoCommunityVault, setup DemoVaultSetup" },
    { "name": "finding_analysis", "status": "done", "mode": "tools", "provider": "scripted",
      "model": "scripted-playbook", "detail": "confidence 0.80; proof eligible: False" },
    { "name": "invariant_mapping", "status": "done", "mode": "structured (json_schema)",
      "detail": "not_representable" },
    { "name": "scenario_preparation", "status": "skipped",
      "detail": "no registered invariant demonstrates this finding (attested path)" }
  ],
  "human_review": ["no fix proposed: A change here is a design decision for the maintainers (for example a timelock). I am not proposing a patch."],
  "llm": { "provider": "scripted", "model": "scripted-playbook", "scripted": true, "calls": 6,
           "failed": 0, "input_tokens": 4281, "output_tokens": 174,
           "estimated_cost_usd": 0.0, "cost_complete": true }
}
```

## Outcomes that need a human

The agent never guesses past a gap. Each of these appends a reason to `state.human_review`; the
private findings list shows the count as `needs_review`.

| Situation | Effect on the finding |
|---|---|
| The snapshot lacks the pact's setup or target contract | flagged, run continues |
| No analysis: provider error, or the model submitted nothing valid | stages 3 to 9 skipped, `REQUIRES_HUMAN_REVIEW` |
| Invariant mapping failed with a provider error | track `attested`, `REQUIRES_HUMAN_REVIEW` |
| The model named an invariant that is not registered | mapping replaced by `human_review`, track `attested` |
| Mapping is `needs_new_invariant` | track `attested`; the suggested property is recorded for the project, never registered |
| Mapping is `human_review` | track `attested`, `REQUIRES_HUMAN_REVIEW` |
| No scenario could be prepared (policy, no recorded steps, nothing usable from the model) | `REQUIRES_HUMAN_REVIEW`, validation and execution skipped |
| Execution could not run, or the prover's public values do not match the pact | `REQUIRES_HUMAN_REVIEW` |
| No attempt violated the invariant | stays `EXECUTION_REJECTED`, recorded as unproven |
| A proof was requested and could not be produced on this machine | stays `EXECUTION_PASSED`, with the prover's reason |
| `bzprove prove` ran and ended without an artifact | the prover's own outcome: `PROOF_FAILED`, `EXECUTION_REJECTED` or `REQUIRES_HUMAN_REVIEW` |
| Verification failed or could not run | `PROOF_FAILED`; the artifact must not be used |
| No fix: source may not be shared, the model declined, or nothing compiled | fix status `none` |
| The fix is not fully tested | fix status `proposed`, open points listed |
| Unhandled exception | run `failed` |

`not_representable` is not on this list. A finding that is not a state property (a trust
assumption, gas cost, missing events) follows the attested path as a normal outcome.

## Resume

`ctx.save()` writes the state and the private bundle to the vault at the start and end of every
stage and after each round of tool calls. A job that died leaves that record behind. Starting the
agent for the same finding again (`POST /api/market/findings/{rid}/{fid}/run`, or the audit job)
loads it when the stored run is not `finished`, and each stage decides for itself:

| Stage | On resume |
|---|---|
| `repository_understanding` | skipped when its record is `done` |
| `finding_analysis`, `invariant_mapping` | skipped when the record is `done` and the result is stored |
| scenario stages 4 to 6 | skipped as a unit when `zk_execution` completed and the encoded request is stored; otherwise started over |
| `zk_proving` | runs when the status is `EXECUTION_PASSED` and no artifact is stored |
| `proof_verification`, `remediation` | skipped when the record is `done` or `skipped` |
| `report` | always rebuilt from the state |

The scenario, its salt and therefore the exploit commitment are the stored ones, so a resumed run
proves the same statement. A run whose stored status is `finished` is not resumed: starting the
agent again begins a new run with a new scenario.

## Limitations

- What was verified: the workflow is exercised end to end with stand-in models
  (`tests/test_agent.py`, `tests/test_market_e2e.py`), with the real `bzprove` and `forge`. The
  adapters are tested against a mock transport (`tests/test_llm.py`). The agent has not been run
  against a live model: there was no API key in the test environment. How well a given model
  analyses, plans and patches is therefore not measured here. Every proof in the tests is a mock
  artifact.
- Resume re-enters proving and verification only while the status is `EXECUTION_PASSED`. A run
  interrupted after `bzprove prove` started (`PROVING`) or after the artifact was stored
  (`PROOF_GENERATED`) finishes its remaining stages on resume without verifying, and the finding
  keeps that status. Starting the agent once more then begins a fresh run.
- A model's own `execute_verification` calls are budgeted per finding (6), not per attempt.
- The audit job processes findings one after another, in the order they were stored.
