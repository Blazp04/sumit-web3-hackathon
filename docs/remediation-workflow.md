# Remediation workflow

This document covers what happens to a fix: the isolated working copies a patch is applied to,
the rules a patch and its regression test must obey, what has to be true before a fix is called
"locally tested", why the setup contract and its invariants cannot be touched, and the status
ladder from `proposed` to `verified_across_deployments` with who may move a fix along it.
BreachZero proposes and tests fixes. It never deploys one. The code is
`src/breachzero/aiagent/remediation.py` and `sources.py`, and the fix lifecycle methods of
`src/breachzero/marketplace/service.py`.

## When remediation runs

Remediation is stage 9 of the finding agent ([ai-agent.md](ai-agent.md#the-ten-stages)). It runs
for an attested finding, and for a ZK finding whose scenario at least passed execution. It is
skipped, with the reason recorded for a human, when the data policy does not allow source code to
be sent to a hosted model: a fix cannot be written without reading the code.

## Isolated working copies

A patch is only ever applied to private Foundry projects built from the audited snapshot. They
exist for the length of one agent run.

```
runs/market/work/<finding id>/
  original/    the audited sources, untouched        foundry.toml  src/  test/  lib/ -> vendor/
  fixed/       a copy of original with the patch applied
```

When the run ends, successfully or not, the directory is deleted. By then the patch and the
regression test are in the vault; the working copies would only be a second, unencrypted copy.

**Snapshot.** `load_snapshot` reads the Solidity sources once, at the pinned commit:

| Repository | Read from |
|---|---|
| `fixture:<id>` | the fixture's files in this repository (`contracts/src/demo/` for `demo-vault`) |
| a local directory | `src/` (or `contracts/`) and `test/`, only when the directory is under an allowed root: `BREACHZERO_REPO_ROOTS` (path-separated list), default `examples/` and `runs/market/repos/` |
| `https://github.com/...` or `https://gitlab.com/...` | a shallow fetch of exactly the pinned commit hash, only with `BREACHZERO_ALLOW_GIT=true` |

Files over 400 kB and anything under `lib`, `node_modules`, `out` or `cache` are ignored. A
repository is untrusted input: symbolic links are never followed, and a file must resolve to a
place inside the repository, so a link named `Something.sol` that points at a key file is not
read.

**Working copy.** `WorkingCopy.create` writes the sources and the project's own tests into a
directory with mode 0700 and generates its `foundry.toml`:

- `ffi = false`, file-system cheatcodes limited to reading `./src` and `./test`, no RPC endpoints;
- `forge-std` and OpenZeppelin linked from this repository's `vendor/`;
- the compiler settings of the audited build (`solc_version`, `evm_version`, optimizer, `via_ir`,
  metadata settings), read from the fixture's or the repository's own `foundry.toml`.

The last point matters because `targetCodeHash` depends on compiler settings. When the baseline is
first built, the setup contract's creation code is compared with the one registered in the pact.

The project's own tests run in the working copy, so they get the same policy scan as
agent-written code. A test file that fails the scan (one that reads the environment or the
network, for example) is left out, not executed, and is listed in the report as
`existing_tests.not_run`. `forge` itself is started with an environment from which RPC URLs,
private keys, mnemonics and every `BREACHZERO_*`, `AI_*`, provider and database variable have
been removed.

Nothing is written back to the project's repository, and no step deploys anything.

## Rules for a patch and a test

Every write by the agent goes through `WorkingCopy.write`. A write is refused unless all of these
hold:

| Rule | Fix file | Regression test |
|---|---|---|
| Path is a plain `.sol` path inside the copy, no `..`, not under `lib/`, not a link | yes | yes |
| Location | under `src/` | under `test/security/` |
| The file | must already exist: a fix replaces existing files | must not exist yet |
| Not the file that declares the pact's setup contract | yes | |
| At most 400,000 bytes | yes | yes |
| Passes `policy.check_agent_solidity` | yes | yes |

`check_agent_solidity` rejects the cheatcodes that could reach outside the sandbox (`ffi`,
environment, RPC and fork, broadcast, file and HTTP cheatcodes), a direct reference to the
cheatcode address, and any URL. A proposal carries the complete new contents of one to six files.

Every rule is applied to the path the file system will actually use, not to the string that was
sent: `src/./Setup.sol`, `src//Setup.sol` and, on a case-insensitive disk, `src/setup.sol` all
name the same file as `src/Setup.sol`.

**Why the setup contract is protected.** The setup contract and its `inv_*` functions are the
audit scope: they define what is being checked. A patch that could edit them could "pass" by
redefining the check. `RemediationEngine` therefore marks the setup contract's file as protected,
compares it byte for byte with the original after every patch, and accepts the scenario re-check
below only when the fixed build has the same invariants as the pact, by hash.

## The steps

| Step | Tool | What the engine does |
|---|---|---|
| Propose | `generate_remediation` | makes a fresh `fixed` copy, writes the files, compiles. Records the summary, root cause, notes and a per-file unified diff. Status `proposed` if it compiles, else `none` with the compiler errors returned to the model |
| Write a test | `generate_regression_test` | writes the test into both copies; it must compile against both or it is removed again |
| Run | `run_regression_test` | runs the named test on `original` and on `fixed`, then every test on `fixed` |
| Decide | none (`RemediationEngine.finalize`) | after the model's turn ends, runs whatever has not been run and sets the status |

The regression test must assert the **safe** behaviour, so it fails while the issue exists and
passes once it is fixed. A model can call the tools repeatedly: a new patch starts a new `fixed`
copy and keeps the test already written.

The last step is the point of the design. Whatever the model reported, `finalize` establishes the
status from what was actually run.

## What "locally tested" requires

A fix is `locally_tested` only when every line holds, each established by running something:

| Requirement | Established by |
|---|---|
| The fixed project compiles | `forge build` in `fixed/` |
| The project's existing tests still pass | `forge test` in `fixed/`, excluding the new test file |
| A regression test exists, fails on the original and passes on the fix | the same test run in `original/` and `fixed/` |
| Every registered invariant still holds right after the unchanged setup | `bzprove pact` on the fixed build |
| The original verification scenario no longer violates the invariant | `bzprove execute` on the fixed build is rejected with `E_INVARIANT_NOT_VIOLATED` |

For the last two, the engine takes the finding's stored proof request, replaces the setup
initcode with the setup contract's creation code from the fixed build, and runs it. The
scenario, the invariants and the environment are unchanged. The fixed build's target code hash is
kept as `new_target_code_hash`.

Anything missing leaves the status at `proposed`, with the open points in `problems`. A trimmed
report of a tested fix (the access-control finding of the demo fixture):

```json
{ "status": "locally_tested",
  "summary": "Restrict setFeeRecipient() to the owner.",
  "root_cause": "setFeeRecipient() was callable by any account.",
  "notes": "Uses the existing onlyOwner modifier. No interface change.",
  "files": ["src/DemoCommunityVault.sol"],
  "diff": [{ "file": "src/DemoCommunityVault.sol", "added": 1, "removed": 1, "lines": ["@@ -77,7 +77,7 @@", "..."] }],
  "build_ok": true,
  "existing_tests": { "passed": 0, "total": 0, "failing": [], "not_run": [] },
  "regression_test": { "path": "test/security/FeeRecipientAccess.t.sol",
                       "test_name": "test_outsiderCannotChangeFeeRecipient",
                       "fails_on_original": true, "passes_on_fixed": true },
  "scenario_recheck": { "ran": true, "invariants_hold_after_setup": true,
                        "execution_status": "EXECUTION_REJECTED", "invariant_before": "holds",
                        "invariant_after": "holds", "error_code": "E_INVARIANT_NOT_VIOLATED",
                        "scenario_no_longer_violates": true },
  "new_target_code_hash": "0x141b5b0646e2db7527b70c948bcf21937a525514bb799e7c1c5411eae64e227a",
  "problems": [], "provider": "scripted", "model": "scripted-playbook" }
```

`existing_tests` is 0 of 0 here because the fixture ships no tests of its own.

A model may also decline to patch. The demo fixture's third finding (fee changes without a delay)
is a design decision, and the answer "I am not proposing a patch" is recorded as fix status `none`
with a note for a human. That is an outcome, not a failed stage.

## The status ladder

```
none ──▶ proposed ──▶ locally_tested ──▶ controller_approved ──▶ deployed ──▶ verified_across_deployments
              └──────────────┴──────────▶ rejected
        set by the engine                 set by people, one step at a time
```

| Status | Meaning | Who sets it | How |
|---|---|---|---|
| `none` | no fix, or nothing that compiles | the engine | |
| `proposed` | a patch compiles; not everything above holds | the engine | |
| `locally_tested` | everything above holds | the engine | |
| `controller_approved` | the controller accepted the patch | the request's verified controller | `POST /api/market/findings/{rid}/{fid}/fix-review` `{"approve": true, "note": "..."}` |
| `rejected` | the controller declined it | the controller | the same route with `"approve": false` |
| `deployed` | the controller reports having deployed it | the controller | `POST .../{fid}/deployed` `{"chain_id": 31337, "address": "0x...", "tx": "0x..."}` |
| `verified_across_deployments` | the bytecode at every registered deployment equals the fixed build | the backend's check, asked for by the controller or an operator | `POST .../{fid}/verify-deployments` |

Rules the service enforces:

- **Review** is possible only from `proposed` or `locally_tested` (`409` otherwise). The decision
  is stored with who made it, when, their note, and whether the fix was tested at that moment
  (`fix_review.tested`). An operator cannot approve a fix; the route answers `403`.
- **Deployed** is possible only after approval (`409` otherwise). The address is added to the
  request's `deployments`. This is the controller's statement; nothing is checked yet.
- **Verify** hashes the code at each registered deployment and compares it with
  `new_target_code_hash`. A deployment on a chain the backend has no RPC for counts as not
  matching. Only when there is at least one deployment and all match does a `deployed` fix become
  `verified_across_deployments`; otherwise the status stays and the response lists each check.
- **Re-runs do not undo people.** If the agent runs again for the finding, a status of
  `controller_approved`, `deployed`, `verified_across_deployments` or `rejected` is kept.

The shape of a `verify-deployments` answer, here for a controller who registered the address of
the unpatched vault (trimmed):

```json
{ "fix_status": "deployed",
  "expected_code_hash": "0x1e2ddf3605e06b0240041306fa9431b7c947d6733977734f3abcf8a97c110a00",
  "deployments": [{ "chain_id": 31337, "address": "0x61c36a8d610163660E21a8b7359e1Cac0C9133e1",
                    "ok": false,
                    "code_hash": "0x2ced47df114a06bf4891e5a39158ca64ff026054c730772e3fb49779bcf529c1",
                    "detail": "bytecode differs from the fixed build" }],
  "all_match": false }
```

The fix status feeds one disclosure requirement: where a deployed target exists and the request
asks for it, a finding is published only once its fix is `deployed` or
`verified_across_deployments`, or the controller has recorded that it will not be fixed
([disclosure-policy.md](disclosure-policy.md#requirements-for-publishing-a-finding)).

## Nothing is deployed by BreachZero

There is no code in the backend that deploys a patch, and no tool that could. The proposal is
kept in the vault: the full new file contents and the regression test in the finding's private
bundle, and the diff in the technical report. The controller reads it through
`GET /api/market/findings/{rid}/{fid}/private` (`patch`, `regression_test`, `state.remediation`),
reviews it, builds it themselves and deploys it with their own process and keys. The backend's
part ends at comparing bytecode. The end-to-end test does exactly that: it applies the returned
patch to a fresh copy of the sources, builds it, deploys the result from the controller's account
and only then asks for the comparison.

## Limitations

- "Locally tested" means tested in an isolated working copy against the registered invariants and
  one scenario. It does not show the absence of other issues, and it says nothing about a
  deployed contract until the deployment check passes.
- An attested finding has no verification scenario to re-run, so its fix can reach `proposed` at
  most.
- Each fix is built on the audited snapshot alone. A deployment that combines several fixes has a
  bytecode that matches none of the per-finding builds, and the `deployments` list is shared by
  all findings of a request. `verified_across_deployments` is therefore reachable when one fix is
  deployed on its own; `deployed` is what disclosure needs.
- The comparison is on runtime bytecode. A contract whose runtime code embeds constructor values
  has to be deployed with the values the setup contract uses to match.
- If the working copy does not reproduce the registered setup bytecode (different compiler
  settings or sources than the pact), that is listed in `problems`; it does not by itself hold
  the status back.
- Deployments on chains other than the backend's own cannot be verified.
- The tested end-to-end path used the scripted provider's canned patches for the demo fixture
  (`tests/test_market_e2e.py`, `tests/test_agent.py`).
