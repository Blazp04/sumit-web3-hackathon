//! Implementation of the `bzprove` subcommands.

use std::{
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{hex, B256};
use alloy_sol_types::SolType;
use bz_zk_lib::{
    executor::{Evaluation, InvariantValue},
    hashing::{finding_leaf, MerkleTree},
    request::ProofRequest,
    GuestInput, PublicValues, StatementError,
};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    artifact::{mock_seal, ProofArtifact, ProofMode, PublicFields},
    demo,
    env::{self, resource_usage},
    error::{CliError, CliResult},
    prover, Engine, ModeArg,
};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> CliResult<T> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| CliError::input("E_IO", format!("cannot read {}: {e}", path.display())))?;
    serde_json::from_str(&text)
        .map_err(|e| CliError::input("E_INVALID_JSON", format!("{}: {e}", path.display())))
}

fn write_json(path: &Path, value: &impl Serialize, private: bool) -> CliResult<()> {
    let io = |e: std::io::Error| CliError::input("E_IO", format!("cannot write {}: {e}", path.display()));
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(io)?;
    }
    let text = serde_json::to_string_pretty(value).expect("JSON values always serialise") + "\n";
    #[cfg(unix)]
    if private {
        use std::{
            io::Write,
            os::unix::fs::{OpenOptionsExt, PermissionsExt},
        };
        // Created owner-only from the first byte. An existing file keeps its old mode when
        // opened, so it is tightened (while still empty after the truncation) before the write.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(io)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(io)?;
        return file.write_all(text.as_bytes()).map_err(io);
    }
    std::fs::write(path, text).map_err(io)
}

/// Marker attached to every block of output that describes the shape of a private scenario.
const PRIVATE_NOTE: &str =
    "PRIVATE: describes the shape of the scenario. Keep it out of logs, reports and public pages.";

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("proof");
    path.with_file_name(format!("{stem}.{suffix}.json"))
}

fn fresh_salt() -> CliResult<B256> {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt)
        .map_err(|e| CliError::environment("E_RANDOM", format!("OS randomness unavailable: {e}")))?;
    Ok(B256::from(salt))
}

/// Loads a request and makes sure its scenario has a salt. Returns whether one was generated.
fn load_request_with_salt(path: &Path) -> CliResult<(ProofRequest, bool)> {
    let mut request: ProofRequest = read_json(path)?;
    request.check_schema()?;
    let scenario = request
        .scenario
        .as_mut()
        .ok_or_else(|| CliError::input("E_MISSING_SCENARIO", "request has no `scenario`"))?;
    let generated = scenario.salt.is_none();
    if generated {
        scenario.salt = Some(fresh_salt()?);
    }
    Ok((request, generated))
}

fn label(value: InvariantValue) -> &'static str {
    match value {
        InvariantValue::Holds => "holds",
        InvariantValue::Violated => "violated",
        InvariantValue::Indeterminate => "indeterminate",
    }
}

fn encode_public_values(pv: &PublicValues) -> Vec<u8> {
    <PublicValues as SolType>::abi_encode(pv)
}

/// Native evaluation that turns "the statement does not hold" into a structured error carrying
/// both invariant values.
fn evaluate_native(input: &GuestInput) -> CliResult<Evaluation> {
    let evaluation = bz_zk_lib::evaluate(input)?;
    if evaluation.statement_holds() {
        return Ok(evaluation);
    }
    let error = if evaluation.before != InvariantValue::Holds {
        StatementError::InvariantNotInitiallyTrue { id: input.invariantId, value: evaluation.before }
    } else {
        StatementError::InvariantNotViolated { id: input.invariantId, value: evaluation.after }
    };
    Err(CliError::from(error).with_details(json!({
        "invariantId": input.invariantId,
        "invariantBefore": label(evaluation.before),
        "invariantAfter": label(evaluation.after),
    })))
}

fn merge(target: &mut Value, extra: Value) {
    if let (Some(target), Value::Object(extra)) = (target.as_object_mut(), extra) {
        target.extend(extra);
    }
}

fn public_json(public_values: &[u8]) -> CliResult<Value> {
    let decoded = crate::artifact::decode_public_values(public_values)?;
    let fields = PublicFields::from_public_values(&decoded)?;
    let mut value = serde_json::to_value(&fields).expect("serialisable");
    merge(
        &mut value,
        json!({
            "findingLeaf": finding_leaf(fields.exploit_commitment, fields.invariant_id),
            "publicValues": hex::encode_prefixed(public_values),
        }),
    );
    Ok(value)
}

// ---------------------------------------------------------------------------------- execute

pub fn execute(input: &Path, engine: Engine) -> CliResult<Value> {
    let (request, salt_generated) = load_request_with_salt(input)?;
    let guest_input = request.guest_input()?;
    let started = Instant::now();

    let native = match engine {
        Engine::Sp1Only => None,
        _ => Some(evaluate_native(&guest_input)?),
    };
    let native_pv = native.as_ref().map(|e| encode_public_values(&e.public_values(&guest_input)));

    let execution = match engine {
        Engine::Native => None,
        _ => Some(prover::execute(&guest_input)?),
    };
    if let (Some(execution), Some(native_pv)) = (&execution, &native_pv) {
        if &execution.public_values != native_pv {
            return Err(CliError::environment(
                "E_ENGINE_MISMATCH",
                "the SP1 guest and the native executor committed different public values",
            ));
        }
    }
    let public_values = execution
        .as_ref()
        .map(|e| e.public_values.clone())
        .or(native_pv)
        .expect("one engine always runs");

    let mut out = json!({
        "success": true,
        "command": "execute",
        "mode": "execute",
        "engine": match engine {
            Engine::Sp1 => "sp1",
            Engine::Sp1Only => "sp1-only",
            Engine::Native => "native",
        },
        "cryptographic": false,
        "proof": Value::Null,
        "statementHolds": true,
        // A successful run means the invariant was true after setup and false after the scenario.
        "invariantBefore": "holds",
        "invariantAfter": "violated",
        "saltGenerated": salt_generated,
        "programVKey": match engine {
            Engine::Native => Value::Null,
            _ => json!(prover::program_vkey()?),
        },
    });
    merge(&mut out, public_json(&public_values)?);

    // Private diagnostics: they describe the shape of the scenario and must not be published.
    let mut diagnostics =
        json!({ "visibility": PRIVATE_NOTE, "durationMs": started.elapsed().as_millis() as u64 });
    if let Some(execution) = &execution {
        merge(
            &mut diagnostics,
            json!({
                "cycles": execution.cycles,
                "proverGas": execution.prover_gas,
                "syscalls": execution.syscalls,
            }),
        );
    }
    if let Some(native) = &native {
        merge(
            &mut diagnostics,
            json!({
                "setupAddress": native.setup.setup,
                "targetAddress": native.setup.target,
                "setupGasUsed": native.setup.setup_gas_used,
                "transactions": native.transactions.iter().map(|tx| json!({
                    "success": tx.success,
                    "gasUsed": tx.gas_used,
                })).collect::<Vec<_>>(),
            }),
        );
    }
    out["diagnostics"] = diagnostics;
    Ok(out)
}

// ---------------------------------------------------------------------------------- prove

pub fn prove(
    mode: ModeArg,
    input: &Path,
    output: Option<PathBuf>,
    witness_out: Option<PathBuf>,
    metrics_out: Option<PathBuf>,
    force: bool,
) -> CliResult<Value> {
    let (request, salt_generated) = load_request_with_salt(input)?;
    if salt_generated && witness_out.is_none() {
        return Err(CliError::input(
            "E_WITNESS_OUT_REQUIRED",
            "the request has no salt; pass --witness-out so the freshly drawn salt is kept, \
             otherwise the commitment could never be opened",
        ));
    }
    let metrics_path = metrics_out.or_else(|| output.as_deref().map(|p| with_suffix(p, "metrics")));
    // The artifact is public, the witness and the metrics are not: they must be different files.
    let paths = [output.as_deref(), witness_out.as_deref(), metrics_path.as_deref()];
    for (i, a) in paths.iter().enumerate() {
        for b in &paths[i + 1..] {
            if a.is_some() && a == b {
                return Err(CliError::input(
                    "E_INVALID_INPUT",
                    "--output, --witness-out and --metrics-out must be three different files",
                ));
            }
        }
    }
    let guest_input = request.guest_input()?;
    let started = Instant::now();

    // Cheap native check first: no point starting a prover for a statement that does not hold.
    let native = evaluate_native(&guest_input)?;
    let native_pv = encode_public_values(&native.public_values(&guest_input));

    let (artifact, cycles, environment) = match mode {
        ModeArg::Mock => {
            // The guest ELF really executes; only the cryptographic proof is replaced by a seal.
            let execution = prover::execute(&guest_input)?;
            if execution.public_values != native_pv {
                return Err(CliError::environment(
                    "E_ENGINE_MISMATCH",
                    "the SP1 guest and the native executor committed different public values",
                ));
            }
            let vkey = prover::program_vkey()?;
            let seal = mock_seal(vkey, &execution.public_values);
            let artifact = ProofArtifact::new(
                ProofMode::Mock,
                vkey,
                execution.public_values,
                seal,
                prover::SP1_SDK_VERSION,
                prover::circuit_version(),
                now(),
            )?;
            (artifact, Some(execution.cycles), None)
        }
        ModeArg::Groth16 => {
            let environment = env::detect();
            if !environment.groth16_feasible && !force {
                return Err(CliError::environment(
                    "E_PROVER_UNAVAILABLE",
                    "this machine does not meet the requirements for a local SP1 Groth16 proof; \
                     no proof was generated (use --force to try anyway, or run on suitable hardware)",
                )
                .with_details(serde_json::to_value(&environment).expect("serialisable")));
            }
            let proof = prover::prove_groth16(&guest_input)?;
            if proof.public_values != native_pv {
                return Err(CliError::environment(
                    "E_ENGINE_MISMATCH",
                    "the proof commits to different public values than the native executor",
                ));
            }
            // Independent check with the stand-alone verifier, mirroring the Solidity contract.
            prover::verify_groth16(&proof.proof, &proof.public_values, proof.program_vkey).map_err(
                |e| CliError::environment("E_PROVING_FAILED", format!("fresh proof failed verification: {e}")),
            )?;
            let artifact = ProofArtifact::new(
                ProofMode::Groth16,
                proof.program_vkey,
                proof.public_values,
                proof.proof,
                prover::SP1_SDK_VERSION,
                prover::circuit_version(),
                now(),
            )?;
            (artifact, None, Some(environment))
        }
    };

    // The witness goes to disk first. If that fails after a long proving run, no public artifact
    // exists for a commitment whose salt was lost.
    if let Some(path) = &witness_out {
        let scenario = request.scenario.as_ref().expect("checked above");
        write_json(
            path,
            &json!({
                "warning": "PRIVATE. Opens the exploitCommitment. Never publish before disclosure.",
                "requestId": artifact.public.request_id.to_string(),
                "invariantId": artifact.public.invariant_id,
                "exploitCommitment": artifact.public.exploit_commitment,
                "scenario": scenario,
            }),
            true,
        )?;
    }
    let metrics = json!({
        "warning": "PRIVATE. Execution metadata leaks the shape of the scenario.",
        "mode": artifact.mode.as_str(),
        "durationMs": started.elapsed().as_millis() as u64,
        "cycles": cycles,
        "resources": resource_usage(),
        "environment": environment,
        "finishedAt": now(),
    });
    match &metrics_path {
        Some(path) => write_json(path, &metrics, true)?,
        None => eprintln!("bzprove prove: metrics (private) {metrics}"),
    }
    if let Some(path) = &output {
        write_json(path, &artifact, false)?;
    }

    let mut out = serde_json::to_value(&artifact).expect("serialisable");
    merge(
        &mut out,
        json!({
            "command": "prove",
            "output": output,
            "saltGenerated": salt_generated,
        }),
    );
    Ok(out)
}

// ---------------------------------------------------------------------------------- verify

pub fn verify(input: &Path, allow_mock: bool, output: Option<PathBuf>) -> CliResult<Value> {
    let artifact: ProofArtifact = read_json(input)?;
    let record_path = output.unwrap_or_else(|| with_suffix(input, "verification"));

    let outcome = (|| -> CliResult<&'static str> {
        artifact.check_consistency()?;
        let expected_vkey = prover::program_vkey()?;
        if artifact.program_vkey != expected_vkey {
            return Err(CliError::rejected(
                "E_VKEY_MISMATCH",
                format!(
                    "artifact was made for program vkey {}, this build of the guest has {expected_vkey}",
                    artifact.program_vkey
                ),
            ));
        }
        match artifact.mode {
            ProofMode::Mock => {
                if !allow_mock {
                    return Err(CliError::rejected(
                        "E_MOCK_NOT_ACCEPTED",
                        "this is a mock artifact, not a proof; pass --allow-mock to check its integrity only",
                    ));
                }
                if artifact.proof.as_ref() != mock_seal(artifact.program_vkey, &artifact.public_values) {
                    return Err(CliError::rejected("E_INVALID_PROOF", "mock seal does not match the public values"));
                }
                Ok("mock seal (integrity only, no cryptographic guarantee)")
            }
            ProofMode::Groth16 => {
                prover::verify_groth16(&artifact.proof, &artifact.public_values, artifact.program_vkey)
                    .map_err(|e| CliError::rejected("E_INVALID_PROOF", format!("Groth16 verification failed: {e}")))?;
                Ok("sp1-verifier 6.10.0 Groth16 (same check as SP1VerifierGroth16.sol v6.1.0)")
            }
        }
    })();

    let verified = outcome.is_ok();
    let cryptographic = verified && artifact.mode == ProofMode::Groth16;
    let mut record = json!({
        "schemaVersion": 1,
        "verified": verified,
        "cryptographic": cryptographic,
        "mode": artifact.mode.as_str(),
        "programVKey": artifact.program_vkey,
        "publicValuesSha256": B256::from_slice(&Sha256::digest(&artifact.public_values)),
        "proofSha256": B256::from_slice(&Sha256::digest(&artifact.proof)),
        "artifact": input,
        "checkedAt": now(),
    });
    match &outcome {
        Ok(verifier) => record["verifier"] = json!(verifier),
        Err(error) => record["error"] = json!({ "code": error.code, "message": error.message }),
    }
    // Persist the result whether or not verification succeeded.
    write_json(&record_path, &record, false)?;
    outcome?;

    let mut out = json!({
        "success": true,
        "command": "verify",
        "verificationRecord": record_path,
    });
    merge(&mut out, record);
    merge(&mut out, serde_json::to_value(&artifact.public).expect("serialisable"));
    Ok(out)
}

// ---------------------------------------------------------------------------------- vkey / pact

pub fn vkey() -> CliResult<Value> {
    Ok(json!({
        "success": true,
        "command": "vkey",
        "programVKey": prover::program_vkey()?,
        "elfSha256": prover::elf_sha256(),
        "sp1Version": prover::SP1_SDK_VERSION,
        "circuitVersion": prover::circuit_version(),
        "groth16VerifierSelector": hex::encode_prefixed(prover::groth16_selector()),
        "mockProofPrefix": hex::encode_prefixed(crate::artifact::mock_proof_prefix()),
    }))
}

pub fn pact(input: &Path) -> CliResult<Value> {
    let request: ProofRequest = read_json(input)?;
    let statement = request.statement_input()?;
    let (report, values) = bz_zk_lib::inspect_setup(&statement)?;
    let all_hold = values.iter().all(|v| *v == InvariantValue::Holds);
    let invariants: Vec<Value> = request
        .invariant
        .specs
        .iter()
        .zip(&values)
        .enumerate()
        .map(|(id, (spec, value))| {
            json!({
                "id": id,
                "selector": spec.selector,
                "tier": spec.tier,
                "name": spec.name,
                "value": label(*value),
            })
        })
        .collect();
    let out = json!({
        "success": all_hold,
        "command": "pact",
        "setupHash": report.setup_hash,
        "invariantsHash": report.invariants_hash,
        "targetCodeHash": report.target_code_hash,
        "setupAddress": report.setup,
        "targetAddress": report.target,
        "allInvariantsHold": all_hold,
        "invariants": invariants,
    });
    if !all_hold {
        return Err(CliError::rejected(
            "E_INVARIANT_NOT_INITIALLY_TRUE",
            "at least one registered invariant does not hold right after setup",
        )
        .with_details(out));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------- findings tree

fn random_index(bound: usize) -> CliResult<usize> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|e| CliError::environment("E_RANDOM", format!("OS randomness unavailable: {e}")))?;
    Ok((u64::from_le_bytes(bytes) % bound as u64) as usize)
}

pub fn findings_tree(findings: &[String], size: usize, output: Option<PathBuf>) -> CliResult<Value> {
    if !size.is_power_of_two() || size < 2 || size > 1024 {
        return Err(CliError::input("E_INVALID_INPUT", "--size must be a power of two between 2 and 1024"));
    }
    if findings.len() > size {
        return Err(CliError::input("E_INVALID_INPUT", "more findings than leaves"));
    }
    let mut parsed = Vec::with_capacity(findings.len());
    for text in findings {
        let bad = || CliError::input("E_INVALID_INPUT", format!("`{text}` is not <commitment>:<invariantId>"));
        let (commitment, id) = text.split_once(':').ok_or_else(bad)?;
        let commitment: B256 = commitment.parse().map_err(|_| bad())?;
        let id: u32 = id.parse().map_err(|_| bad())?;
        parsed.push((commitment, id));
    }

    // Every slot starts as a random filler; real findings then replace random distinct slots.
    // The result has the same shape whether the audit found zero findings or many.
    let mut leaves = Vec::with_capacity(size);
    for _ in 0..size {
        leaves.push(fresh_salt()?);
    }
    let mut slots: Vec<usize> = (0..size).collect();
    let mut placed = Vec::with_capacity(parsed.len());
    for (commitment, id) in &parsed {
        let slot = slots.swap_remove(random_index(slots.len())?);
        leaves[slot] = finding_leaf(*commitment, *id);
        placed.push(slot);
    }
    let tree = MerkleTree::new(leaves).expect("size is a power of two");

    let entries: Vec<Value> = parsed
        .iter()
        .zip(&placed)
        .map(|((commitment, id), slot)| {
            json!({
                "exploitCommitment": commitment,
                "invariantId": id,
                "leaf": tree.leaves()[*slot],
                "index": slot,
                "proof": tree.proof(*slot).expect("slot in range"),
            })
        })
        .collect();
    let out = json!({
        "success": true,
        "command": "findings-tree",
        "root": tree.root(),
        "size": size,
        // Public: `root` and `size`. Everything under `findings` says how many real findings
        // there are and where they sit, and is private until disclosure.
        "findingsVisibility": "PRIVATE until disclosure: reveals the number of findings, their invariants and their slots.",
        "findings": entries,
    });
    if let Some(path) = &output {
        let mut full = out.clone();
        full["warning"] = json!("PRIVATE until disclosure: reveals which leaves are real findings.");
        full["leaves"] = json!(tree.leaves());
        write_json(path, &full, true)?;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------- demo / env

pub fn demo_request(
    setup_artifact: &Path,
    mut params: demo::DemoParams,
    output: Option<PathBuf>,
) -> CliResult<Value> {
    params.setup_initcode = demo::initcode_from_artifact(setup_artifact)?;
    let request = demo::build(params)?;
    if let Some(path) = &output {
        write_json(path, &request, false)?;
    }
    Ok(json!({
        "success": true,
        "command": "demo-request",
        "output": output,
        "request": request,
    }))
}

pub fn env() -> CliResult<Value> {
    Ok(json!({
        "success": true,
        "command": "env",
        "sp1Version": prover::SP1_SDK_VERSION,
        "circuitVersion": prover::circuit_version(),
        "environment": env::detect(),
    }))
}

/// See [`prover::stark_check`]. The proof never leaves the process.
pub fn dev_stark_check(input: &Path, kind: prover::StarkKind) -> CliResult<Value> {
    let (request, _) = load_request_with_salt(input)?;
    let guest_input = request.guest_input()?;
    evaluate_native(&guest_input)?;
    let started = Instant::now();
    let proof_bytes = prover::stark_check(&guest_input, kind)?;
    Ok(json!({
        "success": true,
        "command": "dev-stark-check",
        "kind": format!("{kind:?}").to_lowercase(),
        "zeroKnowledge": false,
        "note": "SP1 STARK proofs are not zero-knowledge. The proof was verified and discarded;                  only a Groth16 proof may ever be published.",
        "verified": true,
        "visibility": PRIVATE_NOTE,
        "proofBytesApprox": proof_bytes,
        "durationMs": started.elapsed().as_millis() as u64,
        "resources": resource_usage(),
        "cpuCores": std::thread::available_parallelism().map(usize::from).unwrap_or(1),
    }))
}
