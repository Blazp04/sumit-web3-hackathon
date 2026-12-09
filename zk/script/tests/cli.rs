//! End-to-end tests of the `bzprove` binary.
//!
//! These run the real guest ELF in the SP1 executor and produce MOCK artifacts. No test here
//! generates a cryptographic proof; the one test that touches real Groth16 verification feeds
//! the real verifier a forged proof and expects it to be rejected.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use alloy_primitives::B256;
use bz_zk_lib::{
    hashing::{finding_leaf, merkle_root_from_proof, scenario_commitment},
    request::ProofRequest,
};
use serde_json::{json, Value};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures");

fn fixture(name: &str) -> PathBuf {
    Path::new(FIXTURES).join(name)
}

fn read(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn vectors() -> Value {
    read(&fixture("vectors.json"))
}

/// A fresh directory under the cargo target dir for one test.
fn workdir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap();
}

/// Runs bzprove and returns (exit code, the single JSON document on stdout).
fn bz_env(args: &[&str], env: &[(&str, &str)]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_bzprove")).args(args).envs(env.iter().copied()).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}): {stdout}"));
    (output.status.code().unwrap(), value)
}

fn bz(args: &[&str]) -> (i32, Value) {
    bz_env(args, &[])
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn error_code(value: &Value) -> &str {
    assert_eq!(value["success"], false, "{value}");
    value["error"]["code"].as_str().unwrap()
}

// ------------------------------------------------------------------------------ execute

#[test]
fn vkey_matches_the_fixtures_and_the_solidity_constants() {
    let (code, out) = bz(&["vkey"]);
    assert_eq!(code, 0);
    assert_eq!(out["programVKey"], vectors()["programVKey"], "guest changed: run scripts/local/fixtures.sh");
    assert_eq!(out["sp1Version"], "6.10.0");
    assert_eq!(out["circuitVersion"], "v6.1.0");
    // First four bytes of SP1VerifierGroth16.VERIFIER_HASH() (v6.1.0).
    assert_eq!(out["groth16VerifierSelector"], "0x4388a21c");
    // LocalMockVerifier.MOCK_PROOF_PREFIX.
    assert_eq!(out["mockProofPrefix"], "0xc26f238a");
}

#[test]
fn execute_runs_the_guest_and_reproduces_the_same_public_values() {
    let request = fixture("demo-solvency.request.json");
    let (code, first) = bz(&["execute", "--input", s(&request)]);
    assert_eq!(code, 0, "{first}");
    assert_eq!(first["success"], true);
    assert_eq!(first["mode"], "execute");
    assert_eq!(first["engine"], "sp1");
    assert_eq!(first["cryptographic"], false);
    assert_eq!(first["proof"], Value::Null);
    assert_eq!(first["invariantBefore"], "holds");
    assert_eq!(first["invariantAfter"], "violated");
    assert_eq!(first["publicValues"], vectors()["solvency"]["publicValues"]);
    assert_eq!(first["targetCodeHash"], vectors()["targetCodeHash"]);
    assert_eq!(first["requestId"], "1");
    assert!(first["diagnostics"]["cycles"].as_u64().unwrap() > 100_000);
    assert!(first["diagnostics"]["visibility"].as_str().unwrap().starts_with("PRIVATE"));

    // Same input, same execution: identical public values and an identical cycle count.
    let (_, second) = bz(&["execute", "--input", s(&request)]);
    assert_eq!(first["publicValues"], second["publicValues"]);
    assert_eq!(first["diagnostics"]["cycles"], second["diagnostics"]["cycles"]);

    // The native engine agrees with the zkVM.
    let (_, native) = bz(&["execute", "--engine", "native", "--input", s(&request)]);
    assert_eq!(native["publicValues"], first["publicValues"]);
    assert_eq!(native["programVKey"], Value::Null);
}

#[test]
fn the_guest_itself_rejects_a_scenario_that_does_not_violate_the_invariant() {
    let dir = workdir("guest_rejects");
    let mut request = read(&fixture("demo-solvency.request.json"));
    request["invariant"]["id"] = 2.into();
    let path = dir.join("request.json");
    write(&path, &request);

    // With the native pre-check: a precise diagnosis.
    let (code, out) = bz(&["execute", "--input", s(&path)]);
    assert_eq!(code, 1);
    assert_eq!(error_code(&out), "E_INVARIANT_NOT_VIOLATED");
    assert_eq!(out["error"]["details"]["invariantBefore"], "holds");
    assert_eq!(out["error"]["details"]["invariantAfter"], "holds");

    // Without it: the SP1 guest panics, so there is no successful execution to prove.
    let (code, out) = bz(&["execute", "--engine", "sp1-only", "--input", s(&path)]);
    assert_eq!(code, 1);
    assert_eq!(error_code(&out), "E_GUEST_REJECTED");

    // Proving refuses as well, in both modes, and writes nothing.
    for mode in ["mock", "groth16"] {
        let artifact = dir.join(format!("{mode}.json"));
        let (code, out) = bz(&["prove", "--mode", mode, "--input", s(&path), "--output", s(&artifact)]);
        assert_eq!(code, 1);
        assert_eq!(error_code(&out), "E_INVARIANT_NOT_VIOLATED");
        assert!(!artifact.exists());
    }
}

#[test]
fn pact_reports_the_hashes_the_escrow_registers() {
    let (code, out) = bz(&["pact", "--input", s(&fixture("demo-solvency.request.json"))]);
    assert_eq!(code, 0);
    let v = vectors();
    for key in ["setupHash", "invariantsHash", "targetCodeHash", "setupAddress", "targetAddress"] {
        assert_eq!(out[key], v[key], "{key}");
    }
    assert_eq!(out["allInvariantsHold"], true);
    assert_eq!(out["invariants"].as_array().unwrap().len(), 3);
    assert_eq!(out["invariants"][0]["tier"], 4);
}

// ------------------------------------------------------------------------------ mock proofs

#[test]
fn mock_artifacts_are_labelled_and_never_pass_as_cryptographic() {
    let dir = workdir("mock_roundtrip");
    let artifact = dir.join("proof.json");
    let (code, out) =
        bz(&["prove", "--mode", "mock", "--input", s(&fixture("demo-solvency.request.json")), "--output", s(&artifact)]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["mode"], "mock");
    assert_eq!(out["cryptographic"], false);
    assert_eq!(out["proofSystem"], "mock");
    assert!(out["proof"].as_str().unwrap().starts_with("0xc26f238a"));
    assert_eq!(out["proof"].as_str().unwrap().len(), 2 + 36 * 2);
    assert_eq!(out["publicValues"], vectors()["solvency"]["publicValues"]);
    assert_eq!(out["findingLeaf"], vectors()["solvency"]["findingLeaf"]);
    // The artifact never carries the witness or execution metadata.
    let on_disk = read(&artifact);
    for private in ["scenario", "salt", "transactions", "cycles", "diagnostics"] {
        assert!(on_disk.get(private).is_none(), "artifact leaks `{private}`");
    }

    // `verify` refuses a mock unless explicitly allowed, and records that.
    let (code, out) = bz(&["verify", "--input", s(&artifact)]);
    assert_eq!(code, 1);
    assert_eq!(error_code(&out), "E_MOCK_NOT_ACCEPTED");
    let record = read(&dir.join("proof.verification.json"));
    assert_eq!(record["verified"], false);
    assert_eq!(record["cryptographic"], false);

    let (code, out) = bz(&["verify", "--input", s(&artifact), "--allow-mock"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["verified"], true);
    assert_eq!(out["cryptographic"], false, "a mock is never reported as cryptographic");
    let record = read(&dir.join("proof.verification.json"));
    assert_eq!(record["verified"], true);
    assert_eq!(record["mode"], "mock");
}

#[test]
fn a_fresh_salt_is_drawn_and_kept_private() {
    let dir = workdir("fresh_salt");
    let mut request = read(&fixture("demo-solvency.request.json"));
    request["scenario"].as_object_mut().unwrap().remove("salt");
    let path = dir.join("request.json");
    write(&path, &request);

    // Without a place to keep the salt, proving refuses.
    let (code, out) = bz(&["prove", "--mode", "mock", "--input", s(&path)]);
    assert_eq!(code, 2);
    assert_eq!(error_code(&out), "E_WITNESS_OUT_REQUIRED");

    // The public artifact and the private files can never be the same file.
    let shared = dir.join("shared.json");
    let (code, out) =
        bz(&["prove", "--mode", "mock", "--input", s(&path), "--output", s(&shared), "--witness-out", s(&shared)]);
    assert_eq!((code, error_code(&out)), (2, "E_INVALID_INPUT"));
    assert!(!shared.exists());

    let mut commitments = Vec::new();
    for run in 0..2 {
        let artifact = dir.join(format!("proof-{run}.json"));
        let witness = dir.join(format!("witness-{run}.json"));
        // A witness path that already exists with loose permissions is tightened, not reused.
        std::fs::write(&witness, "stale").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&witness, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let (code, out) = bz(&[
            "prove", "--mode", "mock", "--input", s(&path), "--output", s(&artifact), "--witness-out", s(&witness),
        ]);
        assert_eq!(code, 0, "{out}");
        assert_eq!(out["saltGenerated"], true);

        // The witness file opens the public commitment, and only the witness file has the salt.
        let w = read(&witness);
        let salt: B256 = w["scenario"]["salt"].as_str().unwrap().parse().unwrap();
        request["scenario"]["salt"] = json!(salt);
        let input = serde_json::from_value::<ProofRequest>(request.clone()).unwrap().guest_input().unwrap();
        let commitment = scenario_commitment(salt, &input.transactions);
        assert_eq!(json!(commitment), out["exploitCommitment"]);
        assert_eq!(json!(finding_leaf(commitment, 0)), out["findingLeaf"]);
        assert!(!std::fs::read_to_string(&artifact).unwrap().contains(&format!("{salt:x}")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&witness).unwrap().permissions().mode() & 0o777, 0o600);
        }
        commitments.push(commitment);
    }
    assert_ne!(commitments[0], commitments[1], "each run draws a new random salt");
}

fn tampered(dir: &Path, name: &str, edit: impl FnOnce(&mut Value)) -> PathBuf {
    let mut artifact = read(&fixture("demo-solvency.mock-proof.json"));
    edit(&mut artifact);
    let path = dir.join(format!("{name}.json"));
    write(&path, &artifact);
    path
}

#[test]
fn tampered_artifacts_are_rejected() {
    let dir = workdir("tampering");
    let verify = |path: &Path| bz(&["verify", "--input", s(path), "--allow-mock"]);

    // Untouched fixture verifies.
    let (code, out) = verify(&tampered(&dir, "intact", |_| {}));
    assert_eq!(code, 0, "{out}");

    // Proof bytes changed.
    let (code, out) = verify(&tampered(&dir, "proof", |a| {
        let proof = a["proof"].as_str().unwrap().to_string();
        a["proof"] = format!("{}00", &proof[..proof.len() - 2]).replace("0xc26f238a00", "0xc26f238a01").into();
        if a["proof"] == Value::String(proof) {
            a["proof"] = "0xc26f238a0000000000000000000000000000000000000000000000000000000000000000".into();
        }
    }));
    assert_eq!((code, error_code(&out)), (1, "E_INVALID_PROOF"));

    // A descriptive field changed without the public values.
    for (name, field, value) in [
        ("claimant", "claimant", json!("0x00000000000000000000000000000000000000c1")),
        ("chain", "chainId", json!(8453)),
        ("request", "requestId", json!("2")),
        ("codehash", "targetCodeHash", json!(B256::repeat_byte(1))),
        ("invariant", "invariantId", json!(1)),
    ] {
        let (code, out) = verify(&tampered(&dir, name, |a| a[field] = value));
        assert_eq!((code, error_code(&out)), (1, "E_ARTIFACT_INCONSISTENT"), "{field}");
    }

    // Public values and fields changed together: the seal no longer matches.
    let (code, out) = verify(&tampered(&dir, "claimant-consistent", |a| {
        let pv = a["publicValues"].as_str().unwrap().to_string();
        let claimant = a["claimant"].as_str().unwrap()[2..].to_string();
        let forged = "00000000000000000000000000000000000000c1";
        assert!(pv.contains(&claimant));
        a["publicValues"] = pv.replace(&claimant, forged).into();
        a["claimant"] = format!("0x{forged}").into();
    }));
    assert_eq!((code, error_code(&out)), (1, "E_INVALID_PROOF"));

    // Malformed public values.
    let (code, out) = verify(&tampered(&dir, "short-pv", |a| {
        let pv = a["publicValues"].as_str().unwrap().to_string();
        a["publicValues"] = pv[..pv.len() - 2].into();
    }));
    assert_eq!((code, error_code(&out)), (2, "E_INVALID_PUBLIC_VALUES"));
    let (code, out) = verify(&tampered(&dir, "dirty-pv", |a| {
        // Non-zero padding in front of the escrow address (second word).
        let pv = a["publicValues"].as_str().unwrap().to_string();
        a["publicValues"] = format!("{}ff{}", &pv[..2 + 64], &pv[2 + 66..]).into();
    }));
    assert_eq!((code, error_code(&out)), (2, "E_INVALID_PUBLIC_VALUES"));

    // Made for another program.
    let (code, out) = verify(&tampered(&dir, "vkey", |a| a["programVKey"] = json!(B256::repeat_byte(3))));
    assert_eq!((code, error_code(&out)), (1, "E_VKEY_MISMATCH"));

    // A mock relabelled as a real proof is caught by the real verifier (wrong selector).
    let (code, out) = bz(&[
        "verify",
        "--input",
        s(&tampered(&dir, "relabelled", |a| {
            a["mode"] = "groth16".into();
            a["cryptographic"] = true.into();
            a["proofSystem"] = "sp1-groth16".into();
        })),
    ]);
    assert_eq!((code, error_code(&out)), (1, "E_INVALID_PROOF"));
    assert_eq!(read(&dir.join("relabelled.verification.json"))["cryptographic"], false);
}

#[test]
fn the_real_groth16_verifier_rejects_a_forged_proof() {
    // Correct v6.1.0 selector, exit code 0, the right vk root, then eight arbitrary field
    // elements where the Groth16 proof points should be. This reaches the actual pairing check
    // in sp1-verifier, the same computation SP1VerifierGroth16.sol performs.
    let dir = workdir("forged_groth16");
    let vk_root = "002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352";
    let mut proof = String::from("0x4388a21c");
    proof.push_str(&"00".repeat(32)); // exit code
    proof.push_str(vk_root);
    proof.push_str(&"00".repeat(32)); // nonce
    for word in 1..=8u8 {
        proof.push_str(&format!("{:064x}", word));
    }
    let path = tampered(&dir, "forged", |a| {
        a["mode"] = "groth16".into();
        a["cryptographic"] = true.into();
        a["proofSystem"] = "sp1-groth16".into();
        a["proof"] = proof.clone().into();
        a["verifierSelector"] = "0x4388a21c".into();
    });
    let (code, out) = bz(&["verify", "--input", s(&path)]);
    assert_eq!((code, error_code(&out)), (1, "E_INVALID_PROOF"));
    let record = read(&dir.join("forged.verification.json"));
    assert_eq!(record["verified"], false);
    assert_eq!(record["cryptographic"], false);
}

#[test]
fn groth16_mode_fails_loudly_instead_of_falling_back_to_mock() {
    let dir = workdir("no_fallback");
    let artifact = dir.join("proof.json");
    let (code, out) = bz_env(
        &["prove", "--mode", "groth16", "--input", s(&fixture("demo-solvency.request.json")), "--output", s(&artifact)],
        &[("BZPROVE_SIMULATE_UNFIT", "1")],
    );
    assert_eq!(code, 3);
    assert_eq!(error_code(&out), "E_PROVER_UNAVAILABLE");
    assert!(out.get("proof").is_none() && out.get("mode").is_none());
    assert!(!artifact.exists(), "no artifact may be written when real proving did not happen");
    assert_eq!(out["error"]["details"]["groth16Feasible"], false);
    assert!(!out["error"]["details"]["blockers"].as_array().unwrap().is_empty());
}

// ------------------------------------------------------------------------------ helpers

#[test]
fn findings_tree_has_the_same_shape_with_and_without_findings() {
    let v = vectors();
    let finding = |key: &str| format!("{}:{}", v[key]["exploitCommitment"].as_str().unwrap(), v[key]["invariantId"]);
    let (code, with) =
        bz(&["findings-tree", "--finding", &finding("solvency"), "--finding", &finding("feeRecipient")]);
    assert_eq!(code, 0, "{with}");
    let (code, clean) = bz(&["findings-tree"]);
    assert_eq!(code, 0);

    assert_eq!(with["size"], 32);
    assert_eq!(clean["size"], 32);
    assert_ne!(with["root"], clean["root"]);
    assert!(clean["findings"].as_array().unwrap().is_empty());
    assert!(with["findingsVisibility"].as_str().unwrap().starts_with("PRIVATE"));

    let root: B256 = with["root"].as_str().unwrap().parse().unwrap();
    for (entry, key) in with["findings"].as_array().unwrap().iter().zip(["solvency", "feeRecipient"]) {
        assert_eq!(entry["leaf"], v[key]["findingLeaf"]);
        let leaf: B256 = entry["leaf"].as_str().unwrap().parse().unwrap();
        let proof: Vec<B256> = serde_json::from_value(entry["proof"].clone()).unwrap();
        assert_eq!(proof.len(), 5, "a 32-leaf tree always has 5-element proofs");
        assert_eq!(merkle_root_from_proof(leaf, &proof), root);
    }

    // Padding is random: two clean trees never share a root.
    let (_, clean_again) = bz(&["findings-tree"]);
    assert_ne!(clean["root"], clean_again["root"]);

    let (code, out) = bz(&["findings-tree", "--size", "12"]);
    assert_eq!((code, error_code(&out)), (2, "E_INVALID_INPUT"));
}

#[test]
fn bad_input_is_reported_as_json_with_exit_code_2() {
    let dir = workdir("bad_input");
    let (code, out) = bz(&["execute", "--input", s(&dir.join("missing.json"))]);
    assert_eq!((code, error_code(&out)), (2, "E_IO"));

    let garbage = dir.join("garbage.json");
    std::fs::write(&garbage, "{ not json").unwrap();
    let (code, out) = bz(&["execute", "--input", s(&garbage)]);
    assert_eq!((code, error_code(&out)), (2, "E_INVALID_JSON"));

    let mut request = read(&fixture("demo-solvency.request.json"));
    request.as_object_mut().unwrap().remove("scenario");
    let no_scenario = dir.join("no-scenario.json");
    write(&no_scenario, &request);
    let (code, out) = bz(&["execute", "--input", s(&no_scenario)]);
    assert_eq!((code, error_code(&out)), (2, "E_MISSING_SCENARIO"));

    let (code, out) = bz(&["verify", "--input", s(&fixture("demo-solvency.request.json"))]);
    assert_eq!((code, error_code(&out)), (2, "E_INVALID_JSON"));
}

#[test]
fn env_reports_requirements() {
    let (code, out) = bz(&["env"]);
    assert_eq!(code, 0);
    let env = &out["environment"];
    assert!(env["groth16Feasible"].is_boolean());
    assert_eq!(env["requirements"]["artifactDownloadBytes"], 6_211_807_514u64);
    assert_eq!(env["groth16Feasible"].as_bool().unwrap(), env["blockers"].as_array().unwrap().is_empty());
}
