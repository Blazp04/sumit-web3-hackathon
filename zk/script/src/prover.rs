//! Everything that touches the SP1 SDK: executing the guest, proving and verifying.

use alloy_primitives::B256;
use alloy_sol_types::SolType;
use bz_zk_lib::GuestInput;
use sha2::{Digest, Sha256};
use sp1_sdk::{
    blocking::{MockProver, ProveRequest, Prover, ProverClient},
    include_elf, Elf, HashableKey, ProvingKey, SP1Stdin,
};

use crate::error::{CliError, CliResult};

/// The guest program, built by `build.rs` from `../program` with the succinct toolchain.
pub const ELF: Elf = include_elf!("bz-zk-program");

/// Version of the SP1 crates this binary is pinned to (see the workspace `Cargo.toml`).
pub const SP1_SDK_VERSION: &str = "6.10.0";

/// Circuit version of the Groth16 wrapper, which selects the on-chain verifier.
pub fn circuit_version() -> &'static str {
    sp1_sdk::SP1_CIRCUIT_VERSION.trim()
}

/// Hard cap on guest cycles. A scenario within the program limits stays far below this.
pub const CYCLE_LIMIT: u64 = 2_000_000_000;

fn stdin_for(input: &GuestInput) -> SP1Stdin {
    let mut stdin = SP1Stdin::new();
    stdin.write_vec(<GuestInput as SolType>::abi_encode(input));
    stdin
}

fn parse_vkey(text: &str) -> CliResult<B256> {
    text.parse().map_err(|_| CliError::environment("E_VKEY", "SP1 returned a malformed vkey"))
}

/// Verification key of the embedded guest program (`vk.bytes32()`): the value the escrow stores
/// as `PROGRAM_VKEY`. It depends only on the ELF, not on any input.
pub fn program_vkey() -> CliResult<B256> {
    let prover = MockProver::new();
    let pk = prover
        .setup(ELF)
        .map_err(|e| CliError::environment("E_SP1_SETUP", format!("SP1 setup failed: {e}")))?;
    parse_vkey(&pk.verifying_key().bytes32())
}

/// SHA-256 of the guest ELF, for build reproducibility checks.
pub fn elf_sha256() -> B256 {
    B256::from_slice(&Sha256::digest(&*ELF))
}

/// First four bytes of `sha256(groth16_vk)`: the selector every real proof for this SP1 circuit
/// version starts with, and the first four bytes of the Solidity verifier's `VERIFIER_HASH()`.
pub fn groth16_selector() -> [u8; 4] {
    let digest = Sha256::digest(*sp1_verifier::GROTH16_VK_BYTES);
    [digest[0], digest[1], digest[2], digest[3]]
}

pub struct Execution {
    pub public_values: Vec<u8>,
    pub cycles: u64,
    pub prover_gas: Option<u64>,
    pub syscalls: u64,
}

/// Runs the guest ELF in the SP1 executor (RISC-V emulation, no proof).
pub fn execute(input: &GuestInput) -> CliResult<Execution> {
    let prover = MockProver::new();
    let (public_values, report) =
        prover.execute(ELF, stdin_for(input)).cycle_limit(CYCLE_LIMIT).run().map_err(|e| {
            CliError::rejected(
                "E_GUEST_REJECTED",
                format!("the SP1 guest did not complete successfully: {e}"),
            )
        })?;
    if report.exit_code != 0 {
        return Err(CliError::rejected(
            "E_GUEST_REJECTED",
            format!("the SP1 guest exited with code {}", report.exit_code),
        ));
    }
    Ok(Execution {
        public_values: public_values.to_vec(),
        cycles: report.total_instruction_count(),
        prover_gas: report.gas(),
        syscalls: report.total_syscall_count(),
    })
}

pub struct Groth16Proof {
    pub public_values: Vec<u8>,
    pub proof: Vec<u8>,
    pub program_vkey: B256,
}

/// Generates a real SP1 Groth16 proof on the local CPU and verifies it with the SDK before
/// returning. Never falls back to anything else: any failure is an error.
pub fn prove_groth16(input: &GuestInput) -> CliResult<Groth16Proof> {
    let fail = |stage: &str, error: String| {
        CliError::environment("E_PROVING_FAILED", format!("{stage} failed: {error}"))
    };
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(ELF).map_err(|e| fail("SP1 setup", e.to_string()))?;
    let program_vkey = parse_vkey(&pk.verifying_key().bytes32())?;

    let proof = client
        .prove(&pk, stdin_for(input))
        .groth16()
        .cycle_limit(CYCLE_LIMIT)
        .run()
        .map_err(|e| fail("Groth16 proving", e.to_string()))?;
    client
        .verify(&proof, pk.verifying_key(), None)
        .map_err(|e| fail("SDK verification of the fresh proof", e.to_string()))?;

    let bytes = proof.bytes();
    if bytes.is_empty() {
        // The SDK returns empty bytes for mock proofs. This path must never produce one.
        return Err(fail("Groth16 proving", "the prover returned an empty (mock) proof".into()));
    }
    Ok(Groth16Proof { public_values: proof.public_values.to_vec(), proof: bytes, program_vkey })
}

/// Stand-alone Groth16 verification with `sp1-verifier`: the same pairing check, public input
/// hashing and selector check that `SP1VerifierGroth16.sol` performs on-chain.
pub fn verify_groth16(proof: &[u8], public_values: &[u8], program_vkey: B256) -> Result<(), String> {
    if proof.len() < 4 || proof[..4] != groth16_selector() {
        return Err(format!(
            "proof does not start with the {} Groth16 verifier selector 0x{}",
            circuit_version(),
            hex::encode(groth16_selector())
        ));
    }
    sp1_verifier::Groth16Verifier::verify(
        proof,
        public_values,
        &format!("{program_vkey:#x}"),
        &sp1_verifier::GROTH16_VK_BYTES,
    )
    .map_err(|e| e.to_string())
}

/// Which STARK proof the development check generates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum StarkKind {
    /// One STARK per shard, no recursion. Cheapest real proof of the guest.
    Core,
    /// Recursively compressed to a single constant-size STARK (the input of the Groth16 wrap).
    Compressed,
}

/// Development check: proves the execution with SP1's real STARK prover, verifies the proof and
/// throws it away. Returns the size of the proof in bytes.
///
/// SP1 STARK proofs are NOT zero-knowledge. This function therefore never returns or stores the
/// proof; it only answers "can this machine prove this guest, and how long does it take".
pub fn stark_check(input: &GuestInput, kind: StarkKind) -> CliResult<usize> {
    let fail = |stage: &str, error: String| {
        CliError::environment("E_PROVING_FAILED", format!("{stage} failed: {error}"))
    };
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(ELF).map_err(|e| fail("SP1 setup", e.to_string()))?;
    let request = client.prove(&pk, stdin_for(input)).cycle_limit(CYCLE_LIMIT);
    let proof = match kind {
        StarkKind::Core => request.core().run(),
        StarkKind::Compressed => request.compressed().run(),
    }
    .map_err(|e| fail("STARK proving", e.to_string()))?;
    client
        .verify(&proof, pk.verifying_key(), None)
        .map_err(|e| fail("STARK verification", e.to_string()))?;
    let size = bincode_len(&proof);
    drop(proof);
    Ok(size)
}

fn bincode_len(proof: &sp1_sdk::SP1ProofWithPublicValues) -> usize {
    serde_json::to_vec(proof).map(|bytes| bytes.len()).unwrap_or(0)
}
