//! `bzprove`: the BreachZero proof CLI.
//!
//! Contract with callers (the Python backend, scripts, CI):
//! * stdout carries exactly one JSON document, on success and on failure;
//! * diagnostics go to stderr;
//! * the exit code is 0 on success, 1 when the statement or a proof is rejected, 2 for bad
//!   input, 3 when the environment cannot do what was asked.
//!
//! See `docs/zk-proof-generation.md` for the schemas and the full error code list.

mod artifact;
mod commands;
mod demo;
mod env;
mod error;
mod prover;

use std::path::PathBuf;

use alloy_primitives::{Address, B256, U256};
use clap::{Parser, Subcommand, ValueEnum};

use crate::demo::DemoScenario;

#[derive(Parser)]
#[command(name = "bzprove", version, about = "BreachZero invariant-violation proofs (SP1 6.10.0 + revm 38)")]
struct Cli {
    /// Pretty-print the JSON result.
    #[arg(long, global = true)]
    pretty: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Engine {
    /// Native pre-check, then the guest ELF in the SP1 executor; both must agree.
    Sp1,
    /// The guest ELF in the SP1 executor only, without the native pre-check.
    Sp1Only,
    /// The shared executor natively. Fast, no cycle count.
    Native,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ModeArg {
    /// Integrity-only artifact for local integration tests. Not a proof.
    Mock,
    /// Real SP1 Groth16 proof.
    Groth16,
}

#[derive(Subcommand)]
enum Command {
    /// Run the scenario without generating any proof.
    Execute {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, value_enum, default_value = "sp1")]
        engine: Engine,
    },
    /// Generate a proof artifact. The mode is mandatory and is never substituted.
    Prove {
        #[arg(long, value_enum)]
        mode: ModeArg,
        #[arg(long)]
        input: PathBuf,
        /// Also write the artifact to this file.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Write the private witness (salt and transactions) here, mode 0600. Required when the
        /// request has no salt, because a commitment without its salt can never be opened.
        #[arg(long)]
        witness_out: Option<PathBuf>,
        /// Write private proving metrics here (default: <output>.metrics.json).
        #[arg(long)]
        metrics_out: Option<PathBuf>,
        /// Attempt Groth16 proving even if the environment check reports blockers.
        #[arg(long)]
        force: bool,
    },
    /// Verify a proof artifact and persist the result.
    Verify {
        #[arg(long)]
        input: PathBuf,
        /// Accept a mock artifact (integrity check only, reported as non-cryptographic).
        #[arg(long)]
        allow_mock: bool,
        /// Where to persist the verification result (default: <input>.verification.json).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Print the verification key of the guest program.
    Vkey,
    /// Setup-only run for pact preparation: target, hashes and every invariant's initial value.
    Pact {
        #[arg(long)]
        input: PathBuf,
    },
    /// Build the fixed-size findings Merkle tree, padded with random leaves.
    FindingsTree {
        /// A finding as `<exploitCommitment>:<invariantId>`. Repeatable; none for a clean audit.
        #[arg(long = "finding")]
        findings: Vec<String>,
        /// Number of leaves (power of two).
        #[arg(long, default_value_t = 32)]
        size: usize,
        /// Write the full tree (all leaves, private) to this file.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Generate the demonstration request for the DemoCommunityVault fixture.
    DemoRequest {
        /// Foundry artifact of the setup contract.
        #[arg(long, default_value = "../contracts/out/DemoVaultSetup.sol/DemoVaultSetup.json")]
        setup_artifact: PathBuf,
        #[arg(long)]
        escrow: Address,
        #[arg(long, default_value = "1")]
        request_id: U256,
        #[arg(long)]
        claimant: Address,
        #[arg(long, default_value_t = 31337)]
        chain_id: u64,
        #[arg(long, value_enum, default_value = "solvency")]
        scenario: DemoScenario,
        /// Invariant to target (default: the one the scenario violates).
        #[arg(long)]
        invariant: Option<u32>,
        /// Fixed salt, for reproducible fixtures only. Omit to let `prove` draw a fresh one.
        #[arg(long)]
        salt: Option<B256>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Report whether this machine can produce a real Groth16 proof.
    Env,
    /// Development check: generate a real SP1 STARK proof of the scenario, verify it and discard
    /// it. STARK proofs are not zero-knowledge, so nothing is written or printed but timings.
    DevStarkCheck {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, value_enum, default_value = "core")]
        kind: prover::StarkKind,
    },
}

fn main() {
    let cli = Cli::parse();
    let name = match &cli.command {
        Command::Execute { .. } => "execute",
        Command::Prove { .. } => "prove",
        Command::Verify { .. } => "verify",
        Command::Vkey => "vkey",
        Command::Pact { .. } => "pact",
        Command::FindingsTree { .. } => "findings-tree",
        Command::DemoRequest { .. } => "demo-request",
        Command::Env => "env",
        Command::DevStarkCheck { .. } => "dev-stark-check",
    };
    let result = match cli.command {
        Command::Execute { input, engine } => commands::execute(&input, engine),
        Command::Prove { mode, input, output, witness_out, metrics_out, force } => {
            commands::prove(mode, &input, output, witness_out, metrics_out, force)
        }
        Command::Verify { input, allow_mock, output } => commands::verify(&input, allow_mock, output),
        Command::Vkey => commands::vkey(),
        Command::Pact { input } => commands::pact(&input),
        Command::FindingsTree { findings, size, output } => {
            commands::findings_tree(&findings, size, output)
        }
        Command::DemoRequest {
            setup_artifact,
            escrow,
            request_id,
            claimant,
            chain_id,
            scenario,
            invariant,
            salt,
            output,
        } => commands::demo_request(
            &setup_artifact,
            demo::DemoParams {
                setup_initcode: Default::default(),
                escrow,
                request_id,
                claimant,
                chain_id,
                scenario,
                invariant,
                salt,
            },
            output,
        ),
        Command::Env => commands::env(),
        Command::DevStarkCheck { input, kind } => commands::dev_stark_check(&input, kind),
    };

    let (value, code) = match result {
        Ok(value) => (value, 0),
        Err(error) => {
            eprintln!("bzprove {name}: {} ({})", error.message, error.code);
            (error.to_json(name), error.exit)
        }
    };
    let text = if cli.pretty {
        serde_json::to_string_pretty(&value)
    } else {
        serde_json::to_string(&value)
    }
    .expect("JSON values always serialise");
    println!("{text}");
    std::process::exit(code);
}
