//! Generator for the demonstration request against `DemoVaultSetup` / `DemoCommunityVault`.
//!
//! The fixture contracts are purpose-built for this demo (see
//! `contracts/src/demo/DemoCommunityVault.sol`); the scenarios below are the documented,
//! deterministic transaction sequences that take a registered invariant from true to false.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::{sol, SolCall};
use bz_zk_lib::{
    executor::Machine,
    request::{
        BlockEnvironment, InvariantInput, InvariantSpecInput, Limits, ProofRequest, ScenarioInput,
        ScenarioTxInput, SetupInput, SCHEMA_VERSION,
    },
    types::ACTOR,
};
use clap::ValueEnum;

use crate::error::{CliError, CliResult};

sol! {
    interface IDemoVault {
        function deposit() external payable;
        function claimLoyaltyRebate() external returns (uint256);
        function setFeeRecipient(address next) external;
    }

    interface IDemoSetup {
        function inv_solvent() external view returns (bool);
        function inv_feeRecipientUnchanged() external view returns (bool);
        function inv_feeWithinBounds() external view returns (bool);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DemoScenario {
    /// Deposit, then claim the unbooked rebate: breaks invariant 0 (`inv_solvent`, critical).
    Solvency,
    /// Change the fee recipient without being the owner: breaks invariant 1 (high).
    FeeRecipient,
    /// No transactions at all. Proves nothing; used for negative tests.
    None,
}

const ETHER: u64 = 1_000_000_000_000_000_000;

pub struct DemoParams {
    pub setup_initcode: Bytes,
    pub escrow: Address,
    pub request_id: U256,
    pub claimant: Address,
    pub chain_id: u64,
    pub scenario: DemoScenario,
    pub invariant: Option<u32>,
    pub salt: Option<B256>,
}

pub fn build(params: DemoParams) -> CliResult<ProofRequest> {
    let spec = |selector: [u8; 4], tier: u8, name: &str| InvariantSpecInput {
        selector: selector.into(),
        tier,
        name: Some(name.into()),
    };
    let default_invariant = match params.scenario {
        DemoScenario::Solvency | DemoScenario::None => 0,
        DemoScenario::FeeRecipient => 1,
    };
    let mut request = ProofRequest {
        schema_version: SCHEMA_VERSION,
        request_id: params.request_id,
        chain_id: params.chain_id,
        escrow: params.escrow,
        claimant: params.claimant,
        setup: SetupInput {
            initcode: params.setup_initcode,
            value: U256::from(10u64) * U256::from(ETHER),
        },
        invariant: InvariantInput {
            specs: vec![
                spec(IDemoSetup::inv_solventCall::SELECTOR, 4, "inv_solvent"),
                spec(IDemoSetup::inv_feeRecipientUnchangedCall::SELECTOR, 3, "inv_feeRecipientUnchanged"),
                spec(IDemoSetup::inv_feeWithinBoundsCall::SELECTOR, 2, "inv_feeWithinBounds"),
            ],
            id: params.invariant.unwrap_or(default_invariant),
        },
        attacker_budget: U256::from(2u64) * U256::from(ETHER),
        block_environment: BlockEnvironment {
            evm_chain_id: 31337,
            number: 1,
            timestamp: 1_767_225_600,
            gas_limit: 30_000_000,
            coinbase: Address::ZERO,
            prevrandao: keccak256(b"breachzero.demo.prevrandao"),
        },
        limits: Limits { tx_gas_limit: 1_000_000, max_transactions: 8 },
        scenario: None,
    };

    // The vault address only exists inside the isolated EVM: boot it once to learn it.
    let machine = Machine::boot(&request.statement_input()?)?;
    let vault = machine.report().target;
    let call = |value: u64, data: Vec<u8>| ScenarioTxInput {
        to: Some(vault),
        value: U256::from(value),
        data: data.into(),
    };
    let transactions = match params.scenario {
        DemoScenario::Solvency => vec![
            call(ETHER, IDemoVault::depositCall {}.abi_encode()),
            call(0, IDemoVault::claimLoyaltyRebateCall {}.abi_encode()),
        ],
        DemoScenario::FeeRecipient => {
            vec![call(0, IDemoVault::setFeeRecipientCall { next: ACTOR }.abi_encode())]
        }
        DemoScenario::None => Vec::new(),
    };
    request.scenario = Some(ScenarioInput { transactions, salt: params.salt });
    Ok(request)
}

/// Reads the creation bytecode out of a Foundry artifact (`out/<File>.sol/<Contract>.json`).
pub fn initcode_from_artifact(path: &std::path::Path) -> CliResult<Bytes> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        CliError::input("E_IO", format!("cannot read artifact {}: {e}", path.display()))
    })?;
    let json: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| CliError::input("E_INVALID_JSON", format!("artifact is not JSON: {e}")))?;
    let object = json["bytecode"]["object"]
        .as_str()
        .ok_or_else(|| CliError::input("E_INVALID_ARTIFACT", "artifact has no bytecode.object"))?;
    object
        .parse()
        .map_err(|_| CliError::input("E_INVALID_ARTIFACT", "bytecode.object is not hex"))
}
