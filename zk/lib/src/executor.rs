//! Isolated, deterministic EVM execution of a BreachZero scenario.
//!
//! The same code runs natively (host tests, `bzprove execute --engine native`) and inside the SP1
//! guest. It has no network access, no host calls and no cheatcodes: only ordinary transactions
//! against an in-memory database that starts empty.
//!
//! Fixed configuration (documented in `docs/zk-architecture.md`):
//!
//! | Setting            | Value                                                      |
//! |--------------------|------------------------------------------------------------|
//! | EVM                | revm 38.0.0, mainnet instruction set and precompiles       |
//! | Specification      | Prague                                                     |
//! | Database           | `CacheDB<EmptyDB>`, starts with no accounts                |
//! | Base fee, gas price| 0 (no fee accounting, the budget only pays `value`)        |
//! | Block              | number, timestamp, gas limit, coinbase, prevrandao: public |
//! | BLOCKHASH          | synthetic `keccak256(decimal(number))` from `EmptyDB`      |
//! | Scenario gas       | `maxTransactions * txGasLimit <= blockGasLimit`            |
//! | Accounts           | `DEPLOYER` = setupValue, `ACTOR` = actorBudget, rest empty |

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::{SolCall, SolType};
use revm::{
    context::{BlockEnv, TxEnv},
    context_interface::{
        result::{ExecutionResult, Output},
        ContextTr,
    },
    database::{CacheDB, EmptyDB},
    handler::{MainnetContext, MainnetEvm},
    primitives::{hardfork::SpecId, TxKind},
    state::AccountInfo,
    Database, ExecuteCommitEvm, ExecuteEvm, MainBuilder,
};

use crate::{
    hashing::{invariants_hash, scenario_commitment, setup_config, setup_hash},
    types::{
        GuestInput, ISetup, PublicValues, ScenarioTx, ACTOR, DEPLOYER, MAX_INVARIANTS, MAX_TIER,
        MAX_TRANSACTIONS, OBSERVER, VIEW_GAS_LIMIT,
    },
};

/// Why a statement cannot be proven. None of the variants carries witness data.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StatementError {
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    #[error("setup deployment was rejected by the EVM")]
    SetupRejected,
    #[error("setup deployment reverted or halted")]
    SetupFailed,
    #[error("setup.target() did not return a deployed contract")]
    TargetNotDeployed,
    #[error("scenario transaction {index} is not a valid transaction (nonce, balance or gas)")]
    TransactionRejected { index: usize },
    #[error("invariant {id} does not hold after setup (value: {value:?})")]
    InvariantNotInitiallyTrue { id: u32, value: InvariantValue },
    #[error("invariant {id} is not violated after the scenario (value: {value:?})")]
    InvariantNotViolated { id: u32, value: InvariantValue },
}

impl StatementError {
    /// Stable machine-readable code, used by the CLI.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "E_INVALID_INPUT",
            Self::SetupRejected | Self::SetupFailed => "E_SETUP_FAILED",
            Self::TargetNotDeployed => "E_TARGET_NOT_DEPLOYED",
            Self::TransactionRejected { .. } => "E_TX_REJECTED",
            Self::InvariantNotInitiallyTrue { .. } => "E_INVARIANT_NOT_INITIALLY_TRUE",
            Self::InvariantNotViolated { .. } => "E_INVARIANT_NOT_VIOLATED",
        }
    }
}

/// Result of evaluating one invariant under convention version 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvariantValue {
    /// The call succeeded and returned `abi.encode(true)`.
    Holds,
    /// The call succeeded and returned `abi.encode(false)`.
    Violated,
    /// Revert, halt or malformed return data. Never accepted as either value.
    Indeterminate,
}

/// Outcome of a scenario transaction. Host diagnostics only, never committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxReport {
    pub success: bool,
    pub gas_used: u64,
}

/// State right after setup, before any scenario transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupReport {
    pub setup: Address,
    pub target: Address,
    pub target_code_hash: B256,
    pub setup_hash: B256,
    pub invariants_hash: B256,
    pub setup_gas_used: u64,
}

/// Everything observed while running a full scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    pub setup: SetupReport,
    pub commitment: B256,
    pub before: InvariantValue,
    pub after: InvariantValue,
    pub transactions: Vec<TxReport>,
}

impl Evaluation {
    /// Whether the statement "invariant went from true to false" holds.
    pub fn statement_holds(&self) -> bool {
        self.before == InvariantValue::Holds && self.after == InvariantValue::Violated
    }

    /// Public values this execution commits to. Only meaningful when the statement holds.
    pub fn public_values(&self, input: &GuestInput) -> PublicValues {
        PublicValues {
            chainId: input.chainId,
            escrow: input.escrow,
            requestId: input.requestId,
            targetCodeHash: self.setup.target_code_hash,
            setupHash: self.setup.setup_hash,
            invariantsHash: self.setup.invariants_hash,
            invariantId: input.invariantId,
            claimant: input.claimant,
            exploitCommitment: self.commitment,
        }
    }
}

type Evm = MainnetEvm<MainnetContext<CacheDB<EmptyDB>>>;

/// Booted machine: accounts funded, setup deployed, target resolved.
pub struct Machine {
    evm: Evm,
    report: SetupReport,
    evm_chain_id: u64,
    tx_gas_limit: u64,
    view_gas_limit: u64,
    actor_nonce: u64,
}

fn to_u64(value: U256, what: &'static str) -> Result<u64, StatementError> {
    u64::try_from(value).map_err(|_| StatementError::InvalidInput(what))
}

/// Structural checks that do not need the EVM.
pub fn validate(input: &GuestInput) -> Result<(), StatementError> {
    use StatementError::InvalidInput as Bad;

    if input.setupInitcode.is_empty() {
        return Err(Bad("setup initcode is empty"));
    }
    if input.invariants.is_empty() || input.invariants.len() > MAX_INVARIANTS {
        return Err(Bad("invariant list must have between 1 and 64 entries"));
    }
    if input.invariants.iter().any(|spec| spec.tier > MAX_TIER) {
        return Err(Bad("invariant tier out of range"));
    }
    if input.invariantId as usize >= input.invariants.len() {
        return Err(Bad("invariant id is not in the invariant list"));
    }
    let max_txs = to_u64(input.maxTransactions, "maxTransactions does not fit in 64 bits")?;
    if max_txs as usize > MAX_TRANSACTIONS {
        return Err(Bad("maxTransactions exceeds the program limit of 64"));
    }
    if input.transactions.len() as u64 > max_txs {
        return Err(Bad("scenario has more transactions than maxTransactions"));
    }
    if input.transactions.iter().any(|tx| tx.isCreate && tx.to != Address::ZERO) {
        return Err(Bad("a create transaction must have a zero `to`"));
    }
    let chain_id = to_u64(input.evmChainId, "evmChainId does not fit in 64 bits")?;
    if chain_id == 0 {
        return Err(Bad("evmChainId must be non-zero"));
    }
    to_u64(input.blockNumber, "blockNumber does not fit in 64 bits")?;
    to_u64(input.blockTimestamp, "blockTimestamp does not fit in 64 bits")?;
    let block_gas = to_u64(input.blockGasLimit, "blockGasLimit does not fit in 64 bits")?;
    let tx_gas = to_u64(input.txGasLimit, "txGasLimit does not fit in 64 bits")?;
    if tx_gas < 21_000 || tx_gas > block_gas {
        return Err(Bad("txGasLimit must be between 21000 and blockGasLimit"));
    }
    // Every scenario transaction runs in the same block, so the whole scenario must fit in it.
    if max_txs.saturating_mul(tx_gas) > block_gas {
        return Err(Bad("maxTransactions * txGasLimit exceeds blockGasLimit"));
    }
    Ok(())
}

impl Machine {
    /// Validates the input, funds the two fixed accounts, deploys the setup contract and reads
    /// the target and its runtime code hash from the resulting state.
    pub fn boot(input: &GuestInput) -> Result<Self, StatementError> {
        validate(input)?;
        let evm_chain_id = to_u64(input.evmChainId, "evmChainId")?;
        let block_gas_limit = to_u64(input.blockGasLimit, "blockGasLimit")?;
        let tx_gas_limit = to_u64(input.txGasLimit, "txGasLimit")?;

        let mut db = CacheDB::new(EmptyDB::new());
        db.insert_account_info(DEPLOYER, AccountInfo::from_balance(input.setupValue));
        db.insert_account_info(ACTOR, AccountInfo::from_balance(input.actorBudget));

        let block = BlockEnv {
            number: input.blockNumber,
            timestamp: input.blockTimestamp,
            gas_limit: block_gas_limit,
            beneficiary: input.blockCoinbase,
            basefee: 0,
            difficulty: U256::ZERO,
            prevrandao: Some(input.blockPrevrandao),
            ..BlockEnv::default()
        };
        let ctx = MainnetContext::<CacheDB<EmptyDB>>::new(db, SpecId::PRAGUE)
            .modify_cfg_chained(|cfg| cfg.chain_id = evm_chain_id)
            .modify_block_chained(|env| *env = block);
        let mut evm = ctx.build_mainnet();

        // 1. Deploy the setup contract with an ordinary create transaction.
        let deploy = TxEnv::builder()
            .caller(DEPLOYER)
            .kind(TxKind::Create)
            .data(input.setupInitcode.clone())
            .value(input.setupValue)
            .gas_limit(block_gas_limit)
            .gas_price(0)
            .nonce(0)
            .chain_id(Some(evm_chain_id))
            .build()
            .map_err(|_| StatementError::SetupRejected)?;
        let (setup, setup_gas_used) =
            match evm.transact_commit(deploy).map_err(|_| StatementError::SetupRejected)? {
                ExecutionResult::Success {
                    output: Output::Create(_, Some(address)), ref gas, ..
                } => (address, gas.tx_gas_used()),
                _ => return Err(StatementError::SetupFailed),
            };

        let mut machine = Self {
            evm,
            report: SetupReport {
                setup,
                target: Address::ZERO,
                target_code_hash: B256::ZERO,
                setup_hash: setup_hash(&setup_config(input)),
                invariants_hash: invariants_hash(&input.invariants),
                setup_gas_used,
            },
            evm_chain_id,
            tx_gas_limit,
            view_gas_limit: VIEW_GAS_LIMIT.min(block_gas_limit),
            actor_nonce: 0,
        };

        // 2. Resolve the target and hash the runtime code that is actually in the state.
        let target = machine.read_target()?;
        machine.report.target = target;
        machine.report.target_code_hash = machine.runtime_code_hash(target)?;
        Ok(machine)
    }

    pub fn report(&self) -> &SetupReport {
        &self.report
    }

    /// Read-only call from `OBSERVER`. The resulting state changes are discarded.
    fn view(&mut self, to: Address, data: Bytes) -> Option<Bytes> {
        let tx = TxEnv::builder()
            .caller(OBSERVER)
            .kind(TxKind::Call(to))
            .data(data)
            .gas_limit(self.view_gas_limit)
            .gas_price(0)
            .nonce(0)
            .chain_id(Some(self.evm_chain_id))
            .build()
            .ok()?;
        match self.evm.transact(tx).ok()?.result {
            ExecutionResult::Success { output: Output::Call(bytes), .. } => Some(bytes),
            _ => None,
        }
    }

    fn read_target(&mut self) -> Result<Address, StatementError> {
        let call = ISetup::targetCall {}.abi_encode();
        let out =
            self.view(self.report.setup, call.into()).ok_or(StatementError::TargetNotDeployed)?;
        if out.len() != 32 || out[..12] != [0u8; 12] {
            return Err(StatementError::TargetNotDeployed);
        }
        let target = Address::from_slice(&out[12..]);
        if target == Address::ZERO {
            return Err(StatementError::TargetNotDeployed);
        }
        Ok(target)
    }

    /// keccak256 of the account's runtime bytecode, computed from the code bytes in the database
    /// (never taken from the input).
    fn runtime_code_hash(&mut self, account: Address) -> Result<B256, StatementError> {
        let db = self.evm.ctx.db_mut();
        let info =
            db.basic(account).ok().flatten().ok_or(StatementError::TargetNotDeployed)?;
        let code = match info.code {
            Some(code) => code,
            None => db
                .code_by_hash(info.code_hash)
                .map_err(|_| StatementError::TargetNotDeployed)?,
        };
        let bytes = code.original_byte_slice();
        if bytes.is_empty() {
            return Err(StatementError::TargetNotDeployed);
        }
        Ok(keccak256(bytes))
    }

    /// Evaluates the invariant with the given selector on the setup contract.
    pub fn invariant(&mut self, selector: [u8; 4]) -> InvariantValue {
        let Some(out) = self.view(self.report.setup, Bytes::copy_from_slice(&selector)) else {
            return InvariantValue::Indeterminate;
        };
        if out.len() != 32 || out[..31] != [0u8; 31] {
            return InvariantValue::Indeterminate;
        }
        match out[31] {
            1 => InvariantValue::Holds,
            0 => InvariantValue::Violated,
            _ => InvariantValue::Indeterminate,
        }
    }

    /// Applies one scenario transaction from `ACTOR` and commits its effects. A revert is a valid
    /// outcome (state is rolled back, the nonce advances); an invalid transaction is an error.
    pub fn apply(&mut self, index: usize, tx: &ScenarioTx) -> Result<TxReport, StatementError> {
        let kind = if tx.isCreate { TxKind::Create } else { TxKind::Call(tx.to) };
        let env = TxEnv::builder()
            .caller(ACTOR)
            .kind(kind)
            .data(tx.data.clone())
            .value(tx.value)
            .gas_limit(self.tx_gas_limit)
            .gas_price(0)
            .nonce(self.actor_nonce)
            .chain_id(Some(self.evm_chain_id))
            .build()
            .map_err(|_| StatementError::TransactionRejected { index })?;
        let result = self
            .evm
            .transact_commit(env)
            .map_err(|_| StatementError::TransactionRejected { index })?;
        self.actor_nonce += 1;
        Ok(TxReport { success: result.is_success(), gas_used: result.tx_gas_used() })
    }
}

/// Runs the whole scenario and reports what happened, whether or not the statement holds.
pub fn evaluate(input: &GuestInput) -> Result<Evaluation, StatementError> {
    let mut machine = Machine::boot(input)?;
    let selector: [u8; 4] = input.invariants[input.invariantId as usize].selector.into();

    let before = machine.invariant(selector);
    let mut transactions = Vec::with_capacity(input.transactions.len());
    for (index, tx) in input.transactions.iter().enumerate() {
        transactions.push(machine.apply(index, tx)?);
    }
    let after = machine.invariant(selector);

    Ok(Evaluation {
        setup: machine.report().clone(),
        commitment: scenario_commitment(input.salt, &input.transactions),
        before,
        after,
        transactions,
    })
}

/// The statement the guest proves: after the public setup the registered invariant holds, and
/// after the private scenario the same invariant is violated. Returns the public values to
/// commit, or the reason no proof exists.
pub fn prove_statement(input: &GuestInput) -> Result<PublicValues, StatementError> {
    let evaluation = evaluate(input)?;
    if evaluation.before != InvariantValue::Holds {
        return Err(StatementError::InvariantNotInitiallyTrue {
            id: input.invariantId,
            value: evaluation.before,
        });
    }
    if evaluation.after != InvariantValue::Violated {
        return Err(StatementError::InvariantNotViolated {
            id: input.invariantId,
            value: evaluation.after,
        });
    }
    Ok(evaluation.public_values(input))
}

/// Guest entry point on raw bytes: canonical ABI decoding, then [`prove_statement`]. Returns the
/// ABI-encoded public values.
///
/// The input must be exactly `abi.encode(GuestInput)`. ABI decoders tolerate some non-canonical
/// encodings (for example missing trailing padding), so the decoded value is re-encoded and
/// compared: one statement has exactly one accepted byte string.
pub fn prove_statement_bytes(input: &[u8]) -> Result<Vec<u8>, StatementError> {
    const NOT_CANONICAL: StatementError =
        StatementError::InvalidInput("guest input is not a canonical ABI encoding");
    let decoded = <GuestInput as SolType>::abi_decode_validate(input).map_err(|_| NOT_CANONICAL)?;
    if <GuestInput as SolType>::abi_encode(&decoded) != input {
        return Err(NOT_CANONICAL);
    }
    prove_statement(&decoded).map(|pv| <PublicValues as SolType>::abi_encode(&pv))
}

/// Setup-only run used to prepare a pact: resolves the target, hashes, and evaluates every
/// registered invariant before any scenario transaction.
pub fn inspect_setup(
    input: &GuestInput,
) -> Result<(SetupReport, Vec<InvariantValue>), StatementError> {
    let mut machine = Machine::boot(input)?;
    let values = input
        .invariants
        .iter()
        .map(|spec| machine.invariant(spec.selector.into()))
        .collect();
    Ok((machine.report().clone(), values))
}
