//! JSON proof request: the host-side, strongly typed description of one proving job.
//!
//! Field names are camelCase. 256-bit integers are decimal strings (hex strings with a `0x`
//! prefix and plain JSON numbers are also accepted on input); addresses, hashes and byte strings
//! are `0x` hex. The `scenario` object is the private witness; everything else is public.

use alloy_primitives::{Address, Bytes, FixedBytes, B256, U256};
use serde::{Deserialize, Serialize};

use crate::types::{GuestInput, InvariantSpec, ScenarioTx};

pub const SCHEMA_VERSION: u32 = 1;

/// One proving job. Mirrors the `ProofRequest` of the task specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofRequest {
    pub schema_version: u32,
    /// Community request id inside the escrow.
    #[serde(with = "u256_dec")]
    pub request_id: U256,
    /// Chain id of the escrow the proof is addressed to.
    pub chain_id: u64,
    pub escrow: Address,
    /// Reward recipient, committed in the public values.
    pub claimant: Address,
    pub setup: SetupInput,
    pub invariant: InvariantInput,
    /// Wei available to the scenario account.
    #[serde(with = "u256_dec")]
    pub attacker_budget: U256,
    pub block_environment: BlockEnvironment,
    pub limits: Limits,
    /// Private witness. Optional for setup-only commands (`bzprove pact`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<ScenarioInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetupInput {
    /// Creation code of the setup contract, constructor arguments appended.
    pub initcode: Bytes,
    /// Wei sent with the deployment.
    #[serde(with = "u256_dec")]
    pub value: U256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InvariantInput {
    /// The registered invariant list, in pact order.
    pub specs: Vec<InvariantSpecInput>,
    /// Index of the invariant this request targets.
    pub id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InvariantSpecInput {
    pub selector: FixedBytes<4>,
    /// 0 informational, 1 low, 2 medium, 3 high, 4 critical.
    pub tier: u8,
    /// Human-readable label. Not hashed, not sent to the guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockEnvironment {
    /// CHAINID inside the isolated EVM.
    pub evm_chain_id: u64,
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub coinbase: Address,
    pub prevrandao: B256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Limits {
    /// Gas limit of every scenario transaction.
    pub tx_gas_limit: u64,
    /// Maximum number of scenario transactions (at most 64).
    pub max_transactions: u32,
}

/// Private witness: the transaction sequence and the commitment salt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScenarioInput {
    pub transactions: Vec<ScenarioTxInput>,
    /// 32 random bytes. When absent the CLI draws a fresh salt from the OS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<B256>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScenarioTxInput {
    /// Call target. `null` or absent means contract creation.
    #[serde(default)]
    pub to: Option<Address>,
    #[serde(with = "u256_dec", default)]
    pub value: U256,
    #[serde(default)]
    pub data: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("unsupported schemaVersion {0}, expected 1")]
    SchemaVersion(u32),
    #[error("request has no `scenario` (private witness)")]
    MissingScenario,
    #[error("scenario has no salt")]
    MissingSalt,
}

impl ProofRequest {
    pub fn check_schema(&self) -> Result<(), RequestError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(RequestError::SchemaVersion(self.schema_version));
        }
        Ok(())
    }

    /// Registered invariants in ABI form.
    pub fn invariant_specs(&self) -> Vec<InvariantSpec> {
        self.invariant
            .specs
            .iter()
            .map(|spec| InvariantSpec { selector: spec.selector, tier: spec.tier })
            .collect()
    }

    fn base_input(&self) -> GuestInput {
        GuestInput {
            chainId: U256::from(self.chain_id),
            escrow: self.escrow,
            requestId: self.request_id,
            claimant: self.claimant,
            setupInitcode: self.setup.initcode.clone(),
            setupValue: self.setup.value,
            actorBudget: self.attacker_budget,
            evmChainId: U256::from(self.block_environment.evm_chain_id),
            blockNumber: U256::from(self.block_environment.number),
            blockTimestamp: U256::from(self.block_environment.timestamp),
            blockGasLimit: U256::from(self.block_environment.gas_limit),
            blockCoinbase: self.block_environment.coinbase,
            blockPrevrandao: self.block_environment.prevrandao,
            txGasLimit: U256::from(self.limits.tx_gas_limit),
            maxTransactions: U256::from(self.limits.max_transactions),
            invariants: self.invariant_specs(),
            invariantId: self.invariant.id,
            transactions: Vec::new(),
            salt: B256::ZERO,
        }
    }

    /// Guest input with an empty witness, for setup-only inspection.
    pub fn statement_input(&self) -> Result<GuestInput, RequestError> {
        self.check_schema()?;
        Ok(self.base_input())
    }

    /// Complete guest input. The scenario and its salt must be present.
    pub fn guest_input(&self) -> Result<GuestInput, RequestError> {
        self.check_schema()?;
        let scenario = self.scenario.as_ref().ok_or(RequestError::MissingScenario)?;
        let salt = scenario.salt.ok_or(RequestError::MissingSalt)?;
        let mut input = self.base_input();
        input.salt = salt;
        input.transactions = scenario
            .transactions
            .iter()
            .map(|tx| ScenarioTx {
                isCreate: tx.to.is_none(),
                to: tx.to.unwrap_or(Address::ZERO),
                value: tx.value,
                data: tx.data.clone(),
            })
            .collect();
        Ok(input)
    }
}

/// 256-bit integers as decimal strings; decimal, `0x` hex strings and JSON numbers on input.
pub mod u256_dec {
    use alloy_primitives::U256;
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &U256, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Number(u64),
        Text(String),
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<U256, D::Error> {
        match Repr::deserialize(deserializer)? {
            Repr::Number(n) => Ok(U256::from(n)),
            Repr::Text(text) => {
                let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                    Some(hex) => U256::from_str_radix(hex, 16),
                    None => U256::from_str_radix(&text, 10),
                };
                parsed.map_err(|_| D::Error::custom(format!("invalid 256-bit integer `{text}`")))
            }
        }
    }
}
