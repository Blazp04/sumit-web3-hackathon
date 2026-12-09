//! ABI types shared by the SP1 guest, the host CLI and the Solidity contracts.
//!
//! Everything that is hashed or committed is defined with `sol!`, so the Rust encoding is the
//! Solidity ABI encoding by construction. The mirror definitions live in
//! `contracts/src/libraries/ProofTypes.sol`; `contracts/test/ProofTypes.t.sol` and
//! `zk/lib/tests/vectors.rs` pin both sides to the same test vectors.

use alloy_primitives::{address, Address};
use alloy_sol_types::sol;

sol! {
    /// Public values committed by the guest. ABI-encoded, 9 static words = 288 bytes.
    /// Mirror of `ProofTypes.PublicValues`.
    #[derive(Debug, PartialEq, Eq)]
    struct PublicValues {
        /// Chain the escrow lives on. Prevents replay across chains.
        uint256 chainId;
        /// Escrow the proof is addressed to. Prevents replay across deployments.
        address escrow;
        /// Community request the finding belongs to.
        uint256 requestId;
        /// keccak256 of the target's runtime bytecode, read from the EVM state after setup.
        bytes32 targetCodeHash;
        /// keccak256(abi.encode(SetupConfig)): setup initcode and the whole execution environment.
        bytes32 setupHash;
        /// keccak256(abi.encode(uint256 convention, InvariantSpec[])): invariants and their tiers.
        bytes32 invariantsHash;
        /// Index of the violated invariant inside the registered invariant list.
        uint32 invariantId;
        /// Reward recipient. Bound into the proof, so a relayer cannot redirect the payment.
        address claimant;
        /// Hiding commitment to the private scenario: keccak256(abi.encode(salt, ScenarioTx[])).
        bytes32 exploitCommitment;
    }

    /// One registered invariant: a view function on the setup contract returning `bool`, and the
    /// reward tier agreed for it before the audit. The guest never interprets `tier`; it is only
    /// hashed, which binds the proof to the exact invariant-to-tier mapping stored on-chain.
    #[derive(Debug, PartialEq, Eq)]
    struct InvariantSpec {
        bytes4 selector;
        uint8 tier;
    }

    /// Everything that defines the execution environment. All fields are static, so
    /// `abi.encode(SetupConfig)` is the plain concatenation of 12 words.
    #[derive(Debug, PartialEq, Eq)]
    struct SetupConfig {
        /// keccak256 of the setup contract's creation code (constructor arguments included).
        bytes32 setupInitcodeHash;
        /// Wei sent with the setup deployment.
        uint256 setupValue;
        /// Wei the scenario account starts with. It cannot obtain funds any other way.
        uint256 actorBudget;
        /// Value returned by CHAINID inside the isolated EVM.
        uint256 evmChainId;
        /// Fixed EVM specification, see `EVM_SPEC_PRAGUE`.
        uint256 evmSpec;
        uint256 blockNumber;
        uint256 blockTimestamp;
        uint256 blockGasLimit;
        address blockCoinbase;
        bytes32 blockPrevrandao;
        /// Gas limit of every scenario transaction.
        uint256 txGasLimit;
        /// Upper bound on the number of scenario transactions.
        uint256 maxTransactions;
    }

    /// One private scenario transaction, always sent by `ACTOR`.
    #[derive(Debug, PartialEq, Eq)]
    struct ScenarioTx {
        /// Contract creation instead of a call; `to` must then be the zero address.
        bool isCreate;
        address to;
        uint256 value;
        bytes data;
    }

    /// Complete guest input. The first group is the public statement, the last two fields are the
    /// private witness. Passed to the guest ABI-encoded as a single byte vector.
    #[derive(Debug, PartialEq, Eq)]
    struct GuestInput {
        // --- binding (public) ---
        uint256 chainId;
        address escrow;
        uint256 requestId;
        address claimant;
        // --- setup and environment (public) ---
        bytes setupInitcode;
        uint256 setupValue;
        uint256 actorBudget;
        uint256 evmChainId;
        uint256 blockNumber;
        uint256 blockTimestamp;
        uint256 blockGasLimit;
        address blockCoinbase;
        bytes32 blockPrevrandao;
        uint256 txGasLimit;
        uint256 maxTransactions;
        // --- invariants (public) ---
        InvariantSpec[] invariants;
        uint32 invariantId;
        // --- witness (private) ---
        ScenarioTx[] transactions;
        bytes32 salt;
    }

    /// Interface every setup contract must expose.
    interface ISetup {
        function target() external view returns (address);
    }
}

/// Account that deploys the setup contract. It holds exactly `setupValue` before the deployment.
/// address(uint160(uint256(keccak256("breachzero.zk.deployer"))))
pub const DEPLOYER: Address = address!("0x210697388B212892908C2B86b67dBcf73B652b14");

/// Account that sends every scenario transaction. It holds exactly `actorBudget`.
/// address(uint160(uint256(keccak256("breachzero.zk.actor"))))
pub const ACTOR: Address = address!("0x5184B64bC4e51533B3025C21CfF5fB81900E0a30");

/// Account used for read-only calls (`target()` and invariant evaluation). Never funded and its
/// calls are never committed to the state.
/// address(uint160(uint256(keccak256("breachzero.zk.observer"))))
pub const OBSERVER: Address = address!("0x258Ca2dE97aF8ecFD2c9b808f4ABf422B98405C5");

/// The only EVM specification this program executes: Prague.
pub const EVM_SPEC_PRAGUE: u64 = 1;

/// Invariant evaluation convention, hashed into `invariantsHash`.
///
/// Version 1: an invariant *holds* iff the call succeeds and returns exactly `abi.encode(true)`.
/// It is *violated* iff the call succeeds and returns exactly `abi.encode(false)`. A revert, an
/// out-of-gas halt or malformed return data is neither, and no proof can be produced from it.
pub const INVARIANT_CONVENTION: u64 = 1;

/// Hard limits compiled into the program (part of the verification key).
pub const MAX_INVARIANTS: usize = 64;
pub const MAX_TRANSACTIONS: usize = 64;
/// Gas given to each read-only call.
pub const VIEW_GAS_LIMIT: u64 = 5_000_000;
/// Highest reward tier (0 = informational .. 4 = critical).
pub const MAX_TIER: u8 = 4;

/// Length of the ABI-encoded [`PublicValues`].
pub const PUBLIC_VALUES_LEN: usize = 9 * 32;
