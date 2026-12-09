//! BreachZero ZK statement library.
//!
//! * [`types`]: ABI types and program constants (mirrored in Solidity).
//! * [`hashing`]: setup / invariant hashes, the scenario commitment and the findings Merkle tree.
//! * [`executor`]: the isolated revm execution that the SP1 guest proves.
//! * [`request`]: JSON proof requests (host only, behind the `serde` feature).

extern crate alloc;

pub mod executor;
pub mod hashing;
#[cfg(feature = "serde")]
pub mod request;
pub mod types;

pub use executor::{
    evaluate, inspect_setup, prove_statement, prove_statement_bytes, Evaluation, InvariantValue,
    SetupReport, StatementError, TxReport,
};
pub use types::{GuestInput, InvariantSpec, PublicValues, ScenarioTx, SetupConfig};
