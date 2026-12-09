//! BreachZero SP1 guest.
//!
//! Reads one ABI-encoded `GuestInput`, runs the scenario in an isolated revm instance and commits
//! the ABI-encoded `PublicValues`. If the statement does not hold (the invariant is not true
//! after setup, or not false after the scenario) the program panics, so the execution has a
//! non-zero exit code and no valid proof of it can exist.
//!
//! Nothing but the public values leaves the guest: no hints, no logs, no private data.
#![no_main]
sp1_zkvm::entrypoint!(main);

pub fn main() {
    let input = sp1_zkvm::io::read_vec();
    match bz_zk_lib::prove_statement_bytes(&input) {
        Ok(public_values) => sp1_zkvm::io::commit_slice(&public_values),
        // The error only names the failed check, never witness contents.
        Err(error) => panic!("statement does not hold: {error}"),
    }
}
