//! Tests of the proven statement, run natively against the same executor the SP1 guest runs.
//!
//! No proofs are involved here: these tests establish what the guest accepts and rejects.
//! Fixtures come from `scripts/local/fixtures.sh` (fixed salts, deterministic addresses).

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::SolType;
use bz_zk_lib::{
    evaluate,
    hashing::{finding_leaf, scenario_commitment, setup_config, setup_hash},
    inspect_setup, prove_statement, prove_statement_bytes,
    request::ProofRequest,
    types::{ACTOR, DEPLOYER, OBSERVER, PUBLIC_VALUES_LEN},
    GuestInput, InvariantSpec, InvariantValue, PublicValues, ScenarioTx, StatementError,
};
use serde_json::Value;

const SOLVENCY: &str = include_str!("../../fixtures/demo-solvency.request.json");
const FEE_RECIPIENT: &str = include_str!("../../fixtures/demo-fee-recipient.request.json");
const VECTORS: &str = include_str!("../../fixtures/vectors.json");

fn request(text: &str) -> ProofRequest {
    serde_json::from_str(text).expect("fixture parses")
}

fn input(text: &str) -> GuestInput {
    request(text).guest_input().expect("fixture has a scenario and a salt")
}

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("vectors parse")
}

fn hash(value: &Value) -> B256 {
    value.as_str().expect("string").parse().expect("32-byte hex")
}

fn encode(pv: &PublicValues) -> Vec<u8> {
    <PublicValues as SolType>::abi_encode(pv)
}

// ------------------------------------------------------------------------------ happy path

#[test]
fn solvency_scenario_takes_invariant_from_true_to_false() {
    let input = input(SOLVENCY);
    let evaluation = evaluate(&input).unwrap();
    assert_eq!(evaluation.before, InvariantValue::Holds);
    assert_eq!(evaluation.after, InvariantValue::Violated);
    assert!(evaluation.statement_holds());
    assert!(evaluation.transactions.iter().all(|tx| tx.success));
    assert_eq!(evaluation.transactions.len(), 2);

    let pv = prove_statement(&input).unwrap();
    assert_eq!(pv.invariantId, 0);
    assert_eq!(pv.chainId, U256::from(31337u64));
    assert_eq!(pv.requestId, U256::from(1u64));
}

#[test]
fn fee_recipient_scenario_takes_invariant_from_true_to_false() {
    let input = input(FEE_RECIPIENT);
    let evaluation = evaluate(&input).unwrap();
    assert_eq!(evaluation.before, InvariantValue::Holds);
    assert_eq!(evaluation.after, InvariantValue::Violated);
    assert_eq!(prove_statement(&input).unwrap().invariantId, 1);
}

#[test]
fn every_registered_invariant_holds_after_setup() {
    let statement = request(SOLVENCY).statement_input().unwrap();
    let (report, values) = inspect_setup(&statement).unwrap();
    assert_eq!(values, vec![InvariantValue::Holds; 3]);
    assert_ne!(report.target, Address::ZERO);
    assert_ne!(report.target, report.setup);
}

#[test]
fn execution_is_deterministic_and_matches_the_reference_vectors() {
    let vectors = vectors();
    for (text, key) in [(SOLVENCY, "solvency"), (FEE_RECIPIENT, "feeRecipient")] {
        let input = input(text);
        let first = prove_statement(&input).unwrap();
        let second = prove_statement(&input).unwrap();
        assert_eq!(encode(&first), encode(&second), "same input, same public values");

        assert_eq!(first.setupHash, hash(&vectors["setupHash"]));
        assert_eq!(first.invariantsHash, hash(&vectors["invariantsHash"]));
        assert_eq!(first.targetCodeHash, hash(&vectors["targetCodeHash"]));
        assert_eq!(first.exploitCommitment, hash(&vectors[key]["exploitCommitment"]));
        let expected: Bytes = vectors[key]["publicValues"].as_str().unwrap().parse().unwrap();
        assert_eq!(encode(&first), expected.to_vec());
        assert_eq!(expected.len(), PUBLIC_VALUES_LEN);
    }
}

#[test]
fn guest_entry_point_round_trips_abi_bytes() {
    let input = input(SOLVENCY);
    let bytes = <GuestInput as SolType>::abi_encode(&input);
    let committed = prove_statement_bytes(&bytes).unwrap();
    assert_eq!(committed, encode(&prove_statement(&input).unwrap()));

    // Truncated or padded input is not a valid encoding.
    assert!(matches!(
        prove_statement_bytes(&bytes[..bytes.len() - 1]),
        Err(StatementError::InvalidInput(_))
    ));
    assert!(matches!(prove_statement_bytes(&[]), Err(StatementError::InvalidInput(_))));
}

#[test]
fn guest_entry_point_accepts_exactly_one_encoding_per_input() {
    let input = input(SOLVENCY);
    let canonical = <GuestInput as SolType>::abi_encode(&input);
    assert!(prove_statement_bytes(&canonical).is_ok());

    // Same length, one dirty padding byte after the last transaction's 4-byte calldata.
    let mut dirty_padding = canonical.clone();
    let last = dirty_padding.len() - 1;
    assert_eq!(dirty_padding[last], 0, "the encoding ends with padding");
    dirty_padding[last] = 1;
    assert!(matches!(prove_statement_bytes(&dirty_padding), Err(StatementError::InvalidInput(_))));

    // Extra bytes appended after a complete encoding.
    let mut trailing = canonical.clone();
    trailing.extend_from_slice(&[0u8; 32]);
    assert!(matches!(prove_statement_bytes(&trailing), Err(StatementError::InvalidInput(_))));

    // Dirty upper bytes in a static address word. The encoding starts with the offset of the
    // (dynamic) struct, then chainId, then the escrow address at bytes 64..96.
    let mut dirty_address = canonical;
    assert_eq!(&dirty_address[76..96], input.escrow.as_slice());
    dirty_address[64] = 0xff;
    assert!(matches!(prove_statement_bytes(&dirty_address), Err(StatementError::InvalidInput(_))));
}

// ------------------------------------------------------------------------------ bindings

#[test]
fn public_values_bind_chain_escrow_request_and_claimant() {
    let base = input(SOLVENCY);
    let reference = prove_statement(&base).unwrap();

    let mut other_chain = base.clone();
    other_chain.chainId = U256::from(8453u64);
    let pv = prove_statement(&other_chain).unwrap();
    assert_eq!(pv.chainId, U256::from(8453u64));
    assert_ne!(encode(&pv), encode(&reference));

    let mut other_request = base.clone();
    other_request.requestId = U256::from(2u64);
    assert_eq!(prove_statement(&other_request).unwrap().requestId, U256::from(2u64));

    let mut other_claimant = base.clone();
    other_claimant.claimant = address!("0x00000000000000000000000000000000000000c1");
    assert_eq!(prove_statement(&other_claimant).unwrap().claimant, other_claimant.claimant);

    let mut other_escrow = base.clone();
    other_escrow.escrow = address!("0x00000000000000000000000000000000000000e5");
    assert_eq!(prove_statement(&other_escrow).unwrap().escrow, other_escrow.escrow);

    // None of the binding fields influences the execution itself.
    for pv in [
        prove_statement(&other_chain).unwrap(),
        prove_statement(&other_request).unwrap(),
        prove_statement(&other_claimant).unwrap(),
        prove_statement(&other_escrow).unwrap(),
    ] {
        assert_eq!(pv.targetCodeHash, reference.targetCodeHash);
        assert_eq!(pv.setupHash, reference.setupHash);
        assert_eq!(pv.exploitCommitment, reference.exploitCommitment);
    }
}

#[test]
fn target_code_hash_comes_from_the_state_not_from_the_input() {
    // GuestInput has no field for the code hash at all: the only way to influence it is to
    // deploy different code, which changes `setupInitcodeHash` and therefore `setupHash`.
    let input = input(SOLVENCY);
    let (report, _) = inspect_setup(&input).unwrap();
    assert_eq!(report.target_code_hash, hash(&vectors()["targetCodeHash"]));
    assert_eq!(report.setup, hash_to_address(&vectors()["setupAddress"]));
    assert_eq!(report.target, hash_to_address(&vectors()["targetAddress"]));
}

fn hash_to_address(value: &Value) -> Address {
    value.as_str().unwrap().parse().unwrap()
}

#[test]
fn setup_hash_covers_every_environment_parameter() {
    let base = input(SOLVENCY);
    let reference = setup_hash(&setup_config(&base));
    let variants: Vec<Box<dyn Fn(&mut GuestInput)>> = vec![
        Box::new(|i| i.setupValue += U256::from(1u8)),
        Box::new(|i| i.actorBudget += U256::from(1u8)),
        Box::new(|i| i.evmChainId += U256::from(1u8)),
        Box::new(|i| i.blockNumber += U256::from(1u8)),
        Box::new(|i| i.blockTimestamp += U256::from(1u8)),
        Box::new(|i| i.blockGasLimit += U256::from(1u8)),
        Box::new(|i| i.blockCoinbase = ACTOR),
        Box::new(|i| i.blockPrevrandao = B256::repeat_byte(7)),
        Box::new(|i| i.txGasLimit += U256::from(1u8)),
        Box::new(|i| i.maxTransactions += U256::from(1u8)),
        Box::new(|i| {
            let mut code = i.setupInitcode.to_vec();
            code.push(0);
            i.setupInitcode = code.into();
        }),
    ];
    for (index, mutate) in variants.iter().enumerate() {
        let mut changed = base.clone();
        mutate(&mut changed);
        assert_ne!(setup_hash(&setup_config(&changed)), reference, "variant {index}");
    }
    // The witness and the binding fields are not part of the setup.
    let mut witness_only = base.clone();
    witness_only.salt = B256::repeat_byte(9);
    witness_only.transactions.clear();
    witness_only.claimant = ACTOR;
    assert_eq!(setup_hash(&setup_config(&witness_only)), reference);
}

// ------------------------------------------------------------------------------ commitment

#[test]
fn commitment_opens_with_salt_and_transactions_only() {
    let input = input(SOLVENCY);
    let pv = prove_statement(&input).unwrap();
    assert_eq!(pv.exploitCommitment, scenario_commitment(input.salt, &input.transactions));

    // Independent re-derivation of abi.encode(bytes32, ScenarioTx[]) for a one-call scenario.
    let tx = ScenarioTx {
        isCreate: false,
        to: address!("0x00000000000000000000000000000000000000aa"),
        value: U256::from(5u8),
        data: vec![0x12, 0x34].into(),
    };
    let salt = B256::repeat_byte(0x42);
    let mut manual = Vec::new();
    let word = |v: u64| U256::from(v).to_be_bytes::<32>();
    manual.extend_from_slice(salt.as_slice()); // salt
    manual.extend_from_slice(&word(0x40)); // offset of the array
    manual.extend_from_slice(&word(1)); // array length
    manual.extend_from_slice(&word(0x20)); // offset of element 0
    manual.extend_from_slice(&word(0)); // isCreate
    manual.extend_from_slice(&word(0xaa)); // to
    manual.extend_from_slice(&word(5)); // value
    manual.extend_from_slice(&word(0x80)); // offset of data
    manual.extend_from_slice(&word(2)); // data length
    let mut data = [0u8; 32];
    data[..2].copy_from_slice(&[0x12, 0x34]);
    manual.extend_from_slice(&data);
    assert_eq!(scenario_commitment(salt, &[tx]), keccak256(&manual));
}

#[test]
fn a_fresh_salt_hides_the_same_scenario() {
    let base = input(SOLVENCY);
    let mut resalted = base.clone();
    resalted.salt = B256::repeat_byte(0x99);
    let a = prove_statement(&base).unwrap();
    let b = prove_statement(&resalted).unwrap();
    assert_ne!(a.exploitCommitment, b.exploitCommitment);
    assert_ne!(
        finding_leaf(a.exploitCommitment, a.invariantId),
        finding_leaf(b.exploitCommitment, b.invariantId)
    );
    // Everything else about the statement is identical.
    assert_eq!(a.setupHash, b.setupHash);
    assert_eq!(a.targetCodeHash, b.targetCodeHash);
}

#[test]
fn finding_leaf_is_bound_to_the_invariant_id() {
    let v = vectors();
    let commitment = hash(&v["solvency"]["exploitCommitment"]);
    assert_eq!(finding_leaf(commitment, 0), hash(&v["solvency"]["findingLeaf"]));
    assert_ne!(finding_leaf(commitment, 0), finding_leaf(commitment, 1));
}

// ------------------------------------------------------------------------------ rejections

#[test]
fn rejects_a_scenario_that_does_not_violate_the_invariant() {
    // The solvency scenario does not touch invariant 2 (fee bounds).
    let mut input = input(SOLVENCY);
    input.invariantId = 2;
    assert_eq!(
        prove_statement(&input),
        Err(StatementError::InvariantNotViolated { id: 2, value: InvariantValue::Holds })
    );

    // The fee-recipient scenario does not break solvency.
    let mut input = self::input(FEE_RECIPIENT);
    input.invariantId = 0;
    assert!(matches!(prove_statement(&input), Err(StatementError::InvariantNotViolated { id: 0, .. })));

    // An empty scenario proves nothing.
    let mut input = self::input(SOLVENCY);
    input.transactions.clear();
    assert!(matches!(prove_statement(&input), Err(StatementError::InvariantNotViolated { .. })));
}

#[test]
fn rejects_an_incomplete_scenario() {
    // Depositing alone keeps the vault solvent; the second transaction is what breaks it.
    let mut input = input(SOLVENCY);
    input.transactions.truncate(1);
    assert!(matches!(prove_statement(&input), Err(StatementError::InvariantNotViolated { .. })));
}

#[test]
fn rejects_an_invariant_that_is_not_registered_or_not_evaluable() {
    let mut input = input(SOLVENCY);
    input.invariantId = 3;
    assert!(matches!(prove_statement(&input), Err(StatementError::InvalidInput(_))));

    // A selector the setup contract does not implement reverts: that is "indeterminate", which
    // is neither true before nor false after.
    let mut input = self::input(SOLVENCY);
    input.invariants[0] = InvariantSpec { selector: [0xde, 0xad, 0xbe, 0xef].into(), tier: 4 };
    assert_eq!(
        prove_statement(&input),
        Err(StatementError::InvariantNotInitiallyTrue { id: 0, value: InvariantValue::Indeterminate })
    );

    // `target()` returns an address, not a bool: malformed for an invariant.
    let mut input = self::input(SOLVENCY);
    input.invariants[0] = InvariantSpec { selector: [0xd4, 0xb8, 0x39, 0x92].into(), tier: 4 };
    assert!(matches!(
        prove_statement(&input),
        Err(StatementError::InvariantNotInitiallyTrue { value: InvariantValue::Indeterminate, .. })
    ));
}

#[test]
fn changing_the_invariant_list_changes_the_invariants_hash() {
    let base = input(SOLVENCY);
    let reference = prove_statement(&base).unwrap();

    let mut retiered = base.clone();
    retiered.invariants[0].tier = 1;
    let pv = prove_statement(&retiered).unwrap();
    assert_ne!(pv.invariantsHash, reference.invariantsHash, "tier is part of the hash");

    let mut shorter = base.clone();
    shorter.invariants.pop();
    assert_ne!(prove_statement(&shorter).unwrap().invariantsHash, reference.invariantsHash);
}

#[test]
fn rejects_an_incorrect_setup() {
    // Garbage initcode: the deployment halts.
    let mut input = input(SOLVENCY);
    input.setupInitcode = vec![0xfe].into();
    assert_eq!(prove_statement(&input), Err(StatementError::SetupFailed));

    // The real setup reverts without a seed deposit.
    let mut input = self::input(SOLVENCY);
    input.setupValue = U256::ZERO;
    assert_eq!(prove_statement(&input), Err(StatementError::SetupFailed));

    // Empty initcode is rejected before the EVM starts.
    let mut input = self::input(SOLVENCY);
    input.setupInitcode = Bytes::new();
    assert!(matches!(prove_statement(&input), Err(StatementError::InvalidInput(_))));

    // Initcode that deploys a contract without `target()`: STOP as runtime code.
    // PUSH1 1, PUSH1 0, RETURN after storing 0x00 -> runtime = single STOP byte.
    let mut input = self::input(SOLVENCY);
    input.setupInitcode = vec![0x60, 0x00, 0x60, 0x00, 0x53, 0x60, 0x01, 0x60, 0x00, 0xf3].into();
    input.setupValue = U256::ZERO;
    assert_eq!(prove_statement(&input), Err(StatementError::TargetNotDeployed));
}

#[test]
fn a_different_setup_gives_a_different_setup_hash_even_when_it_runs() {
    // More seed capital is a different, perfectly valid setup. A proof over it carries another
    // setupHash, so the escrow (which stores the pact's hash) rejects it.
    let base = input(SOLVENCY);
    let mut richer = base.clone();
    richer.setupValue = base.setupValue * U256::from(2u8);
    let pv = prove_statement(&richer).unwrap();
    assert_ne!(pv.setupHash, prove_statement(&base).unwrap().setupHash);
}

#[test]
fn the_budget_is_all_the_scenario_account_has() {
    // The deposit needs 1 ether; with less, the transaction is invalid and no proof exists.
    let mut input = input(SOLVENCY);
    input.actorBudget = U256::from(999_999_999_999_999_999u64);
    assert_eq!(prove_statement(&input), Err(StatementError::TransactionRejected { index: 0 }));
}

#[test]
fn enforces_structural_limits() {
    let base = input(SOLVENCY);

    let mut too_many = base.clone();
    too_many.maxTransactions = U256::from(1u8);
    assert!(matches!(prove_statement(&too_many), Err(StatementError::InvalidInput(_))));

    let mut over_program_limit = base.clone();
    over_program_limit.maxTransactions = U256::from(65u8);
    assert!(matches!(prove_statement(&over_program_limit), Err(StatementError::InvalidInput(_))));

    let mut bad_create = base.clone();
    bad_create.transactions[0].isCreate = true;
    assert!(matches!(prove_statement(&bad_create), Err(StatementError::InvalidInput(_))));

    let mut bad_tier = base.clone();
    bad_tier.invariants[1].tier = 5;
    assert!(matches!(prove_statement(&bad_tier), Err(StatementError::InvalidInput(_))));

    let mut no_invariants = base.clone();
    no_invariants.invariants.clear();
    assert!(matches!(prove_statement(&no_invariants), Err(StatementError::InvalidInput(_))));

    let mut tiny_gas = base.clone();
    tiny_gas.txGasLimit = U256::from(20_999u64);
    assert!(matches!(prove_statement(&tiny_gas), Err(StatementError::InvalidInput(_))));

    let mut gas_over_block = base.clone();
    gas_over_block.txGasLimit = base.blockGasLimit + U256::from(1u8);
    assert!(matches!(prove_statement(&gas_over_block), Err(StatementError::InvalidInput(_))));

    let mut zero_chain = base.clone();
    zero_chain.evmChainId = U256::ZERO;
    assert!(matches!(prove_statement(&zero_chain), Err(StatementError::InvalidInput(_))));

    // All scenario transactions share one block: together they must fit under its gas limit.
    let mut over_block = base.clone();
    over_block.maxTransactions = U256::from(8u8);
    over_block.txGasLimit = base.blockGasLimit / U256::from(8u8) + U256::from(1u8);
    assert!(matches!(prove_statement(&over_block), Err(StatementError::InvalidInput(_))));
    let mut exactly_full = base.clone();
    exactly_full.maxTransactions = U256::from(8u8);
    exactly_full.txGasLimit = base.blockGasLimit / U256::from(8u8);
    assert!(prove_statement(&exactly_full).is_ok());
}

#[test]
fn a_reverting_transaction_is_allowed_but_changes_nothing() {
    // Withdrawing without a deposit reverts. The nonce still advances, the following
    // transactions still run, and the outcome is the same as without it.
    let base = input(SOLVENCY);
    let vault = base.transactions[0].to;
    let mut padded = base.clone();
    padded.transactions.insert(
        0,
        ScenarioTx {
            isCreate: false,
            to: vault,
            value: U256::ZERO,
            // withdraw(uint256) with amount 1
            data: [&[0x2e, 0x1a, 0x7d, 0x4d][..], &U256::from(1u8).to_be_bytes::<32>()].concat().into(),
        },
    );
    let evaluation = evaluate(&padded).unwrap();
    assert!(!evaluation.transactions[0].success);
    assert!(evaluation.transactions[1].success && evaluation.transactions[2].success);
    assert!(evaluation.statement_holds());
    // A different transaction list is a different commitment.
    assert_ne!(evaluation.commitment, evaluate(&base).unwrap().commitment);
}

#[test]
fn a_contract_creation_transaction_is_an_ordinary_transaction() {
    // Deploying an empty contract from the scenario account is valid and harmless.
    let mut input = input(FEE_RECIPIENT);
    input.transactions.insert(
        0,
        ScenarioTx {
            isCreate: true,
            to: Address::ZERO,
            value: U256::ZERO,
            data: vec![0x60, 0x00, 0x60, 0x00, 0xf3].into(),
        },
    );
    let evaluation = evaluate(&input).unwrap();
    assert!(evaluation.transactions[0].success);
    assert!(evaluation.statement_holds());
}

#[test]
fn fixed_accounts_are_distinct_and_documented() {
    for (name, expected) in [
        ("breachzero.zk.deployer", DEPLOYER),
        ("breachzero.zk.actor", ACTOR),
        ("breachzero.zk.observer", OBSERVER),
    ] {
        assert_eq!(Address::from_slice(&keccak256(name.as_bytes())[12..]), expected, "{name}");
    }
    assert!(DEPLOYER != ACTOR && ACTOR != OBSERVER && DEPLOYER != OBSERVER);
}

#[test]
fn request_json_round_trips_and_rejects_unknown_fields() {
    let parsed = request(SOLVENCY);
    let again: ProofRequest = serde_json::from_str(&serde_json::to_string(&parsed).unwrap()).unwrap();
    assert_eq!(parsed, again);

    let mut value: Value = serde_json::from_str(SOLVENCY).unwrap();
    value["unexpected"] = Value::Bool(true);
    assert!(serde_json::from_value::<ProofRequest>(value).is_err());

    let mut value: Value = serde_json::from_str(SOLVENCY).unwrap();
    value["schemaVersion"] = 2.into();
    let request: ProofRequest = serde_json::from_value(value).unwrap();
    assert!(request.guest_input().is_err());

    // 256-bit integers accept decimal strings, hex strings and plain numbers.
    let mut value: Value = serde_json::from_str(SOLVENCY).unwrap();
    value["attackerBudget"] = "0x1bc16d674ec80000".into();
    value["requestId"] = 1.into();
    let request: ProofRequest = serde_json::from_value(value).unwrap();
    assert_eq!(request.attacker_budget, parsed.attacker_budget);
    assert_eq!(request.request_id, parsed.request_id);
}
