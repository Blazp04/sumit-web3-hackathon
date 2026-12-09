//! Hashes and commitments of the BreachZero statement.
//!
//! Each function documents the Solidity expression it must equal. The Solidity side lives in
//! `contracts/src/libraries/ProofTypes.sol`.

use alloc::vec::Vec;

use alloy_primitives::{keccak256, B256, U256};
use alloy_sol_types::{SolType, SolValue};

use crate::types::{
    GuestInput, InvariantSpec, ScenarioTx, SetupConfig, EVM_SPEC_PRAGUE, INVARIANT_CONVENTION,
};

/// Builds the [`SetupConfig`] of a guest input.
pub fn setup_config(input: &GuestInput) -> SetupConfig {
    SetupConfig {
        setupInitcodeHash: keccak256(&input.setupInitcode),
        setupValue: input.setupValue,
        actorBudget: input.actorBudget,
        evmChainId: input.evmChainId,
        evmSpec: U256::from(EVM_SPEC_PRAGUE),
        blockNumber: input.blockNumber,
        blockTimestamp: input.blockTimestamp,
        blockGasLimit: input.blockGasLimit,
        blockCoinbase: input.blockCoinbase,
        blockPrevrandao: input.blockPrevrandao,
        txGasLimit: input.txGasLimit,
        maxTransactions: input.maxTransactions,
    }
}

/// `keccak256(abi.encode(config))`
pub fn setup_hash(config: &SetupConfig) -> B256 {
    keccak256(<SetupConfig as SolType>::abi_encode(config))
}

/// `keccak256(abi.encode(uint256(INVARIANT_CONVENTION), specs))`
pub fn invariants_hash(specs: &[InvariantSpec]) -> B256 {
    let convention = U256::from(INVARIANT_CONVENTION);
    keccak256((convention, specs).abi_encode_params())
}

/// `keccak256(abi.encode(salt, transactions))`
///
/// The salt is 32 fresh random bytes, which makes the commitment hiding: without it a short or
/// guessable scenario could be brute-forced against the public commitment.
pub fn scenario_commitment(salt: B256, transactions: &[ScenarioTx]) -> B256 {
    keccak256((salt, transactions).abi_encode_params())
}

/// Leaf of the findings tree: `keccak256(bytes.concat(keccak256(abi.encode(commitment, invariantId))))`.
///
/// Double hashing keeps a 64-byte leaf preimage from being confused with an inner node.
pub fn finding_leaf(commitment: B256, invariant_id: u32) -> B256 {
    keccak256(keccak256((commitment, invariant_id).abi_encode_params()))
}

/// Commutative node hash, identical to OpenZeppelin `MerkleProof` (sorted pair, keccak256).
pub fn hash_pair(a: B256, b: B256) -> B256 {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(lo.as_slice());
    buf[32..].copy_from_slice(hi.as_slice());
    keccak256(buf)
}

/// A complete binary Merkle tree over a power-of-two number of leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTree {
    /// `layers[0]` are the leaves, the last layer is the single root.
    layers: Vec<Vec<B256>>,
}

impl MerkleTree {
    /// Builds the tree. Returns `None` unless the number of leaves is a power of two (>= 1).
    pub fn new(leaves: Vec<B256>) -> Option<Self> {
        if leaves.is_empty() || !leaves.len().is_power_of_two() {
            return None;
        }
        let mut layers = alloc::vec![leaves];
        while layers.last().map(Vec::len) != Some(1) {
            let prev = layers.last().expect("non-empty");
            let next = prev.chunks(2).map(|pair| hash_pair(pair[0], pair[1])).collect();
            layers.push(next);
        }
        Some(Self { layers })
    }

    pub fn root(&self) -> B256 {
        self.layers.last().expect("non-empty")[0]
    }

    pub fn leaves(&self) -> &[B256] {
        &self.layers[0]
    }

    /// Sibling path of the leaf at `index`, bottom-up.
    pub fn proof(&self, mut index: usize) -> Option<Vec<B256>> {
        if index >= self.layers[0].len() {
            return None;
        }
        let mut path = Vec::with_capacity(self.layers.len() - 1);
        for layer in &self.layers[..self.layers.len() - 1] {
            path.push(layer[index ^ 1]);
            index >>= 1;
        }
        Some(path)
    }
}

/// Recomputes the root from a leaf and its sibling path (same walk as OpenZeppelin `processProof`).
pub fn merkle_root_from_proof(leaf: B256, proof: &[B256]) -> B256 {
    proof.iter().fold(leaf, |acc, sibling| hash_pair(acc, *sibling))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn merkle_proofs_verify_for_every_leaf() {
        let leaves: Vec<B256> = (0u8..8).map(|i| keccak256([i])).collect();
        let tree = MerkleTree::new(leaves.clone()).unwrap();
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = tree.proof(i).unwrap();
            assert_eq!(proof.len(), 3);
            assert_eq!(merkle_root_from_proof(*leaf, &proof), tree.root());
        }
        assert!(tree.proof(8).is_none());
    }

    #[test]
    fn merkle_rejects_non_power_of_two() {
        assert!(MerkleTree::new(vec![]).is_none());
        assert!(MerkleTree::new(vec![B256::ZERO; 3]).is_none());
        assert_eq!(MerkleTree::new(vec![B256::ZERO]).unwrap().root(), B256::ZERO);
    }

    #[test]
    fn commitment_depends_on_salt_and_transactions() {
        let tx = ScenarioTx {
            isCreate: false,
            to: crate::types::ACTOR,
            value: U256::from(1u8),
            data: vec![0xde, 0xad].into(),
        };
        let a = scenario_commitment(B256::repeat_byte(1), core::slice::from_ref(&tx));
        let b = scenario_commitment(B256::repeat_byte(2), core::slice::from_ref(&tx));
        let c = scenario_commitment(B256::repeat_byte(1), &[]);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(a, scenario_commitment(B256::repeat_byte(1), &[tx]));
    }

    #[test]
    fn invariants_hash_binds_selector_tier_and_order() {
        let s0 = InvariantSpec { selector: [1, 2, 3, 4].into(), tier: 4 };
        let s1 = InvariantSpec { selector: [5, 6, 7, 8].into(), tier: 3 };
        let base = invariants_hash(&[s0.clone(), s1.clone()]);
        assert_ne!(base, invariants_hash(&[s1.clone(), s0.clone()]));
        let lower = InvariantSpec { selector: [1, 2, 3, 4].into(), tier: 3 };
        assert_ne!(base, invariants_hash(&[lower, s1]));
    }
}
