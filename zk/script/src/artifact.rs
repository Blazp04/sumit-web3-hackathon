//! Proof artifact: the JSON document `bzprove prove` writes and `bzprove verify` reads.
//!
//! It contains only what goes on-chain (public values and proof bytes) plus the decoded public
//! fields for convenience. It never contains the witness, the salt, or execution metadata such
//! as cycle counts; those go to separate, private files.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::{SolType, SolValue};
use bz_zk_lib::{hashing::finding_leaf, request::u256_dec, types::PUBLIC_VALUES_LEN, PublicValues};
use serde::{Deserialize, Serialize};

use crate::error::{CliError, CliResult};

pub const ARTIFACT_SCHEMA_VERSION: u32 = 1;

/// bytes4(keccak256("BreachZero.MockProof.v1")), the prefix of every mock seal. Must equal
/// `LocalMockVerifier.MOCK_PROOF_PREFIX`.
pub fn mock_proof_prefix() -> [u8; 4] {
    let hash = keccak256(b"BreachZero.MockProof.v1");
    [hash[0], hash[1], hash[2], hash[3]]
}

/// The 36-byte mock seal accepted by `LocalMockVerifier` (chain 31337 only):
/// `prefix ++ keccak256(abi.encode(programVKey, keccak256(publicValues)))`.
pub fn mock_seal(program_vkey: B256, public_values: &[u8]) -> Vec<u8> {
    let digest = keccak256((program_vkey, keccak256(public_values)).abi_encode_params());
    let mut seal = mock_proof_prefix().to_vec();
    seal.extend_from_slice(digest.as_slice());
    seal
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProofMode {
    /// Integrity-only seal for local integration tests. Not a proof.
    Mock,
    /// SP1 Groth16 proof (zero-knowledge, verifiable on-chain).
    Groth16,
}

impl ProofMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mock => "mock",
            Self::Groth16 => "groth16",
        }
    }
}

/// Decoded public values in JSON form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicFields {
    #[serde(with = "u256_dec")]
    pub request_id: U256,
    pub chain_id: u64,
    pub escrow: Address,
    pub claimant: Address,
    pub invariant_id: u32,
    pub target_code_hash: B256,
    pub setup_hash: B256,
    pub invariants_hash: B256,
    pub exploit_commitment: B256,
}

impl PublicFields {
    pub fn from_public_values(pv: &PublicValues) -> CliResult<Self> {
        let chain_id = u64::try_from(pv.chainId)
            .map_err(|_| CliError::input("E_INVALID_PUBLIC_VALUES", "chainId exceeds 64 bits"))?;
        Ok(Self {
            request_id: pv.requestId,
            chain_id,
            escrow: pv.escrow,
            claimant: pv.claimant,
            invariant_id: pv.invariantId,
            target_code_hash: pv.targetCodeHash,
            setup_hash: pv.setupHash,
            invariants_hash: pv.invariantsHash,
            exploit_commitment: pv.exploitCommitment,
        })
    }
}

/// Strictly decodes ABI-encoded public values (exact length, canonical padding).
pub fn decode_public_values(bytes: &[u8]) -> CliResult<PublicValues> {
    if bytes.len() != PUBLIC_VALUES_LEN {
        return Err(CliError::input(
            "E_INVALID_PUBLIC_VALUES",
            format!("public values must be {PUBLIC_VALUES_LEN} bytes, got {}", bytes.len()),
        ));
    }
    <PublicValues as SolType>::abi_decode_validate(bytes).map_err(|_| {
        CliError::input("E_INVALID_PUBLIC_VALUES", "public values are not a canonical ABI encoding")
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofArtifact {
    pub schema_version: u32,
    pub success: bool,
    pub mode: ProofMode,
    /// `true` only for a real Groth16 proof. A mock artifact proves nothing.
    pub cryptographic: bool,
    /// "sp1-groth16" or "mock".
    pub proof_system: String,
    #[serde(flatten)]
    pub public: PublicFields,
    /// Leaf of this finding in the findings Merkle tree.
    pub finding_leaf: B256,
    #[serde(rename = "programVKey")]
    pub program_vkey: B256,
    pub public_values: Bytes,
    pub proof: Bytes,
    /// First four bytes of the proof: the Groth16 verifier selector, or the mock prefix.
    pub verifier_selector: Bytes,
    pub sp1_version: String,
    pub circuit_version: String,
    /// Unix seconds.
    pub created_at: u64,
}

impl ProofArtifact {
    pub fn new(
        mode: ProofMode,
        program_vkey: B256,
        public_values: Vec<u8>,
        proof: Vec<u8>,
        sp1_version: &str,
        circuit_version: &str,
        created_at: u64,
    ) -> CliResult<Self> {
        let decoded = decode_public_values(&public_values)?;
        let public = PublicFields::from_public_values(&decoded)?;
        let selector = proof.get(..4).unwrap_or_default().to_vec();
        Ok(Self {
            schema_version: ARTIFACT_SCHEMA_VERSION,
            success: true,
            mode,
            cryptographic: mode == ProofMode::Groth16,
            proof_system: match mode {
                ProofMode::Mock => "mock".into(),
                ProofMode::Groth16 => "sp1-groth16".into(),
            },
            finding_leaf: finding_leaf(public.exploit_commitment, public.invariant_id),
            public,
            program_vkey,
            public_values: public_values.into(),
            proof: proof.into(),
            verifier_selector: selector.into(),
            sp1_version: sp1_version.into(),
            circuit_version: circuit_version.into(),
            created_at,
        })
    }

    /// Checks that the descriptive fields agree with the public values and the mode. A tampered
    /// artifact fails here before any proof check runs.
    pub fn check_consistency(&self) -> CliResult<()> {
        let bad = |message: &str| CliError::rejected("E_ARTIFACT_INCONSISTENT", message);
        if self.schema_version != ARTIFACT_SCHEMA_VERSION {
            return Err(CliError::input("E_SCHEMA_VERSION", "unsupported artifact schemaVersion"));
        }
        let decoded = decode_public_values(&self.public_values)?;
        if PublicFields::from_public_values(&decoded)? != self.public {
            return Err(bad("public fields do not match the encoded public values"));
        }
        if self.finding_leaf != finding_leaf(self.public.exploit_commitment, self.public.invariant_id) {
            return Err(bad("findingLeaf does not match the commitment and invariant id"));
        }
        if self.cryptographic != (self.mode == ProofMode::Groth16) {
            return Err(bad("`cryptographic` does not match the proof mode"));
        }
        let expected_system = match self.mode {
            ProofMode::Mock => "mock",
            ProofMode::Groth16 => "sp1-groth16",
        };
        if self.proof_system != expected_system {
            return Err(bad("`proofSystem` does not match the proof mode"));
        }
        if self.proof.get(..4).unwrap_or_default() != self.verifier_selector.as_ref() {
            return Err(bad("verifierSelector does not match the proof bytes"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_prefix_is_stable() {
        // cast keccak "BreachZero.MockProof.v1" | cut -c1-10
        assert_eq!(hex::encode(mock_proof_prefix()), "c26f238a");
    }
}
