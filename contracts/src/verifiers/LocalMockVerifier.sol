// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ISP1Verifier} from "../interfaces/ISP1Verifier.sol";

/// @title LocalMockVerifier
/// @notice Stand-in for the SP1 Groth16 verifier, for local integration tests only.
/// @dev THIS IS NOT A PROOF VERIFIER. It accepts a "mock seal" that anyone can compute from the
///      verification key and the public values, so it provides no soundness at all. It exists so
///      the escrow flow can be exercised on Anvil without the hardware real proving needs.
///
///      Guard rails:
///      - the constructor and `verifyProof` both revert unless `block.chainid == 31337`;
///      - `IS_MOCK_VERIFIER()` lets `AuditEscrow` refuse this contract on any other chain;
///      - a mock seal is 36 bytes and starts with `MOCK_PROOF_PREFIX`, so it can never be confused
///        with a Groth16 proof (356 bytes, starts with the verifier hash selector), and a real
///        proof is never accepted here.
contract LocalMockVerifier is ISP1Verifier {
    uint256 public constant LOCAL_CHAIN_ID = 31337;

    /// @notice First four bytes of every mock seal: bytes4(keccak256("BreachZero.MockProof.v1")).
    bytes4 public constant MOCK_PROOF_PREFIX = bytes4(keccak256("BreachZero.MockProof.v1"));

    /// @notice Marker read by `AuditEscrow` to detect a mock verifier.
    bool public constant IS_MOCK_VERIFIER = true;

    error MockVerifierOnlyOnLocalChain(uint256 chainId);
    error NotAMockProof();
    error MockProofMismatch();

    constructor() {
        if (block.chainid != LOCAL_CHAIN_ID) revert MockVerifierOnlyOnLocalChain(block.chainid);
    }

    /// @notice The mock seal for a verification key and public values.
    function mockProof(bytes32 programVKey, bytes calldata publicValues) public pure returns (bytes memory) {
        return abi.encodePacked(MOCK_PROOF_PREFIX, keccak256(abi.encode(programVKey, keccak256(publicValues))));
    }

    /// @inheritdoc ISP1Verifier
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes)
        external
        view
    {
        if (block.chainid != LOCAL_CHAIN_ID) revert MockVerifierOnlyOnLocalChain(block.chainid);
        if (proofBytes.length != 36 || bytes4(proofBytes[:4]) != MOCK_PROOF_PREFIX) revert NotAMockProof();
        if (bytes32(proofBytes[4:36]) != keccak256(abi.encode(programVKey, keccak256(publicValues)))) {
            revert MockProofMismatch();
        }
    }
}
