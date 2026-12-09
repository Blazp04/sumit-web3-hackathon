// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {ProofTypes} from "./ProofTypes.sol";

/// @title FindingsTree
/// @notice Membership checks for the findings Merkle tree committed at report delivery.
/// @dev The tree uses OpenZeppelin's commutative keccak256 node hash. Off-chain it is always
///      padded with random leaves to a fixed size (32), so the committed root has the same shape
///      for a clean audit and for one with findings.
library FindingsTree {
    /// @notice True if the finding `(commitment, invariantId)` is a leaf of the tree with `root`.
    function contains(bytes32 root, bytes32 commitment, uint32 invariantId, bytes32[] calldata proof)
        internal
        pure
        returns (bool)
    {
        return MerkleProof.verifyCalldata(proof, root, ProofTypes.findingLeaf(commitment, invariantId));
    }
}
