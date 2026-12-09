// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ProofTypes
/// @notice ABI types, hashes and commitments shared with the BreachZero SP1 guest.
/// @dev The Rust mirror is `zk/lib/src/types.rs` and `zk/lib/src/hashing.rs`. Every function
///      here must stay byte-for-byte equal to its Rust counterpart; `test/ProofTypes.t.sol`
///      and `zk/lib/tests/vectors.rs` pin both sides to the same vectors.
library ProofTypes {
    /// @dev `abi.encode(PublicValues)`: nine static words.
    uint256 internal constant PUBLIC_VALUES_LENGTH = 288;

    /// @dev Invariant evaluation convention hashed into `invariantsHash`. Version 1: an invariant
    ///      holds iff the call returns exactly `abi.encode(true)` and is violated iff it returns
    ///      exactly `abi.encode(false)`; a revert or malformed return data proves nothing.
    uint256 internal constant INVARIANT_CONVENTION = 1;

    /// @dev Identifier of the only EVM specification the guest executes (Prague).
    uint256 internal constant EVM_SPEC_PRAGUE = 1;

    uint256 internal constant MAX_INVARIANTS = 64;

    /// @dev Reward tiers: 0 informational, 1 low, 2 medium, 3 high, 4 critical.
    uint8 internal constant MAX_TIER = 4;

    /// @notice Public values committed by the SP1 guest.
    struct PublicValues {
        uint256 chainId;
        address escrow;
        uint256 requestId;
        bytes32 targetCodeHash;
        bytes32 setupHash;
        bytes32 invariantsHash;
        uint32 invariantId;
        address claimant;
        bytes32 exploitCommitment;
    }

    /// @notice A registered invariant (view function on the setup contract) and its reward tier.
    struct InvariantSpec {
        bytes4 selector;
        uint8 tier;
    }

    /// @notice Full description of the isolated execution environment.
    struct SetupConfig {
        bytes32 setupInitcodeHash;
        uint256 setupValue;
        uint256 actorBudget;
        uint256 evmChainId;
        uint256 evmSpec;
        uint256 blockNumber;
        uint256 blockTimestamp;
        uint256 blockGasLimit;
        address blockCoinbase;
        bytes32 blockPrevrandao;
        uint256 txGasLimit;
        uint256 maxTransactions;
    }

    /// @notice One private scenario transaction (only ever revealed voluntarily).
    struct ScenarioTx {
        bool isCreate;
        address to;
        uint256 value;
        bytes data;
    }

    error InvalidPublicValuesLength(uint256 length);

    /// @notice Strictly decodes public values. Reverts on a wrong length or on dirty padding in
    ///         the `address` / `uint32` words (enforced by `abi.decode`).
    function decodePublicValues(bytes calldata data) internal pure returns (PublicValues memory) {
        if (data.length != PUBLIC_VALUES_LENGTH) revert InvalidPublicValuesLength(data.length);
        return abi.decode(data, (PublicValues));
    }

    function setupHash(SetupConfig memory config) internal pure returns (bytes32) {
        return keccak256(abi.encode(config));
    }

    function invariantsHash(InvariantSpec[] memory specs) internal pure returns (bytes32) {
        return keccak256(abi.encode(INVARIANT_CONVENTION, specs));
    }

    /// @notice Hiding commitment to a scenario. `salt` must be 32 fresh random bytes.
    function scenarioCommitment(bytes32 salt, ScenarioTx[] memory transactions) internal pure returns (bytes32) {
        return keccak256(abi.encode(salt, transactions));
    }

    /// @notice Leaf of the findings tree. Binds the salted commitment to its invariant id and is
    ///         double-hashed so a leaf can never be mistaken for an inner node.
    function findingLeaf(bytes32 commitment, uint32 invariantId) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(commitment, invariantId))));
    }

    /// @notice Two-part report commitment: the summary can be revealed without the technical part.
    function reportCommitment(bytes32 summaryHash, bytes32 technicalHash, bytes32 salt)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(summaryHash, technicalHash, salt));
    }
}
