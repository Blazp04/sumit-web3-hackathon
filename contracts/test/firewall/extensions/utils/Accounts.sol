// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice One call of a batch, shared by the two account helpers below.
struct BatchCall {
    address target;
    uint256 value;
    bytes data;
}

/// @notice Test helper: reports who called it and who started the transaction.
contract OriginProbe {
    event Seen(address indexed sender, address indexed origin);

    function ping() external {
        emit Seen(msg.sender, tx.origin);
    }
}

/// @notice TEST HELPER, not an account implementation to use. The code an EOA delegates to with
///         EIP-7702: it runs a batch of calls as the EOA. Anyone may submit the batch (a sponsor
///         pays the gas) as long as the EOA's own key signed it.
/// @dev It runs in the EOA's storage, so its nonce sits at a namespaced slot. The signed digest
///      is `keccak256(abi.encode(chainId, account, nonce, calls))`, with no further framing: it
///      only has to be good enough to show who authorised the batch in a test.
contract BatchExecutor {
    bytes32 private constant NONCE_SLOT = keccak256("breachzero.test.batchexecutor.nonce");

    error NotAuthorized();

    function nonce() public view returns (uint256 value) {
        bytes32 slot = NONCE_SLOT;
        assembly ("memory-safe") {
            value := sload(slot)
        }
    }

    function batchDigest(BatchCall[] calldata calls) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), nonce(), calls));
    }

    /// @notice Runs `calls` as this account. `signature` is the 65-byte (r, s, v) signature of
    ///         the account's own key over `batchDigest(calls)`; the account itself needs none.
    function execute(BatchCall[] calldata calls, bytes calldata signature) external payable {
        if (msg.sender != address(this)) {
            bytes32 digest = batchDigest(calls);
            if (signature.length != 65) revert NotAuthorized();
            address signer =
                ecrecover(digest, uint8(signature[64]), bytes32(signature[0:32]), bytes32(signature[32:64]));
            if (signer != address(this)) revert NotAuthorized();
            uint256 next = nonce() + 1;
            bytes32 slot = NONCE_SLOT;
            assembly ("memory-safe") {
                sstore(slot, next)
            }
        }
        _run(calls);
    }

    receive() external payable {}

    function _run(BatchCall[] calldata calls) private {
        for (uint256 i = 0; i < calls.length; ++i) {
            (bool ok, bytes memory result) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(result, 0x20), mload(result))
                }
            }
        }
    }
}

/// @notice TEST HELPER, not an account implementation to use. The smallest thing shaped like an
///         ERC-4337 smart account: an entry point validates an operation against the owner's
///         signature and then has the account execute a batch.
contract MiniSmartAccount {
    address public immutable OWNER;
    address public immutable ENTRY_POINT;
    uint256 public nonce;

    error NotEntryPoint();
    error BadOwnerSignature();

    constructor(address owner_, address entryPoint_) {
        OWNER = owner_;
        ENTRY_POINT = entryPoint_;
    }

    modifier onlyEntryPoint() {
        if (msg.sender != ENTRY_POINT) revert NotEntryPoint();
        _;
    }

    function operationHash(BatchCall[] calldata calls) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), nonce, calls));
    }

    /// @dev The stand-in for `validateUserOp`.
    function validateOperation(BatchCall[] calldata calls, bytes calldata signature) external onlyEntryPoint {
        bytes32 digest = operationHash(calls);
        if (signature.length != 65) revert BadOwnerSignature();
        address signer = ecrecover(digest, uint8(signature[64]), bytes32(signature[0:32]), bytes32(signature[32:64]));
        if (signer != OWNER) revert BadOwnerSignature();
        ++nonce;
    }

    function executeBatch(BatchCall[] calldata calls) external onlyEntryPoint {
        for (uint256 i = 0; i < calls.length; ++i) {
            (bool ok, bytes memory result) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(result, 0x20), mload(result))
                }
            }
        }
    }

    receive() external payable {}
}

/// @notice TEST HELPER. The stand-in for the ERC-4337 EntryPoint: whoever calls `handleOperation`
///         is the bundler, and therefore `tx.origin` of everything the account does.
contract MiniEntryPoint {
    function handleOperation(MiniSmartAccount account, BatchCall[] calldata calls, bytes calldata signature) external {
        account.validateOperation(calls, signature);
        account.executeBatch(calls);
    }
}
