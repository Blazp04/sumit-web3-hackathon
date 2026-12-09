// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {VaultCore} from "./VaultCore.sol";

/// @title OpenVault
/// @notice CONTROLLED TEST FIXTURE. Do not deploy outside a local development chain.
/// @dev `VaultCore` with no protection at all: the unprotected twin of `GuardedVault`. Every
///      defect documented in `VaultCore` is exploitable here, which is what the demo shows first.
contract OpenVault is VaultCore {
    constructor(address feeRecipient_) VaultCore(feeRecipient_) {}
}
