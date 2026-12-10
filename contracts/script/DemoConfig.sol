// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";

/// @notice Deterministic accounts and paths shared by the local scripts.
/// @dev The mnemonic is Anvil's public development mnemonic. These keys are known to everyone
///      and only ever hold value on a local chain.
library DemoConfig {
    string internal constant MNEMONIC = "test test test test test test test test test test test junk";
    string internal constant MANIFEST = "deployments/31337.json";
    uint256 internal constant LOCAL_CHAIN_ID = 31337;

    uint32 internal constant DEPLOYER = 0;
    uint32 internal constant OPERATOR = 1;
    uint32 internal constant TREASURY = 2;
    uint32 internal constant ARBITER = 3;
    uint32 internal constant REQUESTER = 4;
    uint32 internal constant CONTROLLER = 5;
    uint32 internal constant DONOR_A = 6;
    uint32 internal constant DONOR_B = 7;
    uint32 internal constant SPONSOR = 8;
    uint32 internal constant CLAIMANT = 9;

    function key(Vm vm, uint32 index) internal pure returns (uint256) {
        return vm.deriveKey(MNEMONIC, index);
    }

    function addr(Vm vm, uint32 index) internal pure returns (address) {
        return vm.addr(vm.deriveKey(MNEMONIC, index));
    }
}
