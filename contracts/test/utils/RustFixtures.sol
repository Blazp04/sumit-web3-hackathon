// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {ProofTypes} from "../../src/libraries/ProofTypes.sol";
import {DemoVaultSetup} from "../../src/demo/DemoVaultSetup.sol";

/// @notice Loads the fixtures written by the Rust side (`scripts/local/fixtures.sh`).
abstract contract RustFixtures is Test {
    string internal constant FIXTURES = "../zk/fixtures/";

    // Fixed accounts of the guest's isolated EVM (zk/lib/src/types.rs).
    address internal constant ZK_DEPLOYER = 0x210697388B212892908C2B86b67dBcf73B652b14;
    address internal constant ZK_ACTOR = 0x5184B64bC4e51533B3025C21CfF5fB81900E0a30;

    function _vectors() internal view returns (string memory) {
        return vm.readFile(string.concat(FIXTURES, "vectors.json"));
    }

    function _request(string memory name) internal view returns (string memory) {
        return vm.readFile(string.concat(FIXTURES, name, ".request.json"));
    }

    /// @dev The demo pact: the three invariants of `DemoVaultSetup` with their tiers.
    function _demoSpecs() internal pure returns (ProofTypes.InvariantSpec[] memory specs) {
        specs = new ProofTypes.InvariantSpec[](3);
        specs[0] = ProofTypes.InvariantSpec(DemoVaultSetup.inv_solvent.selector, 4);
        specs[1] = ProofTypes.InvariantSpec(DemoVaultSetup.inv_feeRecipientUnchanged.selector, 3);
        specs[2] = ProofTypes.InvariantSpec(DemoVaultSetup.inv_feeWithinBounds.selector, 2);
    }

    function _setupConfig(string memory request) internal pure returns (ProofTypes.SetupConfig memory) {
        return ProofTypes.SetupConfig({
            setupInitcodeHash: keccak256(vm.parseJsonBytes(request, ".setup.initcode")),
            setupValue: vm.parseJsonUint(request, ".setup.value"),
            actorBudget: vm.parseJsonUint(request, ".attackerBudget"),
            evmChainId: vm.parseJsonUint(request, ".blockEnvironment.evmChainId"),
            evmSpec: ProofTypes.EVM_SPEC_PRAGUE,
            blockNumber: vm.parseJsonUint(request, ".blockEnvironment.number"),
            blockTimestamp: vm.parseJsonUint(request, ".blockEnvironment.timestamp"),
            blockGasLimit: vm.parseJsonUint(request, ".blockEnvironment.gasLimit"),
            blockCoinbase: vm.parseJsonAddress(request, ".blockEnvironment.coinbase"),
            blockPrevrandao: vm.parseJsonBytes32(request, ".blockEnvironment.prevrandao"),
            txGasLimit: vm.parseJsonUint(request, ".limits.txGasLimit"),
            maxTransactions: vm.parseJsonUint(request, ".limits.maxTransactions")
        });
    }

    function _scenario(string memory request, uint256 count) internal pure returns (ProofTypes.ScenarioTx[] memory txs) {
        txs = new ProofTypes.ScenarioTx[](count);
        for (uint256 i = 0; i < count; ++i) {
            string memory base = string.concat(".scenario.transactions[", vm.toString(i), "]");
            txs[i] = ProofTypes.ScenarioTx({
                isCreate: false,
                to: vm.parseJsonAddress(request, string.concat(base, ".to")),
                value: vm.parseJsonUint(request, string.concat(base, ".value")),
                data: vm.parseJsonBytes(request, string.concat(base, ".data"))
            });
        }
    }
}
