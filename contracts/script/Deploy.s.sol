// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";

import {AuditEscrow} from "../src/AuditEscrow.sol";
import {MockUSDC} from "../src/MockUSDC.sol";
import {ISP1Verifier} from "../src/interfaces/ISP1Verifier.sol";
import {LocalMockVerifier} from "../src/verifiers/LocalMockVerifier.sol";
import {SP1Verifier} from "../src/verifiers/sp1-v6.1.0/SP1VerifierGroth16.sol";
import {DemoVaultSetup} from "../src/demo/DemoVaultSetup.sol";
import {DemoConfig} from "./DemoConfig.sol";

/// @title Deploy
/// @notice Deploys the whole BreachZero demo environment to a local Anvil chain and writes
///         `deployments/31337.json`.
/// @dev Local only: the script refuses any chain other than 31337, so the mock verifier and the
///      development keys can never reach a public network through it.
///
///      forge script script/Deploy.s.sol --broadcast --rpc-url http://127.0.0.1:8545
///
///      The guest's verification key comes from BZ_PROGRAM_VKEY (the output of `bzprove vkey`),
///      or from the committed fixtures when that is not set. Deployment order is fixed, so on a
///      fresh chain every address is deterministic.
contract Deploy is Script {
    uint256 internal constant SEED_DEPOSIT = 10 ether;
    uint256 internal constant DEMO_USDC = 10_000e6;

    function run() external {
        require(block.chainid == DemoConfig.LOCAL_CHAIN_ID, "Deploy.s.sol only runs on local chain 31337");
        bytes32 programVKey = _programVKey();

        address operator = DemoConfig.addr(vm, DemoConfig.OPERATOR);
        address treasury = DemoConfig.addr(vm, DemoConfig.TREASURY);
        address arbiter = DemoConfig.addr(vm, DemoConfig.ARBITER);

        vm.startBroadcast(DemoConfig.key(vm, DemoConfig.DEPLOYER));
        MockUSDC usdc = new MockUSDC();
        LocalMockVerifier mockVerifier = new LocalMockVerifier();
        SP1Verifier groth16Verifier = new SP1Verifier();
        // Two escrows, identical code: one checks mock seals (integration tests), the other checks
        // real SP1 Groth16 proofs. The verifier of an escrow can never be changed.
        AuditEscrow escrowMock = new AuditEscrow(mockVerifier, programVKey, operator, treasury, arbiter);
        AuditEscrow escrowGroth16 =
            new AuditEscrow(ISP1Verifier(address(groth16Verifier)), programVKey, operator, treasury, arbiter);
        DemoVaultSetup demoSetup = new DemoVaultSetup{value: SEED_DEPOSIT}();
        for (uint32 i = DemoConfig.REQUESTER; i <= DemoConfig.SPONSOR; ++i) {
            usdc.mint(DemoConfig.addr(vm, i), DEMO_USDC);
        }
        vm.stopBroadcast();

        address vault = demoSetup.target();
        _writeManifest(
            programVKey,
            [
                address(usdc),
                address(mockVerifier),
                address(groth16Verifier),
                address(escrowMock),
                address(escrowGroth16),
                address(demoSetup),
                vault
            ],
            groth16Verifier.VERIFIER_HASH(),
            mockVerifier.MOCK_PROOF_PREFIX()
        );
        console2.log("AuditEscrow (mock verifier):   ", address(escrowMock));
        console2.log("AuditEscrow (Groth16 verifier):", address(escrowGroth16));
        console2.log("Demo target (DemoCommunityVault):", vault);
    }

    /// @dev The verification key of the guest program. `BZ_PROGRAM_VKEY` (the output of
    ///      `bzprove vkey`) wins; without it the key recorded in the committed fixtures is used,
    ///      which the Rust test suite keeps equal to the guest that is checked in.
    function _programVKey() private view returns (bytes32 vkey) {
        vkey = vm.envOr("BZ_PROGRAM_VKEY", bytes32(0));
        if (vkey == bytes32(0)) {
            vkey = vm.parseJsonBytes32(vm.readFile("../zk/fixtures/vectors.json"), ".programVKey");
            console2.log("BZ_PROGRAM_VKEY not set, using the vkey from zk/fixtures/vectors.json");
        }
        require(vkey != bytes32(0), "program vkey is zero");
    }

    function _entry(string memory name, address deployed) private returns (string memory) {
        vm.serializeAddress(name, "address", deployed);
        return vm.serializeBytes32(name, "codeHash", deployed.codehash);
    }

    function _writeManifest(bytes32 programVKey, address[7] memory a, bytes32 verifierHash, bytes4 mockPrefix)
        private
    {
        string memory c = "contracts";
        vm.serializeString(c, "MockUSDC", _entry("MockUSDC", a[0]));
        vm.serializeString(c, "LocalMockVerifier", _entry("LocalMockVerifier", a[1]));
        vm.serializeString(c, "SP1VerifierGroth16", _entry("SP1VerifierGroth16", a[2]));
        vm.serializeString(c, "AuditEscrow", _entry("AuditEscrow", a[3]));
        vm.serializeString(c, "AuditEscrowGroth16", _entry("AuditEscrowGroth16", a[4]));
        vm.serializeString(c, "DemoVaultSetup", _entry("DemoVaultSetup", a[5]));
        string memory contractsJson = vm.serializeString(c, "DemoCommunityVault", _entry("DemoCommunityVault", a[6]));

        string memory r = "roles";
        vm.serializeAddress(r, "deployer", DemoConfig.addr(vm, DemoConfig.DEPLOYER));
        vm.serializeAddress(r, "operator", DemoConfig.addr(vm, DemoConfig.OPERATOR));
        vm.serializeAddress(r, "treasury", DemoConfig.addr(vm, DemoConfig.TREASURY));
        vm.serializeAddress(r, "arbiter", DemoConfig.addr(vm, DemoConfig.ARBITER));
        vm.serializeAddress(r, "requester", DemoConfig.addr(vm, DemoConfig.REQUESTER));
        vm.serializeAddress(r, "controller", DemoConfig.addr(vm, DemoConfig.CONTROLLER));
        vm.serializeAddress(r, "donorA", DemoConfig.addr(vm, DemoConfig.DONOR_A));
        vm.serializeAddress(r, "donorB", DemoConfig.addr(vm, DemoConfig.DONOR_B));
        vm.serializeAddress(r, "sponsor", DemoConfig.addr(vm, DemoConfig.SPONSOR));
        string memory rolesJson = vm.serializeAddress(r, "claimant", DemoConfig.addr(vm, DemoConfig.CLAIMANT));

        string memory g = "config";
        vm.serializeBytes32(g, "programVKey", programVKey);
        vm.serializeString(g, "sp1Version", "6.10.0");
        vm.serializeString(g, "sp1CircuitVersion", "v6.1.0");
        vm.serializeBytes32(g, "groth16VerifierHash", verifierHash);
        vm.serializeBytes(g, "mockProofPrefix", abi.encodePacked(mockPrefix));
        vm.serializeString(g, "solc", "0.8.39");
        vm.serializeString(g, "evmVersion", "prague");
        vm.serializeString(g, "mockVerifierEscrow", "AuditEscrow");
        vm.serializeString(g, "groth16VerifierEscrow", "AuditEscrowGroth16");
        vm.serializeUint(g, "demoSeedDepositWei", SEED_DEPOSIT);
        string memory configJson = vm.serializeBytes32(g, "demoTargetCodeHash", a[6].codehash);

        string memory root = "manifest";
        vm.serializeUint(root, "chainId", block.chainid);
        vm.serializeString(root, "rpcUrl", "http://127.0.0.1:8545");
        vm.serializeString(root, "contracts", contractsJson);
        vm.serializeString(root, "roles", rolesJson);
        string memory json = vm.serializeString(root, "config", configJson);
        vm.writeJson(json, DemoConfig.MANIFEST);
    }
}
