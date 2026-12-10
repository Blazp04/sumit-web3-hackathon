// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";

import {AuditEscrow} from "../src/AuditEscrow.sol";
import {MockUSDC} from "../src/MockUSDC.sol";
import {ProofTypes} from "../src/libraries/ProofTypes.sol";
import {DemoVaultSetup} from "../src/demo/DemoVaultSetup.sol";
import {DemoConfig} from "./DemoConfig.sol";

/// @title SeedDemo
/// @notice Initialises the demo requests on a freshly deployed local environment.
///
/// Request 1 (mUSDC, goal 1,000): controller verified, pact registered, funded by two donors, a
/// matching sponsor and a fixed sponsor contribution, audit started.
/// Request 2 (native token, goal 1 ETH): same pact, funded by the two donors, audit started. It
/// is used as the clean audit that is settled without findings.
///
///   BZ_SETUP_HASH and BZ_TARGET_CODE_HASH come from `bzprove pact`.
///   BZ_ESCROW selects the escrow (default: the mock-verifier escrow from the manifest).
contract SeedDemo is Script {
    uint128 internal constant USDC = 1e6;

    function run() external {
        require(block.chainid == DemoConfig.LOCAL_CHAIN_ID, "SeedDemo.s.sol only runs on local chain 31337");
        string memory manifest = vm.readFile(DemoConfig.MANIFEST);
        AuditEscrow escrow =
            AuditEscrow(vm.envOr("BZ_ESCROW", vm.parseJsonAddress(manifest, ".contracts.AuditEscrow.address")));
        MockUSDC usdc = MockUSDC(vm.parseJsonAddress(manifest, ".contracts.MockUSDC.address"));
        address vault = vm.parseJsonAddress(manifest, ".contracts.DemoCommunityVault.address");
        bytes32 setupHash = vm.envBytes32("BZ_SETUP_HASH");
        bytes32 targetCodeHash = vm.envBytes32("BZ_TARGET_CODE_HASH");
        // The locally deployed target must be the bytecode the pact (and so every proof) refers to.
        require(vault.codehash == targetCodeHash, "local demo target does not match BZ_TARGET_CODE_HASH");

        uint256 usdcRequest = _open(escrow, vault, address(usdc), 1_000 * USDC, 1 * USDC);
        uint256 ethRequest = _open(escrow, vault, address(0), 1 ether, 0.01 ether);
        _pact(escrow, usdcRequest, setupHash, targetCodeHash);
        _pact(escrow, ethRequest, setupHash, targetCodeHash);
        _fundUsdc(escrow, usdc, usdcRequest);
        _fundEth(escrow, ethRequest);

        address claimant = DemoConfig.addr(vm, DemoConfig.CLAIMANT);
        vm.startBroadcast(DemoConfig.key(vm, DemoConfig.OPERATOR));
        escrow.startAudit(usdcRequest, claimant);
        escrow.startAudit(ethRequest, claimant);
        vm.stopBroadcast();

        console2.log("mUSDC request id:", usdcRequest);
        console2.log("native request id:", ethRequest);
    }

    function _open(AuditEscrow escrow, address vault, address token, uint128 goal, uint128 minDonation)
        private
        returns (uint256 id)
    {
        uint64 fundingDeadline = uint64(block.timestamp + 7 days);
        uint16[5] memory tierBps = [uint16(0), 100, 500, 1500, 4000];
        AuditEscrow.Terms memory terms = AuditEscrow.Terms({
            repoCommit: keccak256("breachzero-demo-commit"),
            target: vault,
            targetChainId: uint64(block.chainid),
            token: token,
            goal: goal,
            minDonation: minDonation,
            fundingDeadline: fundingDeadline,
            lockDeadline: fundingDeadline + 14 days + 7 days + 30 days + 3 days + 30 days,
            startWindow: 14 days,
            ackWindow: 7 days,
            disclosureDelay: 30 days,
            challengeWindow: 3 days,
            baseFeeBps: 3000,
            tierBps: tierBps,
            leftover: AuditEscrow.LeftoverPolicy.RefundProRata
        });
        vm.broadcast(DemoConfig.key(vm, DemoConfig.REQUESTER));
        id = escrow.createRequest(terms, "ipfs://breachzero-demo/community-vault");
    }

    function _pact(AuditEscrow escrow, uint256 id, bytes32 setupHash, bytes32 targetCodeHash) private {
        vm.broadcast(DemoConfig.key(vm, DemoConfig.OPERATOR));
        escrow.setController(id, DemoConfig.addr(vm, DemoConfig.CONTROLLER));

        ProofTypes.InvariantSpec[] memory specs = new ProofTypes.InvariantSpec[](3);
        specs[0] = ProofTypes.InvariantSpec(DemoVaultSetup.inv_solvent.selector, 4);
        specs[1] = ProofTypes.InvariantSpec(DemoVaultSetup.inv_feeRecipientUnchanged.selector, 3);
        specs[2] = ProofTypes.InvariantSpec(DemoVaultSetup.inv_feeWithinBounds.selector, 2);
        vm.broadcast(DemoConfig.key(vm, DemoConfig.CONTROLLER));
        escrow.registerPact(id, setupHash, targetCodeHash, specs);
    }

    /// @dev 250 + 200 matched, 200 + 100 matched, 150 fixed, 100 unmatched = 1,000 mUSDC.
    function _fundUsdc(AuditEscrow escrow, MockUSDC usdc, uint256 id) private {
        // The requester names the one account that may open the matching pool.
        vm.broadcast(DemoConfig.key(vm, DemoConfig.REQUESTER));
        escrow.designateSponsor(id, DemoConfig.addr(vm, DemoConfig.SPONSOR));

        vm.startBroadcast(DemoConfig.key(vm, DemoConfig.SPONSOR));
        usdc.approve(address(escrow), 450 * USDC);
        escrow.openMatching(id, 300 * USDC, 200 * USDC);
        escrow.sponsor(id, 150 * USDC);
        vm.stopBroadcast();

        vm.startBroadcast(DemoConfig.key(vm, DemoConfig.DONOR_A));
        usdc.approve(address(escrow), 350 * USDC);
        escrow.donate(id, 250 * USDC);
        vm.stopBroadcast();

        vm.startBroadcast(DemoConfig.key(vm, DemoConfig.DONOR_B));
        usdc.approve(address(escrow), 200 * USDC);
        escrow.donate(id, 200 * USDC);
        vm.stopBroadcast();

        vm.broadcast(DemoConfig.key(vm, DemoConfig.DONOR_A));
        escrow.donate(id, 100 * USDC);
    }

    function _fundEth(AuditEscrow escrow, uint256 id) private {
        vm.broadcast(DemoConfig.key(vm, DemoConfig.DONOR_A));
        escrow.donate{value: 0.6 ether}(id, 0.6 ether);
        vm.broadcast(DemoConfig.key(vm, DemoConfig.DONOR_B));
        escrow.donate{value: 0.4 ether}(id, 0.4 ether);
    }
}
