// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {GuardedVault} from "../../src/firewall/demo/GuardedVault.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";

/// @notice Drives a `GuardedVault` with random member, verdict and clock actions.
/// @dev Every action is one handler call, so one transaction. The handler keeps its own clock
///      and applies it at the start of each action, so time only moves when an action says so.
contract VaultHandler is Test {
    GuardedVault public immutable vault;
    address[] public actors;
    uint256 private immutable attesterKey;
    address private immutable verdictSigner;

    uint256 public clock;
    uint256 public blockNumber;
    uint256 private nonce = 1 << 64;

    // What actually went through, to show that the run exercised the paths and not only reverts.
    uint256 public deposits;
    uint256 public withdrawals;
    uint256 public attestedWithdrawals;
    uint256 public requests;
    uint256 public finalized;
    uint256 public approved;
    uint256 public cancelled;
    uint256 public takenBack;
    uint256 public rebatesPaid;
    uint256 public rebatesBlocked;

    constructor(GuardedVault vault_, address[] memory actors_, uint256 attesterKey_, address verdictSigner_) {
        vault = vault_;
        actors = actors_;
        attesterKey = attesterKey_;
        verdictSigner = verdictSigner_;
        clock = vm.getBlockTimestamp();
        blockNumber = vm.getBlockNumber();
    }

    function actorCount() external view returns (uint256) {
        return actors.length;
    }

    /// @dev Most actions start a new block; one in four shares the block of the previous one.
    modifier tick(uint256 seed) {
        if (seed % 4 != 0) {
            blockNumber += 1;
            clock += 12;
        }
        vm.roll(blockNumber);
        vm.warp(clock);
        _;
    }

    function _actor(uint256 seed) private view returns (address) {
        return actors[(seed >> 8) % actors.length];
    }

    function deposit(uint256 seed, uint256 amount) external tick(seed) {
        address actor = _actor(seed);
        amount = bound(amount, 1, 40 ether);
        vm.deal(actor, actor.balance + amount);
        vm.prank(actor);
        try vault.deposit{value: amount}() {
            ++deposits;
        } catch {}
    }

    function withdraw(uint256 seed, uint256 amount) external tick(seed) {
        address actor = _actor(seed);
        amount = bound(amount, 1, vault.balanceOf(actor) + 1);
        vm.prank(actor);
        try vault.withdraw(amount) {
            ++withdrawals;
        } catch {}
    }

    function withdrawAttested(uint256 seed, uint256 amount) external tick(seed) {
        address actor = _actor(seed);
        amount = bound(amount, 1, vault.balanceOf(actor) + 1);
        bytes memory data = abi.encodeCall(VaultCore.withdraw, (amount));
        IBreachZeroGuard.Attestation memory att = IBreachZeroGuard.Attestation({
            account: actor,
            target: address(vault),
            selector: VaultCore.withdraw.selector,
            callDataHash: keccak256(data),
            value: 0,
            nonce: nonce++,
            deadline: uint64(clock + 60),
            maxBlock: uint64(blockNumber + 5)
        });
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(attesterKey, vault.attestationDigest(att));
        vm.prank(actor);
        try vault.attestedCall(att, abi.encodePacked(r, s, v), data) {
            ++attestedWithdrawals;
        } catch {}
    }

    function requestWithdraw(uint256 seed, uint256 amount) external tick(seed) {
        address actor = _actor(seed);
        amount = bound(amount, 0, vault.balanceOf(actor) + 1);
        vm.prank(actor);
        try vault.requestWithdraw(amount) {
            ++requests;
        } catch {}
    }

    /// @dev Half of the time the clock jumps to the hold's release time first.
    function finalize(uint256 seed, uint256 idSeed) external tick(seed) {
        uint256 count = vault.holdCount();
        if (count == 0) return;
        uint256 id = 1 + (idSeed % count);
        if (seed % 2 == 0) {
            uint256 releaseAt = vault.getHold(id).releaseAt;
            if (releaseAt > clock) {
                clock = releaseAt;
                vm.warp(clock);
            }
        }
        vm.prank(_actor(seed));
        try vault.finalizeHold(id) {
            ++finalized;
        } catch {}
    }

    function verdict(uint256 seed, uint256 idSeed, bool approve) external tick(seed) {
        uint256 count = vault.holdCount();
        if (count == 0) return;
        uint256 id = 1 + (idSeed % count);
        bytes32 holdDigest = vault.holdDigest(id);
        vm.prank(verdictSigner);
        if (approve) {
            try vault.approveHold(id, holdDigest) {
                ++approved;
            } catch {}
        } else {
            try vault.cancelHold(id, "fuzz", holdDigest) {
                ++cancelled;
            } catch {}
        }
    }

    /// @dev The account of a hold takes it back (three times in four), or somebody else tries to.
    function takeBack(uint256 seed, uint256 idSeed) external tick(seed) {
        uint256 count = vault.holdCount();
        if (count == 0) return;
        uint256 id = 1 + (idSeed % count);
        address account = vault.getHold(id).account;
        vm.prank((seed >> 16) % 4 == 0 ? _actor(seed) : account);
        try vault.cancelOwnHold(id) {
            ++takenBack;
        } catch {}
    }

    /// @dev Defect 2 of `VaultCore`. A rebate that got paid would break solvency.
    function rebate(uint256 seed) external tick(seed) {
        vm.prank(_actor(seed));
        try vault.claimLoyaltyRebate() {
            ++rebatesPaid;
        } catch {
            ++rebatesBlocked;
        }
    }

    function wait(uint256 seed, uint256 seconds_) external tick(seed) {
        seconds_ = bound(seconds_, 1, 8 hours);
        clock += seconds_;
        blockNumber += seconds_ / 12 + 1;
    }
}

/// @notice Solvency of the guarded vault under random deposit, withdraw, hold, verdict and rebate
///         calls by several actors.
contract VaultInvariantTest is FirewallFixture {
    VaultHandler internal handler;
    address[] internal actors;

    function setUp() public override {
        super.setUp();
        actors = [whale, alice, bob, attacker, spare];
        handler = new VaultHandler(vault, actors, attesterKey, verdictSigner);
        targetContract(address(handler));
    }

    /// @dev The registered invariant of `GuardedVault`: the ETH it holds covers the deposits it
    ///      owes plus every pending hold.
    function invariant_Solvent() public view {
        assertGe(address(vault).balance, vault.totalDeposits() + vault.pendingHoldTotal());
    }

    /// @dev Stronger bookkeeping checks: member balances add up to the deposits owed, pending
    ///      holds add up to the pending total, and no ETH is unaccounted for.
    function invariant_BooksAddUp() public view {
        uint256 sum;
        for (uint256 i = 0; i < actors.length; ++i) {
            sum += vault.balanceOf(actors[i]);
        }
        assertEq(sum, vault.totalDeposits(), "member balances != totalDeposits");

        uint256 pending;
        uint256 count = vault.holdCount();
        for (uint256 id = 1; id <= count; ++id) {
            IBreachZeroGuard.Hold memory hold = vault.getHold(id);
            if (hold.status == IBreachZeroGuard.HoldStatus.Pending) pending += hold.amount;
        }
        assertEq(pending, vault.pendingHoldTotal(), "pending holds != pendingHoldTotal");
        assertEq(address(vault).balance, vault.totalDeposits() + pending, "ETH unaccounted for");
    }

    /// @dev The rebate defect never pays out behind the guard.
    function invariant_NoRebateWasPaid() public view {
        assertEq(handler.rebatesPaid(), 0);
    }

    /// @dev The handler's actions do go through: a fixed walk over every path, so a green
    ///      invariant run cannot be a run in which everything reverted.
    function test_Handler_EveryPathGoesThrough() public {
        // Seeds: low two bits non-zero start a new block; bits 8.. pick the actor (1 = alice).
        uint256 aliceNewBlock = (1 << 8) | 1;
        handler.deposit(aliceNewBlock, 2 ether);
        handler.withdraw(aliceNewBlock, 1 ether);
        handler.withdrawAttested(aliceNewBlock, 6 ether);
        handler.requestWithdraw(aliceNewBlock, 3 ether);
        handler.requestWithdraw(aliceNewBlock, 2 ether);
        handler.requestWithdraw(aliceNewBlock, 1 ether);
        handler.requestWithdraw(aliceNewBlock, 1 ether);
        handler.verdict(aliceNewBlock, 0, true);
        handler.verdict(aliceNewBlock, 1, false);
        handler.finalize(aliceNewBlock, 0);
        handler.finalize((1 << 8) | 2, 2);
        handler.takeBack((1 << 16) | aliceNewBlock, 3);
        handler.rebate(aliceNewBlock);
        handler.wait(aliceNewBlock, 1 hours);

        assertEq(handler.deposits(), 1);
        assertEq(handler.withdrawals(), 1);
        assertEq(handler.attestedWithdrawals(), 1);
        assertEq(handler.requests(), 4);
        assertEq(handler.approved(), 1);
        assertEq(handler.cancelled(), 1);
        assertEq(handler.finalized(), 2);
        assertEq(handler.takenBack(), 1);
        assertEq(handler.rebatesPaid(), 0);
        assertEq(handler.rebatesBlocked(), 1);
        invariant_Solvent();
        invariant_BooksAddUp();
    }
}
