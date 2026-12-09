// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";

/// @notice Model-based check of the hold state machine, after the reviewer's: random sequences of
///         request, approve, cancel by verdict, cancel by the account, finalize, pause, unpause,
///         time passing and the guard being switched off and on, with the outcome of every step
///         predicted from the documented rules and compared with what the contract did.
/// @dev What the model knows about the forced hold: a verdict's cancellation sets the account's
///      entitlement; the next hold the account opens is forced and uses it up; a forced hold the
///      account takes back gives it back; nothing else touches it, and no clock is involved. A
///      verdict names its hold by digest, and half of the verdicts here name the wrong one.
contract GuardReviewHoldModelTest is FirewallFixture {
    struct ModelHold {
        uint8 status; // 1 pending, 2 released, 3 cancelled
        bool forced;
        uint64 releaseAt;
    }

    ModelHold[] internal model; // index = id - 1
    bool internal enabled = true;
    uint64 internal pausedUntil;
    uint64 internal availableAt;
    bool internal forcedNext;
    uint256 internal pending;
    uint256 internal paid;

    uint256 internal constant AMOUNT = 1 ether;

    function _now() private view returns (uint64) {
        return uint64(vm.getBlockTimestamp());
    }

    function _step(uint256 seed) private {
        uint256 op = seed % 12;
        uint256 id = model.length == 0 ? 1 : 1 + (seed >> 8) % (model.length + 1); // sometimes one past the end
        bool known = id <= model.length;
        uint64 t = _now();

        if (op == 0 || op == 1) {
            // request
            bool expectOk = !enabled || pausedUntil <= t;
            vm.prank(alice);
            try vault.requestWithdraw(AMOUNT) returns (uint256 newId) {
                assertTrue(expectOk, "request went through while paused");
                assertEq(newId, model.length + 1);
                model.push(ModelHold(1, forcedNext, t + (forcedNext ? FORCED_HOLD_DELAY : HOLD_DELAY)));
                forcedNext = false; // the forced hold used the entitlement up
                pending += AMOUNT;
            } catch {
                assertFalse(expectOk, "request refused");
            }
        } else if (op == 2) {
            // approve, with the right digest or with another hold's
            bool rightDigest = (seed >> 16) % 2 == 0;
            bytes32 digest = rightDigest ? vault.holdDigest(id) : keccak256(abi.encode(seed));
            bool expectOk = known && model[id - 1].status == 1 && rightDigest;
            vm.prank(verdictSigner);
            try vault.approveHold(id, digest) {
                assertTrue(expectOk, "approved a hold that is not pending, or not the one named");
                if (t < model[id - 1].releaseAt) model[id - 1].releaseAt = t;
            } catch {
                assertFalse(expectOk, "approval refused");
            }
        } else if (op == 3 || op == 4) {
            // cancel by verdict
            bool rightDigest = (seed >> 16) % 4 != 0;
            bytes32 digest = rightDigest ? vault.holdDigest(id) : keccak256(abi.encode(seed));
            bool expectOk = known && model[id - 1].status == 1 && !model[id - 1].forced && t < model[id - 1].releaseAt
                && rightDigest;
            vm.prank(verdictSigner);
            try vault.cancelHold(id, "x", digest) {
                assertTrue(expectOk, "cancelled a hold that may not be cancelled");
                model[id - 1].status = 3;
                forcedNext = true;
                pending -= AMOUNT;
            } catch {
                assertFalse(expectOk, "cancellation refused");
            }
        } else if (op == 5) {
            // cancel by the account itself, or by somebody who is not the account
            bool byAccount = (seed >> 16) % 4 != 0;
            bool expectOk = known && model[id - 1].status == 1 && byAccount;
            vm.prank(byAccount ? alice : stranger);
            try vault.cancelOwnHold(id) {
                assertTrue(expectOk, "a hold was taken back that may not be");
                model[id - 1].status = 3;
                if (model[id - 1].forced) forcedNext = true; // a forced hold taken back is owed again
                pending -= AMOUNT;
            } catch {
                assertFalse(expectOk, "the account could not take its hold back");
            }
        } else if (op == 6 || op == 7) {
            // finalize, by a stranger
            bool expectOk =
                known && model[id - 1].status == 1 && t >= model[id - 1].releaseAt && (!enabled || pausedUntil <= t);
            uint256 before = alice.balance;
            vm.prank(stranger);
            try vault.finalizeHold(id) {
                assertTrue(expectOk, "finalized a hold that may not be finalized");
                model[id - 1].status = 2;
                pending -= AMOUNT;
                paid += AMOUNT;
                assertEq(alice.balance - before, AMOUNT - _fee(AMOUNT), "paid to the account, once, the amount");
            } catch {
                assertFalse(expectOk, "finalization refused");
                assertEq(alice.balance, before);
            }
        } else if (op == 8) {
            // pause
            uint32 duration = uint32((seed >> 16) % (uint256(MAX_PAUSE) + 600)); // sometimes too long
            bool expectOk = duration <= MAX_PAUSE && t >= availableAt;
            vm.prank(guardian);
            try vault.guardianPause(SCOPE_WITHDRAW, duration) {
                assertTrue(expectOk, "pause accepted");
                pausedUntil = t + duration;
                availableAt = pausedUntil + PAUSE_COOLDOWN;
            } catch {
                assertFalse(expectOk, "pause refused");
            }
        } else if (op == 9) {
            vm.prank((seed >> 16) % 2 == 0 ? guardian : governance);
            vault.unpause(SCOPE_WITHDRAW);
            if (pausedUntil > t) pausedUntil = t;
        } else if (op == 10) {
            // time passes: a second, minutes, hours, or days
            uint256 kind = (seed >> 16) % 4;
            uint256 dt = kind == 0
                ? 1
                : kind == 1 ? 1 + (seed >> 24) % 3_600 : kind == 2 ? 1 + (seed >> 24) % 86_400 : 1 + (seed >> 24) % 30 days;
            vm.warp(t + dt);
            vm.roll(vm.getBlockNumber() + 1);
        } else {
            // the kill switch, off or on (takes the configuration delay)
            IBreachZeroGuard.GuardConfig memory config = _config();
            config.enabled = !enabled;
            _reconfigure(vault, config, _roles());
            enabled = !enabled;
        }
    }

    function _check() private view {
        assertEq(vault.holdCount(), model.length);
        assertEq(vault.pendingHoldTotal(), pending);
        assertGe(address(vault).balance, vault.totalDeposits() + pending, "solvent");
        for (uint256 i = 0; i < model.length; ++i) {
            IBreachZeroGuard.Hold memory hold = vault.getHold(i + 1);
            assertEq(uint8(hold.status), model[i].status);
            assertEq(hold.forced, model[i].forced);
            assertEq(hold.releaseAt, model[i].releaseAt);
            assertEq(hold.account, alice);
        }
        (bool forced, uint32 delay) = vault.nextHoldTerms(alice);
        assertEq(forced, forcedNext, "the entitlement");
        assertEq(delay, forcedNext ? FORCED_HOLD_DELAY : HOLD_DELAY);
    }

    function testFuzz_HoldStateMachine_MatchesTheDocumentedRules(uint256 seed) public {
        for (uint256 i = 0; i < 28; ++i) {
            seed = uint256(keccak256(abi.encode(seed, i)));
            _step(seed);
            _check();
        }
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT - pending - paid);
    }

    /// @dev The property the model exists for, stated on its own: whatever happens, a forced hold
    ///      is never cancelled by a verdict, and a verdict's cancellation is always followed by a
    ///      forced hold (the account's next one), however long the account takes.
    function testFuzz_AVerdictCancelsAtMostOnceBetweenTwoForcedHolds(uint256 seed) public {
        bool owed;
        for (uint256 i = 0; i < 28; ++i) {
            seed = uint256(keccak256(abi.encode(seed, i)));
            uint256 holdsBefore = model.length;
            bool owedBefore = forcedNext;
            _step(seed);
            if (model.length > holdsBefore) {
                assertEq(model[model.length - 1].forced, owedBefore, "the next hold after a verdict is forced");
                assertEq(vault.getHold(model.length).forced, owedBefore);
            }
            owed = forcedNext;
        }
        (bool forced,) = vault.nextHoldTerms(alice);
        assertEq(forced, owed);
    }
}
