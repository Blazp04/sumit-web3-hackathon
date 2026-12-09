// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";

import {IBreachZeroGuard} from "../../../src/firewall/IBreachZeroGuard.sol";
import {IDemoVault} from "../../../src/firewall/demo/IDemoVault.sol";
import {ReentrancyAttacker} from "../../../src/firewall/demo/ReentrancyAttacker.sol";
import {BreachZeroProxyFirewall} from "../../../src/firewall/extensions/BreachZeroProxyFirewall.sol";
import {Multicaller} from "../utils/Multicaller.sol";
import {RetrofitFixture} from "./utils/RetrofitFixture.sol";
import {RetrofitVaultLogic} from "./utils/RetrofitVault.sol";

/// @notice The ERC-1967 retrofit: a vault that was deployed without the guard is put behind
///         `BreachZeroProxyFirewall` by one upgrade of its proxy, and its logic contract is not
///         touched.
/// @dev These tests show which attempts were blocked and by which check, and that ordinary
///      traffic is not changed. They say nothing about attempts that are not in here.
contract ProxyFirewallRetrofitTest is RetrofitFixture {
    // ------------------------------------------------------------------ the exploit, before and after

    function test_BeforeTheRetrofit_ReentrancyDrainsTheProxy() public {
        ReentrancyAttacker thief = _primedThief(address(retro));

        vm.prank(attacker);
        thief.attack();

        assertEq(thief.reentries(), 20);
        assertEq(address(retro).balance, 0, "the vault behind the proxy is empty");
        assertEq(address(thief).balance, 210 ether - _fee(210 ether));
        // The members' balances still say they own the 200 ETH that is gone.
        assertEq(retro.balanceOf(whale) + retro.balanceOf(alice) + retro.balanceOf(bob), TVL);
    }

    function test_AfterTheRetrofit_TheSameExploitRevertsWithGuardReentrancy() public {
        // The attacker became a member before the firewall existed.
        ReentrancyAttacker thief = _primedThief(address(retro));
        assertEq(_implementationOf(address(retro)), address(logic));

        _install(address(0));
        _nextBlock();

        assertEq(_implementationOf(address(retro)), address(firewall), "the proxy points at the firewall");
        assertEq(fw.firewallLogic(), address(logic), "and the firewall at the very same logic contract");

        vm.expectRevert(IBreachZeroGuard.GuardReentrancy.selector);
        vm.prank(attacker);
        thief.attack();

        assertEq(address(retro).balance, TVL + STAKE, "nothing left the vault");
        assertEq(address(thief).balance, 0);
        // Everything the logic stored before the upgrade is where it was.
        _assertLogicLayout(TVL + STAKE, FEE_BPS);
        assertEq(retro.owner(), governance);
        assertEq(retro.feeRecipient(), feeRecipient);
        assertEq(retro.feeBps(), FEE_BPS);
        assertEq(retro.balanceOf(whale), WHALE_DEPOSIT);
        assertEq(retro.balanceOf(alice), ALICE_DEPOSIT);
        assertEq(retro.balanceOf(bob), BOB_DEPOSIT);
        assertEq(retro.balanceOf(address(thief)), STAKE);
        assertEq(retro.totalDeposits(), TVL + STAKE);
    }

    // ------------------------------------------------------------------ ordinary traffic

    struct Outcome {
        uint256 aliceEth;
        uint256 bobEth;
        uint256 fees;
        uint256 aliceBalance;
        uint256 totalDeposits;
        uint256 rebate;
        Vm.Log[] logs;
    }

    /// @dev A deposit, a withdrawal and a rebate claim, all below every limit, with everything a
    ///      user could observe recorded.
    function _ordinaryTraffic(RetrofitVaultLogic target) private returns (Outcome memory outcome) {
        uint256 aliceBefore = alice.balance;
        uint256 bobBefore = bob.balance;
        uint256 feesBefore = feeRecipient.balance;
        vm.recordLogs();

        vm.prank(alice);
        target.deposit{value: 1 ether}();
        _nextBlock();
        vm.prank(alice);
        target.withdraw(2 ether);
        vm.prank(bob);
        outcome.rebate = target.claimLoyaltyRebate();

        outcome.logs = vm.getRecordedLogs();
        outcome.aliceEth = alice.balance + 1 ether - aliceBefore;
        outcome.bobEth = bob.balance - bobBefore;
        outcome.fees = feeRecipient.balance - feesBefore;
        outcome.aliceBalance = target.balanceOf(alice);
        outcome.totalDeposits = target.totalDeposits();
    }

    function test_OrdinaryTraffic_SameEventsAndResultsAsAnUnprotectedTwin() public {
        RetrofitVaultLogic twin = _deployVaultProxy();
        _nextBlock();
        _install(address(0));
        _nextBlock();

        Outcome memory plain = _ordinaryTraffic(twin);
        Outcome memory guarded_ = _ordinaryTraffic(retro);

        assertEq(guarded_.aliceEth, 2 ether - _fee(2 ether));
        assertEq(guarded_.aliceEth, plain.aliceEth, "alice was paid the same");
        assertEq(guarded_.bobEth, plain.bobEth, "bob was paid the same");
        assertEq(guarded_.fees, plain.fees, "the same fee went to the same recipient");
        assertEq(guarded_.aliceBalance, plain.aliceBalance);
        assertEq(guarded_.aliceBalance, ALICE_DEPOSIT - 1 ether);
        assertEq(guarded_.totalDeposits, plain.totalDeposits);
        assertEq(guarded_.rebate, plain.rebate, "the same return value");
        assertEq(guarded_.rebate, 0.2 ether);

        // The same events, in the same order, each from its own proxy; the firewall added none.
        assertEq(plain.logs.length, 3, "Deposited, Withdrawn, RebateClaimed");
        assertEq(guarded_.logs.length, plain.logs.length);
        for (uint256 i = 0; i < plain.logs.length; ++i) {
            assertEq(plain.logs[i].emitter, address(twin));
            assertEq(guarded_.logs[i].emitter, address(retro));
            assertEq(guarded_.logs[i].topics.length, plain.logs[i].topics.length);
            for (uint256 t = 0; t < plain.logs[i].topics.length; ++t) {
                assertEq(guarded_.logs[i].topics[t], plain.logs[i].topics[t]);
            }
            assertEq(guarded_.logs[i].data, plain.logs[i].data);
        }
        assertEq(guarded_.logs[0].topics[0], RetrofitVaultLogic.Deposited.selector);
        assertEq(guarded_.logs[0].topics[1], bytes32(uint256(uint160(alice))), "msg.sender reached the logic");
    }

    function test_MsgSenderAndValue_ReachTheLogicUnchanged() public {
        _install(address(0));
        _nextBlock();

        vm.prank(stranger);
        (address caller, address self) = retro.whoAmI();
        assertEq(caller, stranger, "msg.sender is the caller, not the proxy and not the firewall");
        assertEq(self, address(retro), "the logic runs as the proxy");

        vm.deal(stranger, 3 ether);
        vm.expectEmit(address(retro));
        emit RetrofitVaultLogic.Deposited(stranger, 3 ether);
        vm.prank(stranger);
        retro.deposit{value: 3 ether}();
        assertEq(retro.balanceOf(stranger), 3 ether, "msg.value and msg.sender are those of the call");
        assertEq(address(retro).balance, TVL + 3 ether);
    }

    function test_Views_PassThrough() public {
        _install(address(module));

        // Solidity makes these calls with STATICCALL: the pass-through path writes nothing.
        assertEq(retro.owner(), governance);
        assertEq(retro.balanceOf(whale), WHALE_DEPOSIT);
        assertEq(retro.totalDeposits(), TVL);
        assertEq(retro.version(), "v1");
        assertEq(retro.MAX_FEE_BPS(), 1_000);
        (BreachZeroProxyFirewall.PolicyMode mode, bytes32 scope) = fw.firewallPolicyOf(IDemoVault.balanceOf.selector);
        assertEq(uint8(mode), uint8(BreachZeroProxyFirewall.PolicyMode.None));
        assertEq(scope, bytes32(0));
    }

    function test_PlainEthTransfer_ReachesTheLogicsReceive() public {
        _install(address(0));

        vm.expectEmit(address(retro));
        emit RetrofitVaultLogic.Donated(alice, 1 ether);
        vm.prank(alice);
        (bool ok,) = address(retro).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(retro).balance, TVL + 1 ether);
    }

    function test_UnknownSelector_RevertsAsItDidBefore() public {
        (bool before_,) = address(retro).call(abi.encodeWithSignature("noSuchFunction()"));
        _install(address(0));
        (bool after_,) = address(retro).call(abi.encodeWithSignature("noSuchFunction()"));
        assertFalse(before_);
        assertFalse(after_);
    }

    function test_LogicReverts_ArePassedOnUnchanged() public {
        _install(address(0));
        _nextBlock();

        // A selector with a policy and one without.
        vm.expectRevert(RetrofitVaultLogic.InsufficientBalance.selector);
        vm.prank(stranger);
        retro.withdraw(1 ether);

        vm.expectRevert(RetrofitVaultLogic.ZeroAmount.selector);
        vm.prank(alice);
        retro.deposit();

        // No policy: `whoAmI` is a view, and a call with ETH to it fails in the logic's own
        // dispatcher, as it did before the retrofit.
        (bool ok, bytes memory reason) = address(retro).call{value: 1}(abi.encodeCall(RetrofitVaultLogic.whoAmI, ()));
        assertFalse(ok);
        assertEq(reason.length, 0);
    }

    // ------------------------------------------------------------------ attestations

    function test_Privileged_NeedsAnAttestation() public {
        _install(address(0));
        _nextBlock();
        bytes memory data = abi.encodeCall(RetrofitVaultLogic.setFee, (100));

        // The owner, calling its own administrative function, with nothing staged.
        vm.expectRevert(
            abi.encodeWithSelector(
                IBreachZeroGuard.AttestationRequired.selector, governance, RetrofitVaultLogic.setFee.selector
            )
        );
        vm.prank(governance);
        retro.setFee(100);
        assertEq(retro.feeBps(), FEE_BPS);

        vm.expectEmit(address(retro));
        emit RetrofitVaultLogic.FeeChanged(FEE_BPS, 100);
        _attestedCall(address(retro), governance, data, 0);
        assertEq(retro.feeBps(), 100);
        assertTrue(guard.nonceUsed(1), "the attestation was consumed");

        // The logic's own access control still runs behind the attestation.
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(retro), stranger, data, 0);
        vm.expectRevert(RetrofitVaultLogic.NotOwner.selector);
        vm.prank(stranger);
        guard.attestedCall(att, signature, data);
    }

    function test_LargeWithdrawal_NeedsAnAttestation_AndAttestedCallWorksThroughTheProxy() public {
        _install(address(0));
        _nextBlock();
        uint256 before_ = whale.balance;

        vm.expectRevert(
            abi.encodeWithSelector(
                IBreachZeroGuard.AttestationRequired.selector, whale, RetrofitVaultLogic.withdraw.selector
            )
        );
        vm.prank(whale);
        retro.withdraw(T1);

        // `attestedCall` is a delegatecall to `address(this)`, which behind the proxy is the
        // proxy: the call comes back in through the firewall with the whale as msg.sender.
        vm.expectEmit(address(retro));
        emit RetrofitVaultLogic.Withdrawn(whale, T1, _fee(T1));
        _attestedCall(address(retro), whale, abi.encodeCall(RetrofitVaultLogic.withdraw, (T1)), 0);
        assertEq(whale.balance - before_, T1 - _fee(T1));
        assertEq(retro.balanceOf(whale), WHALE_DEPOSIT - T1);

        // An attestation for another account does not help the whale.
        bytes memory data = abi.encodeCall(RetrofitVaultLogic.withdraw, (T1));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(retro), alice, data, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                IBreachZeroGuard.AttestationRequired.selector, whale, RetrofitVaultLogic.withdraw.selector
            )
        );
        vm.prank(whale);
        guard.attestedCall(att, signature, data);
    }

    function test_AttestationForTheLogicAddress_IsTheWrongTarget() public {
        _install(address(0));
        _nextBlock();
        bytes memory data = abi.encodeCall(RetrofitVaultLogic.withdraw, (T1));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(logic), whale, data, 0);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationWrongTarget.selector, address(logic)));
        vm.prank(whale);
        guard.attestedCall(att, signature, data);
        assertEq(guard.domainSeparator(), _domainOf(address(retro)), "the EIP-712 domain names the proxy");
    }

    function _domainOf(address verifyingContract) private view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("BreachZeroGuard"), keccak256("1"), block.chainid, verifyingContract)
        );
    }

    function test_StagedAttestation_ServesAContractCaller() public {
        _install(address(0));
        Multicaller router = new Multicaller();
        Multicaller.Call[] memory calls = new Multicaller.Call[](1);
        calls[0] = Multicaller.Call(address(retro), 10 ether, abi.encodeCall(RetrofitVaultLogic.deposit, ()));
        vm.prank(alice);
        router.run{value: 10 ether}(calls);
        _nextBlock();

        bytes memory data = abi.encodeCall(RetrofitVaultLogic.withdraw, (6 ether));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(retro), address(router), data, 0);
        calls = new Multicaller.Call[](2);
        calls[0] =
            Multicaller.Call(address(retro), 0, abi.encodeCall(IBreachZeroGuard.stageAttestation, (att, signature)));
        calls[1] = Multicaller.Call(address(retro), 0, data);
        vm.prank(alice);
        router.run(calls);

        assertEq(address(router).balance, 6 ether - _fee(6 ether));
        assertEq(retro.balanceOf(address(router)), 4 ether);
    }

    // ------------------------------------------------------------------ the rest of the guard

    function test_Caps_ApplyThroughTheProxy() public {
        _install(address(0));
        _nextBlock();
        uint256 amount = 41 ether;
        // 40 ETH per transaction (20% of 200) is the cap; the fee leaves the vault too.
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(retro), whale, abi.encodeCall(RetrofitVaultLogic.withdraw, (amount)), 0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.TxOutflowCapExceeded.selector, amount, 40 ether));
        vm.prank(whale);
        guard.attestedCall(att, signature, abi.encodeCall(RetrofitVaultLogic.withdraw, (amount)));

        (IBreachZeroGuard.CapUsage memory perTx, IBreachZeroGuard.CapUsage memory perBlock,) = guard.capUsage();
        assertEq(perTx.cap, 40 ether);
        assertEq(perBlock.cap, 50 ether);
        assertEq(guard.guardedAssets(), TVL);
    }

    /// @dev The ban arms at T1 put in during a block. Less than that comes back out the same
    ///      block, and is counted against no cap: it was the account's own inflow of the window.
    function test_RoundTripBan_AppliesThroughTheProxy() public {
        _install(address(0));
        _nextBlock();
        vm.prank(alice);
        retro.deposit{value: T1}();

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, alice));
        vm.prank(alice);
        retro.withdraw(1 ether);

        vm.prank(bob);
        retro.deposit{value: 1 ether}();
        vm.prank(bob);
        retro.withdraw(1 ether);
        (, IBreachZeroGuard.CapUsage memory perBlock,) = guard.capUsage();
        assertEq(perBlock.used, 0);

        _nextBlock();
        vm.prank(alice);
        retro.withdraw(1 ether);
    }

    function test_Pause_BlocksOnlyItsScope() public {
        _install(address(0));
        _nextBlock();
        vm.prank(guardian);
        guard.guardianPause(SCOPE_WITHDRAW, 600);
        uint64 until = uint64(vm.getBlockTimestamp() + 600);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ScopeIsPaused.selector, SCOPE_WITHDRAW, until));
        vm.prank(alice);
        retro.withdraw(1 ether);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.ScopeIsPaused.selector, SCOPE_WITHDRAW, until));
        vm.prank(alice);
        retro.claimLoyaltyRebate();

        vm.prank(alice);
        retro.deposit{value: 1 ether}();
        assertEq(retro.balanceOf(alice), ALICE_DEPOSIT + 1 ether, "another scope is not paused");
        assertEq(retro.totalDeposits(), TVL + 1 ether, "and views never are");
    }

    function test_KillSwitch_WaitsOutTheConfigDelay_ThenEveryPolicyPassesThrough() public {
        _install(address(0));
        _nextBlock();
        IBreachZeroGuard.GuardConfig memory config = _retrofitConfig();
        config.enabled = false;

        vm.prank(governance);
        guard.scheduleConfig(config, _roles());
        vm.expectRevert(
            abi.encodeWithSelector(
                IBreachZeroGuard.AttestationRequired.selector, governance, RetrofitVaultLogic.setFee.selector
            )
        );
        vm.prank(governance);
        retro.setFee(100);

        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.roll(vm.getBlockNumber() + 1);
        guard.applyConfig(config, _roles());

        vm.prank(governance);
        retro.setFee(100);
        assertEq(retro.feeBps(), 100);
    }

    function test_Holds_AreNotAvailableThroughTheRetrofit() public {
        _install(address(0));
        _nextBlock();

        assertEq(guard.guardConfig().holdThreshold, HOLD_OFF, "no outflow reaches the hold threshold");
        assertEq(guard.holdCount(), 0);
        assertEq(guard.pendingHoldTotal(), 0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 1));
        guard.finalizeHold(1);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 1));
        vm.prank(verdictSigner);
        guard.approveHold(1, bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 1));
        vm.prank(verdictSigner);
        guard.cancelHold(1, "x", bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.HoldNotPending.selector, 1));
        guard.cancelOwnHold(1);

        // The roles are still checked first, as on a host that has holds.
        vm.expectRevert(IBreachZeroGuard.NotVerdictSigner.selector);
        guard.approveHold(1, bytes32(0));
        vm.expectRevert(IBreachZeroGuard.NotVerdictSigner.selector);
        guard.cancelHold(1, "x", bytes32(0));
        // And the views answer for a hold that does not exist.
        assertEq(uint8(guard.getHold(1).status), uint8(IBreachZeroGuard.HoldStatus.None));
        (bool forced,) = guard.nextHoldTerms(alice);
        assertFalse(forced);
    }

    function test_GuardScopes_AreTheDistinctScopesOfThePolicies() public {
        _install(address(0));
        bytes32[] memory scopes = guard.guardScopes();
        assertEq(scopes.length, 3);
        // In the order the sorted policies first use them: withdraw, setFee, ..., deposit.
        assertEq(scopes[0], SCOPE_WITHDRAW);
        assertEq(scopes[1], SCOPE_ADMIN);
        assertEq(scopes[2], SCOPE_DEPOSIT);
        assertEq(guard.guardVersion(), "2");
    }
}
