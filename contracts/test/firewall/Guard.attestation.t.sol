// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {DemoRouter} from "../../src/firewall/demo/DemoRouter.sol";
import {GuardedVault} from "../../src/firewall/demo/GuardedVault.sol";
import {IDemoVault} from "../../src/firewall/demo/IDemoVault.sol";
import {VaultCore} from "../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {GuardHarness} from "./utils/GuardHarness.sol";
import {Multicaller} from "./utils/Multicaller.sol";

/// @notice Layer 3: the attestation threshold, staging, consumption and the attester quorum.
contract GuardAttestationTest is FirewallFixture {
    bytes4 internal constant WITHDRAW = VaultCore.withdraw.selector;
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    Multicaller internal batch;

    function setUp() public override {
        super.setUp();
        // A contract account with 40 ETH in the vault, for everything that needs one transaction.
        batch = new Multicaller();
        vm.deal(address(batch), 40 ether);
        Multicaller.Call[] memory calls = new Multicaller.Call[](1);
        calls[0] = Multicaller.Call(address(vault), 40 ether, abi.encodeCall(VaultCore.deposit, ()));
        batch.run(calls);
        _nextBlock();
    }

    function _required(address account, bytes4 selector) private pure returns (bytes memory) {
        return abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, account, selector);
    }

    function _call(address target, bytes memory data) private pure returns (Multicaller.Call memory) {
        return Multicaller.Call(target, 0, data);
    }

    // ------------------------------------------------------------------ EIP-712

    function test_Digest_MatchesTheDocumentedTypeStrings() public {
        IBreachZeroGuard.Attestation memory att = _attestation(address(vault), alice, _withdrawData(6 ether), 0);
        bytes32 domain = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("BreachZeroGuard"), keccak256("1"), block.chainid, address(vault))
        );
        assertEq(vault.domainSeparator(), domain);
        assertEq(vault.attestationDigest(att), _digest(att));
        assertEq(att.selector, WITHDRAW);
    }

    // ------------------------------------------------------------------ the threshold

    function test_BelowT1_NoAttestationNeeded() public {
        uint256 before = alice.balance;
        vm.prank(alice);
        vault.withdraw(T1 - 1);
        assertEq(alice.balance, before + (T1 - 1) - _fee(T1 - 1));
    }

    function test_AtT1_WithoutAttestation_Reverts() public {
        vm.expectRevert(_required(alice, WITHDRAW));
        vm.prank(alice);
        vault.withdraw(T1);

        vm.expectRevert(_required(alice, WITHDRAW));
        vm.prank(alice);
        vault.withdraw(12 ether);
    }

    function test_AttestedCall_Passes_AndConsumesTheAttestation() public {
        bytes memory data = _withdrawData(T1);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, data, 0);
        uint256 before = alice.balance;

        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.AttestationStaged(alice, WITHDRAW, att.nonce);
        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.AttestationConsumed(alice, WITHDRAW, T1, T1);
        vm.prank(alice);
        vault.attestedCall(att, signature, data);

        assertEq(alice.balance, before + T1 - _fee(T1));
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT - T1);
        assertTrue(vault.nonceUsed(att.nonce));
    }

    /// @dev The delegatecall to self keeps the caller and the value of the outer call.
    function test_AttestedCall_PreservesSenderAndValue() public {
        _attestedCall(address(vault), alice, abi.encodeCall(VaultCore.deposit, ()), 3 ether);
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT + 3 ether);
        assertEq(address(vault).balance, TVL + 40 ether + 3 ether);
    }

    function test_AttestedCall_ReturnsTheInnerResult() public {
        bytes memory result = _attestedCall(address(vault), alice, abi.encodeCall(GuardedVault.requestWithdraw, (1 ether)), 0);
        assertEq(abi.decode(result, (uint256)), 1);
    }

    function test_AttestedCall_PassesInnerRevertDataOnUnchanged() public {
        bytes memory data = _withdrawData(1_000 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, data, 0);
        vm.expectRevert(VaultCore.InsufficientBalance.selector);
        vm.prank(alice);
        vault.attestedCall(att, signature, data);

        // Value sent to a function that is not payable: the inner call refuses it.
        data = _withdrawData(1 ether);
        (att, signature) = _attest(address(vault), alice, data, 1);
        vm.expectRevert();
        vm.prank(alice);
        vault.attestedCall{value: 1}(att, signature, data);
    }

    /// @dev An attestation that the call turns out not to need is left unused: its nonce is not
    ///      burned and nothing is reported as consumed.
    function test_AttestedCall_BelowT1_LeavesTheAttestationUnused() public {
        bytes memory data = _withdrawData(1 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, data, 0);
        vm.recordLogs();
        vm.prank(alice);
        vault.attestedCall(att, signature, data);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; ++i) {
            assertTrue(logs[i].topics[0] != IBreachZeroGuard.AttestationConsumed.selector);
        }
        assertFalse(vault.nonceUsed(att.nonce));
    }

    // ------------------------------------------------------------------ staging from a contract

    function test_Router_BelowT1_PassesWithNoSignature() public {
        vm.prank(routerOperator);
        DemoRouter router = new DemoRouter(IDemoVault(address(vault)));
        vm.prank(alice);
        router.deposit{value: 10 ether}();
        assertEq(vault.balanceOf(address(router)), 10 ether);
        _nextBlock();

        uint256 before = alice.balance;
        vm.prank(alice);
        router.withdraw(2 ether);
        assertEq(alice.balance, before + 2 ether - _fee(2 ether));
        assertEq(router.depositOf(alice), 8 ether);
    }

    /// @dev The account an attestation is issued for is the vault's `msg.sender`: the router. The
    ///      call it covers is the router's call for THIS user: the router appends the user's
    ///      address to the call data, so the hash differs from user to user.
    function test_Router_StagesAnAttestationThenCalls() public {
        vm.prank(routerOperator);
        DemoRouter router = new DemoRouter(IDemoVault(address(vault)));
        vm.prank(alice);
        router.deposit{value: 10 ether}();
        _nextBlock();

        vm.expectRevert(_required(address(router), WITHDRAW));
        vm.prank(alice);
        router.withdraw(6 ether);

        // An attestation for the user is not one for the router.
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), alice, _withdrawData(6 ether), 0);
        vm.expectRevert(_required(address(router), WITHDRAW));
        vm.prank(alice);
        router.withdrawAttested(6 ether, att, signature);

        // Nor is one for the router's bare `withdraw(6 ether)`: the router's call names the user.
        (att, signature) = _attest(address(vault), address(router), _withdrawData(6 ether), 0);
        vm.expectRevert(_required(address(router), WITHDRAW));
        vm.prank(alice);
        router.withdrawAttested(6 ether, att, signature);

        bytes memory data = router.withdrawCallData(alice, 6 ether);
        assertEq(data, bytes.concat(_withdrawData(6 ether), abi.encode(alice)));
        (att, signature) = _attest(address(vault), address(router), data, 0);
        uint256 before = alice.balance;
        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.AttestationConsumed(address(router), WITHDRAW, 6 ether, 6 ether);
        vm.prank(alice);
        router.withdrawAttested(6 ether, att, signature);
        assertEq(alice.balance, before + 6 ether - _fee(6 ether));
        assertTrue(vault.nonceUsed(att.nonce));
    }

    /// @dev Staged attestations are transient: one staged in an earlier transaction is gone. The
    ///      nonce is only burned by the call that uses the attestation, so it is still good.
    function test_Staged_DoesNotOutliveItsTransaction() public {
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, data, 0);

        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.AttestationStaged(alice, WITHDRAW, att.nonce);
        vm.prank(alice);
        vault.stageAttestation(att, signature);

        vm.expectRevert(_required(alice, WITHDRAW));
        vm.prank(alice);
        vault.withdraw(6 ether);

        assertFalse(vault.nonceUsed(att.nonce));
        vm.prank(alice);
        vault.attestedCall(att, signature, data);
        assertTrue(vault.nonceUsed(att.nonce));
    }

    /// @dev Anyone may stage an attestation. Somebody who copies one out of a pending transaction
    ///      and stages it first achieves nothing: the owner's transaction still goes through.
    function test_Staging_ByAThirdParty_DoesNotVoidTheAttestation() public {
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, data, 0);

        vm.prank(stranger);
        vault.stageAttestation(att, signature);

        vm.prank(alice);
        vault.attestedCall(att, signature, data);
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT - 6 ether);
    }

    // ------------------------------------------------------------------ what does not pass

    function test_WrongSigner_Reverts() public {
        bytes memory data = _withdrawData(6 ether);
        IBreachZeroGuard.Attestation memory att = _attestation(address(vault), alice, data, 0);
        bytes memory signature = _sign(verdictKey, _digest(att));
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vm.prank(alice);
        vault.attestedCall(att, signature, data);

        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vault.stageAttestation(att, signature);
    }

    function test_MalformedSignatures_Revert() public {
        bytes memory data = _withdrawData(6 ether);
        IBreachZeroGuard.Attestation memory att = _attestation(address(vault), alice, data, 0);
        bytes32 digest = _digest(att);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(attesterKey, digest);

        bytes[] memory bad = new bytes[](7);
        bad[0] = "";
        bad[1] = abi.encodePacked(r, s); // 64 bytes
        bad[2] = abi.encodePacked(r, s, v, uint8(0)); // 66 bytes
        bad[3] = abi.encodePacked(r, s, uint8(v - 27)); // v as 0 or 1
        // The malleable twin: same signer for ecrecover, but not a canonical signature.
        bad[4] = abi.encodePacked(r, bytes32(SECP256K1_N - uint256(s)), uint8(v == 27 ? 28 : 27));
        bad[5] = abi.encodePacked(r, bytes32(uint256(s) ^ 1), v); // recovers some other address
        bad[6] = abi.encodePacked(bytes32(0), bytes32(0), uint8(27)); // recovers nothing
        for (uint256 i = 0; i < bad.length; ++i) {
            vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
            vault.stageAttestation(att, bad[i]);
        }
        vault.stageAttestation(att, abi.encodePacked(r, s, v));
    }

    function test_ExpiredDeadline_Reverts() public {
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, data, 0);

        vm.warp(att.deadline + 1);
        vm.expectRevert(IBreachZeroGuard.AttestationExpired.selector);
        vm.prank(alice);
        vault.attestedCall(att, signature, data);

        // The deadline itself is still inside.
        vm.warp(att.deadline);
        vm.prank(alice);
        vault.attestedCall(att, signature, data);
    }

    function test_PastMaxBlock_Reverts() public {
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, data, 0);

        vm.roll(att.maxBlock + 1);
        vm.expectRevert(IBreachZeroGuard.AttestationExpired.selector);
        vm.prank(alice);
        vault.attestedCall(att, signature, data);

        vm.roll(att.maxBlock);
        vm.prank(alice);
        vault.attestedCall(att, signature, data);
    }

    function test_WrongTarget_Reverts() public {
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(open), alice, data, 0);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationWrongTarget.selector, address(open)));
        vm.prank(alice);
        vault.attestedCall(att, signature, data);
    }

    /// @dev The signature covers the domain: an attestation signed for another guarded contract,
    ///      or for this contract on another chain, does not verify here even with the same fields.
    function test_SignedForAnotherContractOrChain_Reverts() public {
        vm.prank(governance);
        GuardedVault other = new GuardedVault(feeRecipient, _roles(), _config(), CONFIG_DELAY);
        bytes memory data = _withdrawData(6 ether);
        IBreachZeroGuard.Attestation memory att = _attestation(address(vault), alice, data, 0);

        bytes memory signature = _sign(attesterKey, _digestFor(att, other.domainSeparator()));
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vm.prank(alice);
        vault.attestedCall(att, signature, data);

        signature = _sign(attesterKey, _digest(att));
        vm.chainId(1);
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vm.prank(alice);
        vault.attestedCall(att, signature, data);
    }

    function test_ReusedNonce_Reverts() public {
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), alice, data, 0);
        vm.prank(alice);
        vault.attestedCall(att, signature, data);

        _nextBlock();
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationReplayed.selector, att.nonce));
        vm.prank(alice);
        vault.attestedCall(att, signature, data);

        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationReplayed.selector, att.nonce));
        vault.stageAttestation(att, signature);
    }

    function test_AttestationForADifferentAmount_DoesNotApply() public {
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), alice, _withdrawData(6 ether), 0);
        vm.expectRevert(_required(alice, WITHDRAW));
        vm.prank(alice);
        vault.attestedCall(att, signature, _withdrawData(7 ether));
    }

    function test_AttestationForADifferentAccount_DoesNotApply() public {
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), bob, data, 0);
        vm.expectRevert(_required(alice, WITHDRAW));
        vm.prank(alice);
        vault.attestedCall(att, signature, data);
    }

    function test_AttestationForADifferentFunctionOrValue_DoesNotApply() public {
        GuardHarness harness = new GuardHarness();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        bytes memory data = abi.encodeCall(GuardHarness.admin, ());

        // right function, wrong value
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(harness), alice, data, 0);
        vm.expectRevert(_required(alice, GuardHarness.admin.selector));
        vm.prank(alice);
        harness.attestedCall{value: 1}(att, signature, data);

        // right value, another function with the same arguments
        (att, signature) = _attest(address(harness), alice, abi.encodeCall(GuardHarness.take, ()), 1);
        vm.expectRevert(_required(alice, GuardHarness.admin.selector));
        vm.prank(alice);
        harness.attestedCall{value: 1}(att, signature, data);

        (att, signature) = _attest(address(harness), alice, data, 1);
        vm.prank(alice);
        harness.attestedCall{value: 1}(att, signature, data);
    }

    // ------------------------------------------------------------------ once per call

    /// @dev One attestation lets one call through. The same call again in the same transaction
    ///      needs its own.
    function test_Reuse_InsideOneTransaction_Reverts() public {
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), address(batch), data, 0);

        Multicaller.Call[] memory calls = new Multicaller.Call[](2);
        calls[0] = _call(address(vault), abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, data)));
        calls[1] = _call(address(vault), data);
        vm.expectRevert(_required(address(batch), WITHDRAW));
        batch.run(calls);

        // Staging it a second time after it was used does not help either.
        calls = new Multicaller.Call[](4);
        calls[0] = _call(address(vault), abi.encodeCall(IBreachZeroGuard.stageAttestation, (att, signature)));
        calls[1] = _call(address(vault), data);
        calls[2] = _call(address(vault), abi.encodeCall(IBreachZeroGuard.stageAttestation, (att, signature)));
        calls[3] = _call(address(vault), data);
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationReplayed.selector, att.nonce));
        batch.run(calls);
    }

    function test_StageThenCall_InOneTransaction_Passes() public {
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), address(batch), data, 0);
        Multicaller.Call[] memory calls = new Multicaller.Call[](2);
        calls[0] = _call(address(vault), abi.encodeCall(IBreachZeroGuard.stageAttestation, (att, signature)));
        calls[1] = _call(address(vault), data);
        batch.run(calls);
        assertEq(vault.balanceOf(address(batch)), 34 ether);
        assertTrue(vault.nonceUsed(att.nonce));
    }

    /// @dev Two attestations for the same call occupy one staged entry; one call uses one of them
    ///      and the other stays valid for a later transaction.
    function test_TwoAttestationsForTheSameCall_AreOneStagedEntry() public {
        bytes memory data = _withdrawData(6 ether);
        (IBreachZeroGuard.Attestation memory first, bytes memory firstSignature) =
            _attest(address(vault), address(batch), data, 0);
        (IBreachZeroGuard.Attestation memory second, bytes memory secondSignature) =
            _attest(address(vault), address(batch), data, 0);

        Multicaller.Call[] memory calls = new Multicaller.Call[](4);
        calls[0] = _call(address(vault), abi.encodeCall(IBreachZeroGuard.stageAttestation, (first, firstSignature)));
        calls[1] = _call(address(vault), abi.encodeCall(IBreachZeroGuard.stageAttestation, (second, secondSignature)));
        calls[2] = _call(address(vault), data);
        calls[3] = _call(address(vault), data);
        vm.expectRevert(_required(address(batch), WITHDRAW));
        batch.run(calls);

        Multicaller.Call[] memory three = new Multicaller.Call[](3);
        (three[0], three[1], three[2]) = (calls[0], calls[1], calls[2]);
        batch.run(three);
        assertFalse(vault.nonceUsed(first.nonce));
        assertTrue(vault.nonceUsed(second.nonce));
    }

    /// @dev Should the attesters ever sign two attestations with one nonce, only one is usable.
    function test_SameNonceOnTwoAttestations_OnlyOneIsUsable() public {
        IBreachZeroGuard.Attestation memory first = _attestation(address(vault), address(batch), _withdrawData(6 ether), 0);
        IBreachZeroGuard.Attestation memory second = _attestation(address(vault), address(batch), _withdrawData(7 ether), 0);
        second.nonce = first.nonce;

        Multicaller.Call[] memory calls = new Multicaller.Call[](4);
        calls[0] = _call(
            address(vault),
            abi.encodeCall(IBreachZeroGuard.stageAttestation, (first, _sign(attesterKey, _digest(first))))
        );
        calls[1] = _call(
            address(vault),
            abi.encodeCall(IBreachZeroGuard.stageAttestation, (second, _sign(attesterKey, _digest(second))))
        );
        calls[2] = _call(address(vault), _withdrawData(6 ether));
        calls[3] = _call(address(vault), _withdrawData(7 ether));
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationReplayed.selector, first.nonce));
        batch.run(calls);
    }

    // ------------------------------------------------------------------ privileged functions

    /// @dev `setFee` moves nothing, and still needs an attestation: it is privileged.
    function test_Privileged_NeedsAnAttestationWithZeroOutflow() public {
        bytes4 setFee = VaultCore.setFee.selector;
        vm.expectRevert(_required(governance, setFee));
        vm.prank(governance);
        vault.setFee(100);

        bytes memory data = abi.encodeCall(VaultCore.setFee, (100));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), governance, data, 0);
        vm.expectEmit(true, true, true, true, address(vault));
        emit IBreachZeroGuard.AttestationConsumed(governance, setFee, 0, 0);
        vm.prank(governance);
        vault.attestedCall(att, signature, data);
        assertEq(vault.feeBps(), 100);
        assertTrue(vault.nonceUsed(att.nonce));
    }

    /// @dev The attestation is an extra condition. It does not replace the function's own
    ///      access control.
    function test_Privileged_AttestationDoesNotReplaceAccessControl() public {
        bytes memory data = abi.encodeCall(VaultCore.setFee, (100));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(vault), stranger, data, 0);
        vm.expectRevert(VaultCore.NotOwner.selector);
        vm.prank(stranger);
        vault.attestedCall(att, signature, data);
    }

    /// @dev A privileged call that also moves assets at or above T1 uses one attestation, not two.
    function test_Privileged_WithOutflow_ConsumesOnce() public {
        GuardHarness harness = new GuardHarness{value: 100 ether}();
        harness.init(_roles(), _config(), CONFIG_DELAY);
        bytes memory data = abi.encodeCall(GuardHarness.adminPay, (stranger, 6 ether));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(harness), alice, data, 0);
        vm.expectEmit(true, true, true, true, address(harness));
        emit IBreachZeroGuard.AttestationConsumed(alice, GuardHarness.adminPay.selector, 6 ether, 6 ether);
        vm.prank(alice);
        harness.attestedCall(att, signature, data);
        assertEq(stranger.balance, 6 ether);
    }

    // ------------------------------------------------------------------ attester quorum

    uint256[] internal quorumKeys;

    /// @dev A vault whose attestations need two of three attesters. Keys sorted by address.
    function _quorumVault() private returns (GuardedVault quorumVault) {
        quorumKeys = [attesterKey, spareKey, uint256(keccak256("third attester"))];
        for (uint256 i = 0; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (vm.addr(quorumKeys[j]) < vm.addr(quorumKeys[i])) {
                    (quorumKeys[i], quorumKeys[j]) = (quorumKeys[j], quorumKeys[i]);
                }
            }
        }
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        roles.attesters = new address[](3);
        for (uint256 i = 0; i < 3; ++i) {
            roles.attesters[i] = vm.addr(quorumKeys[i]);
        }
        roles.attesterQuorum = 2;
        vm.prank(governance);
        quorumVault = new GuardedVault(feeRecipient, roles, _config(), CONFIG_DELAY);
        _seed(VaultCore(address(quorumVault)));
        _nextBlock();
    }

    function _withdrawWith(GuardedVault target, IBreachZeroGuard.Attestation memory att, bytes memory signatures)
        private
    {
        vm.prank(alice);
        target.attestedCall(att, signatures, _withdrawData(6 ether));
    }

    function test_Quorum_OneOfOne_IsTheDefault() public {
        IBreachZeroGuard.GuardRoles memory roles = vault.guardRoles();
        assertEq(roles.attesters.length, 1);
        assertEq(roles.attesters[0], attester);
        assertEq(roles.attesterQuorum, 1);
        _attestedCall(address(vault), alice, _withdrawData(6 ether), 0);
    }

    function test_Quorum_TwoOfThree_PassesWithTwoSignatures() public {
        GuardedVault target = _quorumVault();
        IBreachZeroGuard.Attestation memory att = _attestation(address(target), alice, _withdrawData(6 ether), 0);
        bytes32 digest = _digest(att);
        // Any two members, in ascending order of their addresses.
        _withdrawWith(target, att, bytes.concat(_sign(quorumKeys[0], digest), _sign(quorumKeys[2], digest)));
        assertEq(target.balanceOf(alice), ALICE_DEPOSIT - 6 ether);

        _nextBlock();
        att = _attestation(address(target), alice, _withdrawData(6 ether), 0);
        digest = _digest(att);
        _withdrawWith(target, att, bytes.concat(_sign(quorumKeys[1], digest), _sign(quorumKeys[2], digest)));
        assertEq(target.balanceOf(alice), ALICE_DEPOSIT - 12 ether);
    }

    function test_Quorum_TwoOfThree_PassesWithThreeSignatures() public {
        GuardedVault target = _quorumVault();
        IBreachZeroGuard.Attestation memory att = _attestation(address(target), alice, _withdrawData(6 ether), 0);
        bytes32 digest = _digest(att);
        _withdrawWith(
            target,
            att,
            bytes.concat(_sign(quorumKeys[0], digest), _sign(quorumKeys[1], digest), _sign(quorumKeys[2], digest))
        );
        assertEq(target.balanceOf(alice), ALICE_DEPOSIT - 6 ether);
    }

    function test_Quorum_TwoOfThree_FailsWithOneSignature() public {
        GuardedVault target = _quorumVault();
        IBreachZeroGuard.Attestation memory att = _attestation(address(target), alice, _withdrawData(6 ether), 0);
        bytes32 digest = _digest(att);
        for (uint256 i = 0; i < 3; ++i) {
            bytes memory signatures = _sign(quorumKeys[i], digest);
            vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
            vm.prank(alice);
            target.attestedCall(att, signatures, _withdrawData(6 ether));
        }
    }

    function test_Quorum_DuplicatedSigner_Fails() public {
        GuardedVault target = _quorumVault();
        IBreachZeroGuard.Attestation memory att = _attestation(address(target), alice, _withdrawData(6 ether), 0);
        bytes memory one = _sign(quorumKeys[1], _digest(att));
        bytes memory signatures = bytes.concat(one, one);
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vm.prank(alice);
        target.attestedCall(att, signatures, _withdrawData(6 ether));
    }

    function test_Quorum_UnsortedSignatures_Fail() public {
        GuardedVault target = _quorumVault();
        IBreachZeroGuard.Attestation memory att = _attestation(address(target), alice, _withdrawData(6 ether), 0);
        bytes32 digest = _digest(att);
        bytes memory signatures = bytes.concat(_sign(quorumKeys[2], digest), _sign(quorumKeys[0], digest));
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vm.prank(alice);
        target.attestedCall(att, signatures, _withdrawData(6 ether));
    }

    /// @dev A signature from outside the set spoils the bundle, wherever it sorts and however
    ///      many members signed next to it.
    function test_Quorum_NonMember_Fails() public {
        GuardedVault target = _quorumVault();
        IBreachZeroGuard.Attestation memory att = _attestation(address(target), alice, _withdrawData(6 ether), 0);
        bytes32 digest = _digest(att);

        uint256[] memory keys = new uint256[](4);
        (keys[0], keys[1], keys[2], keys[3]) = (quorumKeys[0], quorumKeys[1], quorumKeys[2], verdictKey);
        for (uint256 i = 0; i < 4; ++i) {
            for (uint256 j = i + 1; j < 4; ++j) {
                if (vm.addr(keys[j]) < vm.addr(keys[i])) (keys[i], keys[j]) = (keys[j], keys[i]);
            }
        }
        bytes memory signatures;
        for (uint256 i = 0; i < 4; ++i) {
            signatures = bytes.concat(signatures, _sign(keys[i], digest));
        }
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vm.prank(alice);
        target.attestedCall(att, signatures, _withdrawData(6 ether));

        // One member and one outsider is not a quorum of members either.
        (uint256 low, uint256 high) = vm.addr(quorumKeys[0]) < verdictSigner
            ? (quorumKeys[0], verdictKey)
            : (verdictKey, quorumKeys[0]);
        signatures = bytes.concat(_sign(low, digest), _sign(high, digest));
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vm.prank(alice);
        target.attestedCall(att, signatures, _withdrawData(6 ether));
    }

    function test_Quorum_SetChangesThroughTheTimelock() public {
        GuardedVault target = _quorumVault();
        IBreachZeroGuard.GuardRoles memory next = _roles(); // back to 1 of 1, the default attester
        bool defaultIsMember;
        for (uint256 i = 0; i < 3; ++i) {
            if (quorumKeys[i] == attesterKey) defaultIsMember = true;
        }
        assertTrue(defaultIsMember);

        IBreachZeroGuard.Attestation memory att = _attestation(address(target), alice, _withdrawData(6 ether), 0);
        bytes memory single = _sign(attesterKey, _digest(att));

        vm.prank(governance);
        target.scheduleConfig(_config(), next);
        // Scheduled only: one signature is still not enough.
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vm.prank(alice);
        target.attestedCall(att, single, _withdrawData(6 ether));

        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vm.roll(vm.getBlockNumber() + 1);
        target.applyConfig(_config(), next);
        assertEq(keccak256(abi.encode(target.guardRoles())), keccak256(abi.encode(next)));

        att = _attestation(address(target), alice, _withdrawData(6 ether), 0);
        bytes32 digest = _digest(att);
        // The two members that were dropped no longer count, alone or together.
        bytes memory dropped;
        for (uint256 i = 0; i < 3; ++i) {
            if (quorumKeys[i] != attesterKey) dropped = bytes.concat(dropped, _sign(quorumKeys[i], digest));
        }
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        vm.prank(alice);
        target.attestedCall(att, dropped, _withdrawData(6 ether));

        _withdrawWith(target, att, _sign(attesterKey, digest));
        assertEq(target.balanceOf(alice), ALICE_DEPOSIT - 6 ether);
    }
}
