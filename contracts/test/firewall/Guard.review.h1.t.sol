// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC2771Forwarder} from "@openzeppelin/contracts/metatx/ERC2771Forwarder.sol";

import {IBreachZeroGuard} from "../../src/firewall/IBreachZeroGuard.sol";
import {FirewallFixture} from "./utils/FirewallFixture.sol";
import {MetaVault, MetaVaultCore, NaiveMetaVault} from "./utils/ReviewHelpers.sol";

/// @notice Review finding H1: `attestedCall` on a host that takes ERC-2771 meta-transactions.
/// @dev `attestedCall` runs caller-chosen bytes by delegatecall with `msg.sender` still the
///      trusted forwarder, and ERC2771Context takes the sender from the last 20 bytes of the
///      call data. The fix is three hooks the host overrides (`_guardActor`,
///      `_guardContextSuffixLength`); the guard then appends the suffix of the outer call to the
///      inner one, as OpenZeppelin's Multicall does.
contract GuardReviewH1Test is FirewallFixture {
    bytes32 internal constant FORWARD_REQUEST_TYPEHASH = keccak256(
        "ForwardRequest(address from,address to,uint256 value,uint256 gas,uint256 nonce,uint48 deadline,bytes data)"
    );
    bytes4 internal constant WITHDRAW_TO = MetaVaultCore.withdrawTo.selector;

    ERC2771Forwarder internal forwarder;
    MetaVault internal meta; // the host with the hooks
    NaiveMetaVault internal naive; // the host of the proof of concept: no hooks
    uint256 internal attackerKey;
    uint256 internal aliceKey;
    uint256 internal bobKey;

    function setUp() public override {
        super.setUp();
        attackerKey = vm.deriveKey(DEV_MNEMONIC, 7);
        aliceKey = vm.deriveKey(DEV_MNEMONIC, 4);
        bobKey = vm.deriveKey(DEV_MNEMONIC, 5);
        assertEq(vm.addr(attackerKey), attacker);
        assertEq(vm.addr(aliceKey), alice);
        assertEq(vm.addr(bobKey), bob);
        vm.deal(stranger, 1_000 ether); // the relayer

        forwarder = new ERC2771Forwarder("Forwarder");
        vm.startPrank(governance);
        meta = new MetaVault(address(forwarder), _roles(), _config(), CONFIG_DELAY);
        naive = new NaiveMetaVault(address(forwarder), _roles(), _config(), CONFIG_DELAY);
        vm.stopPrank();

        MetaVaultCore[2] memory vaults = [MetaVaultCore(meta), MetaVaultCore(naive)];
        for (uint256 i = 0; i < vaults.length; ++i) {
            vm.prank(whale);
            vaults[i].deposit{value: 100 ether}();
            vm.prank(alice);
            vaults[i].deposit{value: 30 ether}();
        }
        _nextWindow();
    }

    /// @dev `from` signs a meta-transaction calling `target` with `data` and `value`.
    function _signed(uint256 key, address target, bytes memory data, uint256 value)
        private
        view
        returns (ERC2771Forwarder.ForwardRequestData memory request)
    {
        address from = vm.addr(key);
        request = ERC2771Forwarder.ForwardRequestData({
            from: from,
            to: target,
            value: value,
            gas: 1_000_000,
            deadline: uint48(vm.getBlockTimestamp() + 300),
            data: data,
            signature: ""
        });
        bytes32 domain = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("Forwarder"), keccak256("1"), block.chainid, address(forwarder))
        );
        bytes32 structHash = keccak256(
            abi.encode(
                FORWARD_REQUEST_TYPEHASH,
                request.from,
                request.to,
                request.value,
                request.gas,
                forwarder.nonces(from),
                request.deadline,
                keccak256(request.data)
            )
        );
        request.signature = _sign(key, keccak256(abi.encodePacked("\x19\x01", domain, structHash)));
    }

    /// @dev A relayer submits the meta-transaction. Returns whether the forwarder got the call
    ///      through.
    function _relay(uint256 key, address target, bytes memory data, uint256 value) private returns (bool) {
        ERC2771Forwarder.ForwardRequestData memory request = _signed(key, target, data, value);
        vm.prank(stranger);
        try forwarder.execute{value: value}(request) {
            return true;
        } catch {
            return false;
        }
    }

    /// @dev The forwarder's call to `target`, made directly so that the revert data can be read:
    ///      `data` followed by the sender the forwarder vouches for.
    function _asForwarder(address target, address from, bytes memory data) private returns (bool ok, bytes memory out) {
        vm.prank(address(forwarder));
        (ok, out) = target.call(abi.encodePacked(data, from));
    }

    function _spoofed(address victim, uint256 amount) private view returns (bytes memory) {
        return abi.encodePacked(abi.encodeCall(MetaVaultCore.withdrawTo, (attacker, amount)), victim);
    }

    // ------------------------------------------------------------------ the attack, on the fixed host

    /// @notice The reviewer's attack, unchanged, against a host that overrides the hooks. Six
    ///         spoofed withdrawals of 4.99 ETH from two members went through before; none does now.
    function test_H1_AttestedCall_WithTheHooks_NobodyActsAsAnotherMember() public {
        assertEq(meta.balanceOf(attacker), 0);
        // Control: asking directly, the attacker is itself and has nothing to withdraw.
        assertFalse(_relay(attackerKey, address(meta), abi.encodeCall(MetaVaultCore.withdrawTo, (attacker, 4.99 ether)), 0));

        // Any valid attestation will do: the attacker's own deposit of nothing.
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(meta), attacker, abi.encodeCall(MetaVaultCore.deposit, ()), 0);

        uint256 before = attacker.balance;
        address[2] memory victims = [whale, alice];
        for (uint256 i = 0; i < 6; ++i) {
            bytes memory inner = _spoofed(victims[i % 2], 4.99 ether);
            assertFalse(
                _relay(attackerKey, address(meta), abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, inner)), 0),
                "the spoofed withdrawal went through"
            );
        }
        assertEq(attacker.balance, before);
        assertEq(meta.balanceOf(whale), 100 ether);
        assertEq(meta.balanceOf(alice), 30 ether);
        assertEq(address(meta).balance, 130 ether);
    }

    /// @notice Why it fails: the inner call does not see the victim the attacker wrote behind its
    ///         bytes, it sees the sender of the outer call. Given a balance of its own, the
    ///         attacker's "spoofed" withdrawal comes out of that balance.
    function test_H1_AttestedCall_TheInnerCallHasTheSenderOfTheOuterCall() public {
        vm.prank(attacker);
        meta.deposit{value: 3 ether}();
        _nextBlock();

        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(meta), attacker, abi.encodeCall(MetaVaultCore.deposit, ()), 0);
        uint256 before = attacker.balance;
        assertTrue(
            _relay(
                attackerKey,
                address(meta),
                abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, _spoofed(whale, 1 ether))),
                0
            )
        );
        assertEq(meta.balanceOf(attacker), 2 ether, "paid from the attacker's own balance");
        assertEq(meta.balanceOf(whale), 100 ether, "the member it named was not touched");
        assertEq(attacker.balance, before + 1 ether);

        // Called without the forwarder there is no suffix to trust: the caller is the sender.
        vm.prank(attacker);
        meta.attestedCall(att, signature, _spoofed(whale, 1 ether));
        assertEq(meta.balanceOf(attacker), 1 ether);
        assertEq(meta.balanceOf(whale), 100 ether);
    }

    // ------------------------------------------------------------------ the honest path still works

    /// @notice A member's gasless withdrawal at T1 or above: the attestation is issued for the
    ///         MEMBER (not for the forwarder) and for the call data without the forwarder's suffix,
    ///         and `attestedCall` relayed through the forwarder consumes it.
    function test_H1_HonestGaslessAttestedWithdrawal_Works() public {
        bytes memory data = abi.encodeCall(MetaVaultCore.withdrawTo, (alice, 6 ether));

        // Without an attestation the guard asks for one, naming alice.
        (bool ok, bytes memory out) = _asForwarder(address(meta), alice, data);
        assertFalse(ok);
        assertEq(out, abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, alice, WITHDRAW_TO));

        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(meta), alice, data, 0);
        assertEq(att.callDataHash, keccak256(data), "no suffix in what the screener signs");

        // Somebody else cannot ride on it: relayed for the attacker, the inner call is the
        // attacker's, and the attacker has no balance.
        assertFalse(
            _relay(attackerKey, address(meta), abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, data)), 0)
        );
        assertFalse(meta.nonceUsed(att.nonce));

        uint256 before = alice.balance;
        ERC2771Forwarder.ForwardRequestData memory request =
            _signed(aliceKey, address(meta), abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, data)), 0);
        vm.expectEmit(true, true, true, true, address(meta));
        emit IBreachZeroGuard.AttestationConsumed(alice, WITHDRAW_TO, 6 ether, 6 ether);
        vm.prank(stranger);
        forwarder.execute(request);
        assertEq(alice.balance, before + 6 ether);
        assertEq(meta.balanceOf(alice), 24 ether);
        assertTrue(meta.nonceUsed(att.nonce));
    }

    /// @notice The same attestation also serves the member's direct call (no forwarder, no
    ///         suffix): the hash covers the same bytes on both paths.
    function test_H1_TheSameAttestationServesTheDirectCall() public {
        bytes memory data = abi.encodeCall(MetaVaultCore.withdrawTo, (alice, 6 ether));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(meta), alice, data, 0);
        vm.prank(alice);
        meta.attestedCall(att, signature, data);
        assertEq(meta.balanceOf(alice), 24 ether);
        assertTrue(meta.nonceUsed(att.nonce));
    }

    /// @notice Staged in one forwarded call and used in a second one of the same transaction is
    ///         not possible through this forwarder (one call per request), but the direct
    ///         forwarded call consumes an attestation staged before it: the hash it looks up is
    ///         the call data without the suffix.
    function test_H1_ForwardedCall_ConsumesAnAttestationOverTheDataWithoutTheSuffix() public {
        bytes memory data = abi.encodeCall(MetaVaultCore.withdrawTo, (alice, 6 ether));
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(address(meta), alice, data, 0);
        StageThenForward batch = new StageThenForward();
        vm.etch(address(forwarder), address(batch).code); // the forwarder's address, a batching relayer's code
        StageThenForward(address(forwarder)).run(address(meta), att, signature, abi.encodePacked(data, alice));
        assertEq(meta.balanceOf(alice), 24 ether);
        assertTrue(meta.nonceUsed(att.nonce));
    }

    // ------------------------------------------------------------------ everything keyed on the actor

    /// @notice The round trip ban and the inflow credit belong to the member, not to the forwarder
    ///         every member comes through: one member's deposit does not stop another member.
    function test_H1_BanAndCredit_AreTheMembers_NotTheForwarders() public {
        assertTrue(_relay(aliceKey, address(meta), abi.encodeCall(MetaVaultCore.deposit, ()), T1));
        assertEq(meta.balanceOf(alice), 30 ether + T1);

        // Alice put T1 in during this block: she takes nothing out in it.
        (bool ok, bytes memory out) =
            _asForwarder(address(meta), alice, abi.encodeCall(MetaVaultCore.withdrawTo, (alice, 1 ether)));
        assertFalse(ok);
        assertEq(out, abi.encodeWithSelector(IBreachZeroGuard.SameBlockRoundTrip.selector, alice));

        // The whale, through the same forwarder, is not affected.
        (ok,) = _asForwarder(address(meta), whale, abi.encodeCall(MetaVaultCore.withdrawTo, (whale, 1 ether)));
        assertTrue(ok);
        (, IBreachZeroGuard.CapUsage memory perBlock,) = meta.capUsage();
        assertEq(perBlock.used, 1 ether, "the whale's old money is counted");

        // Next block alice takes 4 ETH of her fresh deposit back: not counted against any cap.
        _nextBlock();
        (ok,) = _asForwarder(address(meta), alice, abi.encodeCall(MetaVaultCore.withdrawTo, (alice, 4 ether)));
        assertTrue(ok);
        (, perBlock,) = meta.capUsage();
        assertEq(perBlock.used, 0);
    }

    /// @notice `cancelOwnHold` asks for the hold's own account, as the host sees it.
    function test_H1_CancelOwnHold_IsForTheMember_AlsoThroughTheForwarder() public {
        assertTrue(_relay(aliceKey, address(meta), abi.encodeCall(MetaVaultCore.requestWithdraw, (10 ether)), 0));
        assertEq(meta.getHold(1).account, alice);

        // Another member, forwarded: not the account.
        (bool ok, bytes memory out) =
            _asForwarder(address(meta), attacker, abi.encodeCall(IBreachZeroGuard.cancelOwnHold, (1)));
        assertFalse(ok);
        assertEq(out, abi.encodeWithSelector(IBreachZeroGuard.NotHoldAccount.selector));

        // Nor by writing alice's address behind the bytes of an attestedCall.
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(meta), attacker, abi.encodeCall(MetaVaultCore.deposit, ()), 0);
        bytes memory inner = abi.encodePacked(abi.encodeCall(IBreachZeroGuard.cancelOwnHold, (1)), alice);
        assertFalse(
            _relay(attackerKey, address(meta), abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, inner)), 0)
        );
        assertEq(uint8(meta.getHold(1).status), uint8(IBreachZeroGuard.HoldStatus.Pending));

        assertTrue(_relay(aliceKey, address(meta), abi.encodeCall(IBreachZeroGuard.cancelOwnHold, (1)), 0));
        assertEq(uint8(meta.getHold(1).status), uint8(IBreachZeroGuard.HoldStatus.Cancelled));
        assertEq(meta.balanceOf(alice), 30 ether);
    }

    // ------------------------------------------------------------------ the host that forgets the hooks

    /// @notice DOCUMENTED HAZARD. The guard can only pass a forwarder's suffix on if the host
    ///         tells it there is one. On a host that inherits ERC2771Context and leaves the
    ///         guard's hooks alone, the reviewer's attack works exactly as it did: six
    ///         withdrawals from two members, one attestation that is never even used up. The
    ///         notes of `BreachZeroGuard` and of `attestedCall` say so.
    function test_H1_Documented_AHostThatForgetsTheHooks_IsStillExposed() public {
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(naive), attacker, abi.encodeCall(MetaVaultCore.deposit, ()), 0);

        uint256 before = attacker.balance;
        address[2] memory victims = [whale, alice];
        for (uint256 i = 0; i < 6; ++i) {
            bytes memory inner = _spoofed(victims[i % 2], 4.99 ether);
            assertTrue(
                _relay(attackerKey, address(naive), abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signature, inner)), 0)
            );
        }
        assertEq(attacker.balance - before, 6 * 4.99 ether);
        assertEq(naive.balanceOf(whale), 100 ether - 3 * 4.99 ether);
        assertEq(naive.balanceOf(alice), 30 ether - 3 * 4.99 ether);
        assertFalse(naive.nonceUsed(att.nonce));
    }
}

/// @dev Stands in for a relayer that stages an attestation and then forwards a call, in one
///      transaction. Etched over the trusted forwarder's address in the test above.
contract StageThenForward {
    function run(
        address target,
        IBreachZeroGuard.Attestation calldata att,
        bytes calldata signatures,
        bytes calldata forwarded
    ) external {
        IBreachZeroGuard(target).stageAttestation(att, signatures);
        (bool ok, bytes memory out) = target.call(forwarded);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(out, 0x20), mload(out))
            }
        }
    }
}
