// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IBreachZeroGuard} from "../../../src/firewall/IBreachZeroGuard.sol";
import {VaultCore} from "../../../src/firewall/demo/VaultCore.sol";
import {FirewallFixture} from "../utils/FirewallFixture.sol";
import {BatchCall, BatchExecutor, MiniEntryPoint, MiniSmartAccount, OriginProbe} from "./utils/Accounts.sol";

/// @notice An attestation binds the ACCOUNT, the `msg.sender` of the guarded call, and never
///         `tx.origin`. Shown with the two kinds of account for which the two differ on every
///         transaction: an EOA that delegated to code with EIP-7702 and is driven by a sponsor,
///         and an ERC-4337 style smart account driven by a bundler.
/// @dev In both cases the party that starts the transaction (and pays for it) is a stranger to
///      the vault. An attestation issued for that party is useless; one issued for the account
///      works whoever submits the transaction.
contract AccountBindingTest is FirewallFixture {
    uint256 internal constant AMOUNT = 6 ether;
    /// @dev The code an EIP-7702 delegated account reports: 0xef0100 followed by the delegate.
    bytes3 internal constant DELEGATION_PREFIX = 0xef0100;

    uint256 internal aliceKey;
    address internal sponsor;
    BatchExecutor internal executor;
    OriginProbe internal probe;

    function setUp() public override {
        super.setUp();
        aliceKey = vm.deriveKey(DEV_MNEMONIC, 4);
        assertEq(vm.addr(aliceKey), alice);
        sponsor = routerOperator;
        executor = new BatchExecutor();
        probe = new OriginProbe();
    }

    /// @dev What the account does in one transaction: show who it is, stage the attestation,
    ///      withdraw.
    function _batch(IBreachZeroGuard.Attestation memory att, bytes memory signature)
        internal
        view
        returns (BatchCall[] memory calls)
    {
        calls = new BatchCall[](3);
        calls[0] = BatchCall(address(probe), 0, abi.encodeCall(OriginProbe.ping, ()));
        calls[1] = BatchCall(address(vault), 0, abi.encodeCall(IBreachZeroGuard.stageAttestation, (att, signature)));
        calls[2] = BatchCall(address(vault), 0, _withdrawData(AMOUNT));
    }

    function _signedBy(uint256 key, address account, uint256 nonce, BatchCall[] memory calls)
        internal
        view
        returns (bytes memory)
    {
        return _sign(key, keccak256(abi.encode(block.chainid, account, nonce, calls)));
    }

    // ------------------------------------------------------------------ (a) EIP-7702 delegated EOA

    function test_Eip7702_SponsoredBatch_AttestationNamesTheDelegatedEoa() public {
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), alice, _withdrawData(AMOUNT), 0);
        assertEq(att.account, alice);
        BatchCall[] memory calls = _batch(att, signature);
        bytes memory batchSignature = _signedBy(aliceKey, alice, 0, calls);
        uint256 aliceBefore = alice.balance;
        uint256 sponsorBefore = sponsor.balance;
        assertEq(alice.code.length, 0, "alice is a plain EOA");

        // One transaction, sent by the sponsor. It carries alice's EIP-7702 authorisation and
        // calls alice, who now runs the batch executor's code.
        vm.signAndAttachDelegation(address(executor), aliceKey);
        vm.expectEmit(address(probe));
        emit OriginProbe.Seen(alice, sponsor);
        vm.prank(sponsor, sponsor);
        BatchExecutor(payable(alice)).execute(calls, batchSignature);

        assertEq(alice.code, abi.encodePacked(DELEGATION_PREFIX, address(executor)), "alice delegates to the executor");
        assertEq(alice.balance - aliceBefore, AMOUNT - _fee(AMOUNT), "the withdrawal was paid to alice");
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT - AMOUNT);
        assertEq(sponsor.balance, sponsorBefore, "the sponsor received nothing");
        assertTrue(vault.nonceUsed(att.nonce));
    }

    function test_Eip7702_AttestationForTxOrigin_Fails() public {
        // The screener bound the attestation to whoever submits the transaction.
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), sponsor, _withdrawData(AMOUNT), 0);
        BatchCall[] memory calls = _batch(att, signature);
        bytes memory batchSignature = _signedBy(aliceKey, alice, 0, calls);

        vm.signAndAttachDelegation(address(executor), aliceKey);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, alice, VaultCore.withdraw.selector)
        );
        vm.prank(sponsor, sponsor);
        BatchExecutor(payable(alice)).execute(calls, batchSignature);

        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT);
        assertFalse(vault.nonceUsed(att.nonce), "it was staged for the sponsor and never consumed");
    }

    function test_Eip7702_AttestationForTheDelegateContract_Fails() public {
        // Nor is the account the contract whose code the EOA runs.
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), address(executor), _withdrawData(AMOUNT), 0);
        BatchCall[] memory calls = _batch(att, signature);
        bytes memory batchSignature = _signedBy(aliceKey, alice, 0, calls);

        vm.signAndAttachDelegation(address(executor), aliceKey);
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, alice, VaultCore.withdraw.selector)
        );
        vm.prank(sponsor, sponsor);
        BatchExecutor(payable(alice)).execute(calls, batchSignature);
    }

    function test_Eip7702_TheSponsorCannotMakeTheEoaDoSomethingItDidNotSign() public {
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), alice, _withdrawData(AMOUNT), 0);
        BatchCall[] memory calls = _batch(att, signature);
        // Signed by the sponsor's own key instead of alice's.
        bytes memory forged = _signedBy(vm.deriveKey(DEV_MNEMONIC, 8), alice, 0, calls);

        vm.signAndAttachDelegation(address(executor), aliceKey);
        vm.expectRevert(BatchExecutor.NotAuthorized.selector);
        vm.prank(sponsor, sponsor);
        BatchExecutor(payable(alice)).execute(calls, forged);
    }

    // ------------------------------------------------------------------ (b) ERC-4337 style smart account

    function _smartAccount() internal returns (MiniEntryPoint entryPoint, MiniSmartAccount account) {
        entryPoint = new MiniEntryPoint();
        account = new MiniSmartAccount(alice, address(entryPoint));
        // The account is the vault member: alice moves 20 ETH into it and it deposits them.
        vm.deal(address(account), 20 ether);
        BatchCall[] memory calls = new BatchCall[](1);
        calls[0] = BatchCall(address(vault), 20 ether, abi.encodeCall(VaultCore.deposit, ()));
        vm.prank(sponsor, sponsor);
        entryPoint.handleOperation(account, calls, _signedBy(aliceKey, address(account), 0, calls));
        assertEq(vault.balanceOf(address(account)), 20 ether);
        _nextBlock();
    }

    function test_SmartAccount_BundledBatch_AttestationNamesTheAccount() public {
        (MiniEntryPoint entryPoint, MiniSmartAccount account) = _smartAccount();
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), address(account), _withdrawData(AMOUNT), 0);
        BatchCall[] memory calls = _batch(att, signature);
        uint256 sponsorBefore = sponsor.balance;

        // The bundler submits; the entry point calls the account; the account calls the vault.
        vm.expectEmit(address(probe));
        emit OriginProbe.Seen(address(account), sponsor);
        vm.prank(sponsor, sponsor);
        entryPoint.handleOperation(account, calls, _signedBy(aliceKey, address(account), 1, calls));

        assertEq(address(account).balance, AMOUNT - _fee(AMOUNT), "paid to the account");
        assertEq(vault.balanceOf(address(account)), 20 ether - AMOUNT);
        assertEq(sponsor.balance, sponsorBefore);
        assertTrue(vault.nonceUsed(att.nonce));
    }

    function test_SmartAccount_AttestationForTxOrigin_Fails() public {
        (MiniEntryPoint entryPoint, MiniSmartAccount account) = _smartAccount();
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), sponsor, _withdrawData(AMOUNT), 0);
        BatchCall[] memory calls = _batch(att, signature);

        vm.expectRevert(
            abi.encodeWithSelector(
                IBreachZeroGuard.AttestationRequired.selector, address(account), VaultCore.withdraw.selector
            )
        );
        vm.prank(sponsor, sponsor);
        entryPoint.handleOperation(account, calls, _signedBy(aliceKey, address(account), 1, calls));
        assertEq(vault.balanceOf(address(account)), 20 ether);
    }

    function test_SmartAccount_AttestationForTheOwnerOrTheEntryPoint_Fails() public {
        (MiniEntryPoint entryPoint, MiniSmartAccount account) = _smartAccount();
        address[2] memory wrong = [alice, address(entryPoint)];
        for (uint256 i = 0; i < wrong.length; ++i) {
            (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
                _attest(address(vault), wrong[i], _withdrawData(AMOUNT), 0);
            BatchCall[] memory calls = _batch(att, signature);
            vm.expectRevert(
                abi.encodeWithSelector(
                    IBreachZeroGuard.AttestationRequired.selector, address(account), VaultCore.withdraw.selector
                )
            );
            vm.prank(sponsor, sponsor);
            entryPoint.handleOperation(account, calls, _signedBy(aliceKey, address(account), 1, calls));
        }
    }

    /// @dev The same attestation, submitted by a different bundler: who starts the transaction
    ///      does not matter.
    function test_SmartAccount_AnyBundlerCanSubmit() public {
        (MiniEntryPoint entryPoint, MiniSmartAccount account) = _smartAccount();
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) =
            _attest(address(vault), address(account), _withdrawData(AMOUNT), 0);
        BatchCall[] memory calls = _batch(att, signature);

        vm.expectEmit(address(probe));
        emit OriginProbe.Seen(address(account), stranger);
        vm.prank(stranger, stranger);
        entryPoint.handleOperation(account, calls, _signedBy(aliceKey, address(account), 1, calls));
        assertEq(vault.balanceOf(address(account)), 20 ether - AMOUNT);
    }
}
