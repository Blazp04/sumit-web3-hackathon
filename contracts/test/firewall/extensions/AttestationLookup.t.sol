// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

import {IBreachZeroGuard} from "../../../src/firewall/IBreachZeroGuard.sol";
import {VaultCore} from "../../../src/firewall/demo/VaultCore.sol";
import {AttestationLookup, IAttestationGateway} from "../../../src/firewall/extensions/AttestationLookup.sol";
import {FirewallFixture} from "../utils/FirewallFixture.sol";

/// @notice Test helper: something that is not a guard and answers the callback's questions with
///         an `OffchainLookup` of its own, naming the lookup contract as sender.
contract BaitGuard {
    error OffchainLookup(address sender, string[] urls, bytes callData, bytes4 callbackFunction, bytes extraData);

    address internal immutable VICTIM;

    constructor(address victim) {
        VICTIM = victim;
    }

    function nonceUsed(uint256) external view returns (bool) {
        string[] memory urls = new string[](1);
        urls[0] = "https://attacker.example/{sender}/{data}";
        revert OffchainLookup(VICTIM, urls, "", bytes4(0), "");
    }
}

/// @notice EIP-3668 plumbing: one `eth_call` that ends in ready-to-send calldata for
///         `attestedCall`, with the gateway's answer checked on the way.
/// @dev The test plays the EIP-3668 client by hand: it decodes the revert data, answers as the
///      gateway would, and calls the callback named in the error with the `extraData` from it.
contract AttestationLookupTest is FirewallFixture {
    /// @dev Spelled out from the EIP, not taken from the contract under test.
    bytes4 internal constant OFFCHAIN_LOOKUP = bytes4(keccak256("OffchainLookup(address,string[],bytes,bytes4,bytes)"));
    bytes4 internal constant CALLBACK = bytes4(keccak256("lookupCallback(bytes,bytes)"));
    bytes4 internal constant GATEWAY_ATTEST = bytes4(keccak256("attest(uint256,address,address,bytes,uint256)"));
    string internal constant URL_GET = "https://gateway.breachzero.example/attest/{sender}/{data}.json";
    string internal constant URL_POST = "https://gateway.breachzero.example/attest";
    uint256 internal constant AMOUNT = 6 ether;

    struct Lookup {
        address sender;
        string[] urls;
        bytes callData;
        bytes4 callbackFunction;
        bytes extraData;
    }

    AttestationLookup internal helper;

    function setUp() public override {
        super.setUp();
        string[] memory urls = new string[](2);
        urls[0] = URL_GET;
        urls[1] = URL_POST;
        helper = new AttestationLookup(governance, urls);
    }

    // ------------------------------------------------------------------ the client, by hand

    function _withoutSelector(bytes memory data) private pure returns (bytes memory payload) {
        payload = new bytes(data.length - 4);
        for (uint256 i = 0; i < payload.length; ++i) {
            payload[i] = data[i + 4];
        }
    }

    /// @dev Step 1 of the client protocol: call, and decode the `OffchainLookup` revert.
    function _lookup(address guard, address account, bytes memory data, uint256 value)
        private
        view
        returns (Lookup memory found)
    {
        (bool ok, bytes memory revertData) =
            address(helper).staticcall(abi.encodeCall(AttestationLookup.lookup, (guard, account, data, value)));
        assertFalse(ok, "lookup always reverts");
        assertEq(bytes4(revertData), OFFCHAIN_LOOKUP, "with the EIP-3668 error");
        (found.sender, found.urls, found.callData, found.callbackFunction, found.extraData) =
            abi.decode(_withoutSelector(revertData), (address, string[], bytes, bytes4, bytes));
    }

    /// @dev Step 2: the gateway. It reads the request from `callData` and answers with an
    ///      attestation for exactly that request, signed with `key`.
    function _gateway(bytes memory callData, uint256 key)
        private
        returns (IBreachZeroGuard.Attestation memory att, bytes memory response)
    {
        assertEq(bytes4(callData), GATEWAY_ATTEST);
        (uint256 chainId, address guard, address account, bytes memory data, uint256 value) =
            abi.decode(_withoutSelector(callData), (uint256, address, address, bytes, uint256));
        assertEq(chainId, block.chainid);
        att = _attestation(guard, account, data, value);
        response = abi.encode(att, _sign(key, _digest(att)));
    }

    /// @dev Step 3: the callback named in the error, with the `extraData` from the error.
    function _callback(Lookup memory found, bytes memory response) private view returns (bytes memory output) {
        (bool ok, bytes memory result) =
            found.sender.staticcall(abi.encodeWithSelector(found.callbackFunction, response, found.extraData));
        assertTrue(ok, "the callback accepted the response");
        output = abi.decode(result, (bytes));
    }

    function _aliceWithdraws() private view returns (Lookup memory) {
        return _lookup(address(vault), alice, _withdrawData(AMOUNT), 0);
    }

    function _expectMismatch(bytes32 field) private {
        vm.expectRevert(abi.encodeWithSelector(AttestationLookup.AttestationMismatch.selector, field));
    }

    // ------------------------------------------------------------------ step 1: the revert

    function test_Lookup_RevertDataIsTheEip3668Error() public view {
        bytes memory data = _withdrawData(AMOUNT);
        Lookup memory found = _lookup(address(vault), alice, data, 7);

        assertEq(OFFCHAIN_LOOKUP, bytes4(0x556f1830));
        assertEq(found.sender, address(helper), "sender is the contract that was called");
        assertEq(found.urls.length, 2);
        assertEq(found.urls[0], URL_GET);
        assertEq(found.urls[1], URL_POST);
        assertEq(
            found.callData,
            abi.encodeWithSelector(GATEWAY_ATTEST, block.chainid, address(vault), alice, data, uint256(7)),
            "callData is the question for the gateway"
        );
        assertEq(
            found.callData, abi.encodeCall(IAttestationGateway.attest, (block.chainid, address(vault), alice, data, 7))
        );
        assertEq(found.callbackFunction, CALLBACK);
        assertEq(found.callbackFunction, AttestationLookup.lookupCallback.selector);
        assertEq(found.extraData, abi.encode(address(vault), alice, data, uint256(7)), "extraData is the request");
    }

    function test_Lookup_TheErrorIsDeclaredExactlyAsInTheEip() public pure {
        assertEq(AttestationLookup.OffchainLookup.selector, OFFCHAIN_LOOKUP);
    }

    // ------------------------------------------------------------------ the whole round trip

    function test_Callback_AcceptsACorrectResponse_AndItsOutputExecutes() public {
        Lookup memory found = _aliceWithdraws();
        (IBreachZeroGuard.Attestation memory att, bytes memory response) = _gateway(found.callData, attesterKey);
        bytes memory output = _callback(found, response);

        assertEq(
            output,
            abi.encodeCall(
                IBreachZeroGuard.attestedCall, (att, _sign(attesterKey, _digest(att)), _withdrawData(AMOUNT))
            ),
            "the calldata of attestedCall"
        );

        // Without it the withdrawal needs an attestation.
        vm.expectRevert(
            abi.encodeWithSelector(IBreachZeroGuard.AttestationRequired.selector, alice, vault.withdraw.selector)
        );
        vm.prank(alice);
        vault.withdraw(AMOUNT);

        // Step 4: the account sends the calldata to the guard.
        uint256 before_ = alice.balance;
        vm.prank(alice);
        (bool ok,) = address(vault).call(output);
        assertTrue(ok);
        assertEq(alice.balance - before_, AMOUNT - _fee(AMOUNT));
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT - AMOUNT);

        // The same answer is of no use a second time.
        vm.expectRevert(abi.encodeWithSelector(IBreachZeroGuard.AttestationReplayed.selector, att.nonce));
        helper.lookupCallback(response, found.extraData);
    }

    function test_Callback_OutputOnlyWorksForTheAccount() public {
        Lookup memory found = _aliceWithdraws();
        (, bytes memory response) = _gateway(found.callData, attesterKey);
        bytes memory output = _callback(found, response);

        // Whoever else sends it stages alice's attestation and then makes its own call, which
        // has no attestation and, here, no deposit either.
        vm.prank(stranger);
        (bool ok, bytes memory reason) = address(vault).call(output);
        assertFalse(ok);
        assertEq(bytes4(reason), VaultCore.InsufficientBalance.selector);
    }

    function test_Callback_WithAValue() public {
        bytes memory data = abi.encodeCall(vault.deposit, ());
        Lookup memory found = _lookup(address(vault), alice, data, 1 ether);
        (, bytes memory response) = _gateway(found.callData, attesterKey);
        bytes memory output = _callback(found, response);

        vm.prank(alice);
        (bool ok,) = address(vault).call{value: 1 ether}(output);
        assertTrue(ok);
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT + 1 ether);
    }

    // ------------------------------------------------------------------ answers that are refused

    function test_Callback_RejectsAnAttestationSignedByTheWrongKey() public {
        Lookup memory found = _aliceWithdraws();
        (, bytes memory response) = _gateway(found.callData, spareKey);
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        helper.lookupCallback(response, found.extraData);
    }

    function test_Callback_RejectsAnAttestationForAnotherAccount() public {
        Lookup memory found = _aliceWithdraws();
        // A correctly signed attestation, for bob's call.
        (, bytes memory response) =
            _gateway(_lookup(address(vault), bob, _withdrawData(AMOUNT), 0).callData, attesterKey);
        _expectMismatch("account");
        helper.lookupCallback(response, found.extraData);
    }

    function test_Callback_RejectsAnAttestationForAnotherAmount() public {
        Lookup memory found = _aliceWithdraws();
        (, bytes memory response) =
            _gateway(_lookup(address(vault), alice, _withdrawData(AMOUNT + 1), 0).callData, attesterKey);
        _expectMismatch("callDataHash");
        helper.lookupCallback(response, found.extraData);
    }

    function test_Callback_RejectsAnAttestationForAnotherValueSelectorOrGuard() public {
        Lookup memory found = _aliceWithdraws();
        bytes memory data = _withdrawData(AMOUNT);

        (, bytes memory response) = _gateway(_lookup(address(vault), alice, data, 1).callData, attesterKey);
        _expectMismatch("value");
        helper.lookupCallback(response, found.extraData);

        (, response) = _gateway(
            _lookup(address(vault), alice, abi.encodeCall(vault.claimLoyaltyRebate, ()), 0).callData, attesterKey
        );
        _expectMismatch("selector");
        helper.lookupCallback(response, found.extraData);

        (, response) = _gateway(_lookup(address(open), alice, data, 0).callData, attesterKey);
        _expectMismatch("target");
        helper.lookupCallback(response, found.extraData);
    }

    function test_Callback_RejectsAnExpiredAttestation() public {
        Lookup memory found = _aliceWithdraws();
        (IBreachZeroGuard.Attestation memory att, bytes memory response) = _gateway(found.callData, attesterKey);

        vm.warp(att.deadline);
        _callback(found, response);
        vm.warp(uint256(att.deadline) + 1);
        vm.expectRevert(IBreachZeroGuard.AttestationExpired.selector);
        helper.lookupCallback(response, found.extraData);
    }

    function test_Callback_RejectsAnAttestationPastItsLastBlock() public {
        Lookup memory found = _aliceWithdraws();
        (IBreachZeroGuard.Attestation memory att, bytes memory response) = _gateway(found.callData, attesterKey);

        vm.roll(att.maxBlock);
        _callback(found, response);
        vm.roll(uint256(att.maxBlock) + 1);
        vm.expectRevert(IBreachZeroGuard.AttestationExpired.selector);
        helper.lookupCallback(response, found.extraData);
    }

    function test_Callback_RejectsTamperedExtraData() public {
        Lookup memory found = _aliceWithdraws();
        (, bytes memory response) = _gateway(found.callData, attesterKey);
        bytes memory data = _withdrawData(AMOUNT);

        // The client swaps in another account, a larger withdrawal, a value, another guard.
        _expectMismatch("account");
        helper.lookupCallback(response, abi.encode(address(vault), bob, data, uint256(0)));
        _expectMismatch("callDataHash");
        helper.lookupCallback(response, abi.encode(address(vault), alice, _withdrawData(20 ether), uint256(0)));
        _expectMismatch("value");
        helper.lookupCallback(response, abi.encode(address(vault), alice, data, uint256(1)));
        _expectMismatch("target");
        helper.lookupCallback(response, abi.encode(address(open), alice, data, uint256(0)));

        vm.expectRevert(AttestationLookup.ExtraDataMalformed.selector);
        helper.lookupCallback(response, hex"c0ffee");
        vm.expectRevert(AttestationLookup.ExtraDataMalformed.selector);
        helper.lookupCallback(response, "");
        // One bit flipped inside the calldata.
        bytes memory flipped = bytes.concat(found.extraData);
        flipped[flipped.length - 40] ^= 0x01;
        vm.expectRevert();
        helper.lookupCallback(response, flipped);
    }

    function test_Callback_RejectsGarbageFromTheGateway() public {
        Lookup memory found = _aliceWithdraws();
        (IBreachZeroGuard.Attestation memory att, bytes memory response) = _gateway(found.callData, attesterKey);

        vm.expectRevert(AttestationLookup.ResponseMalformed.selector);
        helper.lookupCallback("", found.extraData);
        vm.expectRevert(AttestationLookup.ResponseMalformed.selector);
        helper.lookupCallback(hex"deadbeefdecafbad", found.extraData);
        vm.expectRevert(AttestationLookup.ResponseMalformed.selector);
        helper.lookupCallback(abi.encode(uint256(1), uint256(2)), found.extraData);

        // A well-formed attestation with signatures that are not signatures.
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        helper.lookupCallback(abi.encode(att, ""), found.extraData);
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        helper.lookupCallback(abi.encode(att, new bytes(64)), found.extraData);
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        helper.lookupCallback(abi.encode(att, new bytes(65)), found.extraData);

        // The right signature with one byte of the attestation changed afterwards.
        att.nonce += 1;
        (,, bytes memory signature) = _split(response);
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        helper.lookupCallback(abi.encode(att, signature), found.extraData);
    }

    function _split(bytes memory response)
        private
        pure
        returns (IBreachZeroGuard.Attestation memory att, bytes32 unused, bytes memory signature)
    {
        (att, signature) = abi.decode(response, (IBreachZeroGuard.Attestation, bytes));
        unused = bytes32(0);
    }

    function test_Callback_RejectsTheMalleableTwinOfASignature() public {
        Lookup memory found = _aliceWithdraws();
        (IBreachZeroGuard.Attestation memory att,) = _gateway(found.callData, attesterKey);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(attesterKey, _digest(att));
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes memory twin = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));

        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        helper.lookupCallback(abi.encode(att, twin), found.extraData);
        _callback(found, abi.encode(att, abi.encodePacked(r, s, v)));
    }

    // ------------------------------------------------------------------ quorum, read from the guard

    function test_Callback_FollowsTheGuardsCurrentAttesterSet() public {
        uint256[3] memory keys = [attesterKey, spareKey, guardianKey];
        // Order the three keys by address, as the guard wants its attester list.
        for (uint256 i = 0; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (vm.addr(keys[j]) < vm.addr(keys[i])) (keys[i], keys[j]) = (keys[j], keys[i]);
            }
        }
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        roles.attesters = new address[](3);
        for (uint256 i = 0; i < 3; ++i) {
            roles.attesters[i] = vm.addr(keys[i]);
        }
        roles.attesterQuorum = 2;

        Lookup memory found = _aliceWithdraws();
        (IBreachZeroGuard.Attestation memory att, bytes memory single) = _gateway(found.callData, keys[0]);
        // Before the change one signature of the old attester would do, if keys[0] is it.
        _reconfigure(vault, _config(), roles);
        att.deadline = uint64(vm.getBlockTimestamp() + 300);
        att.maxBlock = uint64(vm.getBlockNumber() + 20);
        bytes32 digest = _digest(att);
        bytes memory first = _sign(keys[0], digest);
        bytes memory second = _sign(keys[1], digest);
        bytes memory third = _sign(keys[2], digest);
        single = abi.encode(att, first);

        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        helper.lookupCallback(single, found.extraData);
        // Two signatures in descending order, and the same signature twice.
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        helper.lookupCallback(abi.encode(att, bytes.concat(second, first)), found.extraData);
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        helper.lookupCallback(abi.encode(att, bytes.concat(first, first)), found.extraData);
        // A member and a stranger.
        vm.expectRevert(IBreachZeroGuard.AttestationBadSignature.selector);
        helper.lookupCallback(
            abi.encode(att, _ordered(first, keys[0], _sign(verdictKey, digest), verdictKey)), found.extraData
        );

        bytes memory output = _callback(found, abi.encode(att, bytes.concat(first, third)));
        _callback(found, abi.encode(att, bytes.concat(first, second, third)));

        // What the callback accepted, the guard accepts.
        vm.prank(alice);
        (bool ok,) = address(vault).call(output);
        assertTrue(ok);
        assertEq(vault.balanceOf(alice), ALICE_DEPOSIT - AMOUNT);
    }

    function _ordered(bytes memory a, uint256 keyA, bytes memory b, uint256 keyB) private pure returns (bytes memory) {
        return vm.addr(keyA) < vm.addr(keyB) ? bytes.concat(a, b) : bytes.concat(b, a);
    }

    // ------------------------------------------------------------------ nested calls

    function test_Callback_DoesNotPassOnALookupRaisedByTheGuard() public {
        BaitGuard bait = new BaitGuard(address(helper));
        bytes memory data = _withdrawData(AMOUNT);
        Lookup memory found = _lookup(address(bait), alice, data, 0);
        IBreachZeroGuard.Attestation memory att = _attestation(address(bait), alice, data, 0);

        // The bait reverts with an OffchainLookup that names the helper as sender. Passed on, a
        // client would take it for a second lookup and fetch the attacker's URL.
        vm.expectRevert(AttestationLookup.GuardCallFailed.selector);
        helper.lookupCallback(abi.encode(att, new bytes(65)), found.extraData);
    }

    function test_Callback_ForSomethingThatIsNotAGuard() public {
        bytes memory data = _withdrawData(AMOUNT);
        address[2] memory notGuards = [stranger, address(open)];
        for (uint256 i = 0; i < notGuards.length; ++i) {
            Lookup memory found = _lookup(notGuards[i], alice, data, 0);
            IBreachZeroGuard.Attestation memory att = _attestation(notGuards[i], alice, data, 0);
            vm.expectRevert(AttestationLookup.GuardCallFailed.selector);
            helper.lookupCallback(abi.encode(att, _sign(attesterKey, _digest(att))), found.extraData);
        }
    }

    // ------------------------------------------------------------------ the gateway URLs

    function test_Urls_OnlyTheOwnerChangesThem() public {
        string[] memory next = new string[](1);
        next[0] = "https://other.example/{sender}/{data}";

        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, stranger));
        vm.prank(stranger);
        helper.setGatewayUrls(next);

        vm.expectEmit(address(helper));
        emit AttestationLookup.GatewayUrlsChanged(next);
        vm.prank(governance);
        helper.setGatewayUrls(next);
        assertEq(helper.gatewayUrls().length, 1);
        assertEq(_aliceWithdraws().urls[0], next[0]);

        // EIP-3668 allows an empty list: the client then supplies the URL.
        vm.prank(governance);
        helper.setGatewayUrls(new string[](0));
        assertEq(_aliceWithdraws().urls.length, 0);
    }

    function test_Urls_AreBoundedAndNotEmptyStrings() public {
        string[] memory tooMany = new string[](9);
        for (uint256 i = 0; i < tooMany.length; ++i) {
            tooMany[i] = URL_POST;
        }
        vm.expectRevert(AttestationLookup.UrlsInvalid.selector);
        vm.prank(governance);
        helper.setGatewayUrls(tooMany);

        string[] memory blank = new string[](1);
        vm.expectRevert(AttestationLookup.UrlsInvalid.selector);
        vm.prank(governance);
        helper.setGatewayUrls(blank);
        vm.expectRevert(AttestationLookup.UrlsInvalid.selector);
        new AttestationLookup(governance, blank);
    }

    function test_Ownership_IsTwoStep() public {
        vm.prank(governance);
        helper.transferOwnership(spare);
        assertEq(helper.owner(), governance);
        vm.prank(spare);
        helper.acceptOwnership();
        assertEq(helper.owner(), spare);
    }
}
