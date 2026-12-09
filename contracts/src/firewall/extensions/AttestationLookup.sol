// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";

import {IBreachZeroGuard} from "../IBreachZeroGuard.sol";

/// @title IAttestationGateway
/// @notice The question a BreachZero attestation gateway answers. Nothing implements this
///         on-chain: it only fixes the ABI encoding of the `callData` a client sends to the
///         gateway (an ABI-encoded call of `attest`) and of the `response` the gateway returns
///         (the ABI encoding of the two return values, `abi.encode(attestation, signatures)`).
interface IAttestationGateway {
    /// @param chainId The chain the guard lives on.
    /// @param guard The protected contract.
    /// @param account The account the guarded call is made by: its `msg.sender`, or on a host
    ///        that takes meta-transactions the sender the host derives (never `tx.origin`).
    /// @param data The calldata of the guarded call, without a trusted forwarder's suffix.
    /// @param value The `msg.value` of the guarded call.
    /// @return attestation For exactly this call.
    /// @return signatures 65-byte (r, s, v) signatures of the guard's attesters over
    ///         `guard.attestationDigest(attestation)`, ordered by signer address ascending.
    function attest(uint256 chainId, address guard, address account, bytes calldata data, uint256 value)
        external
        view
        returns (IBreachZeroGuard.Attestation memory attestation, bytes memory signatures);
}

/// @title AttestationLookup
/// @notice EIP-3668 (CCIP Read) plumbing for the BreachZero contract firewall. A front end that
///         wants to make a guarded call asks this contract with one `eth_call`; a client that
///         implements EIP-3668 (ethers, viem) then fetches the attestation from the gateway
///         and gets back calldata that is ready to send to the guard.
///
///           1. eth_call  lookup(guard, account, data, value)
///                        reverts with OffchainLookup(this, urls, callData, callback, extraData)
///           2. HTTP      the client sends `callData` to one of `urls`; the gateway screens the
///                        call and answers with `abi.encode(attestation, signatures)`
///           3. eth_call  lookupCallback(response, extraData)
///                        checks the answer and returns the calldata of
///                        `guard.attestedCall(attestation, signatures, data)`
///           4. the account sends that calldata to the guard, with `value`.
///
/// @dev This contract is a convenience and holds no authority. The guard verifies every
///      attestation again when it is staged, so nothing here can make the guard accept a call:
///      a wrong answer from the gateway, from this contract's owner or from the client only
///      produces calldata the guard rejects. What the checks in the callback buy is an early,
///      named error instead of a failed transaction.
///
///      The owner chooses the gateway URLs. A client following EIP-3668 will send HTTP requests
///      there, so the owner decides who learns which account asked for which call (the EIP's
///      own note on fingerprinting applies). The owner cannot forge an attestation.
///
///      Followed from the text of EIP-3668 (status Final): the error and its field order, the
///      `(bytes response, bytes extraData)` callback with the return type of the function that
///      reverted, `sender == address(this)`, and the rule that an `OffchainLookup` raised by a
///      contract this one calls must not be passed on (the guard is called inside a try/catch
///      and any failure there becomes `GuardCallFailed`).
contract AttestationLookup is Ownable2Step {
    /// @notice EIP-3668. `callData` is an ABI-encoded call of `IAttestationGateway.attest`;
    ///         `extraData` is `abi.encode(guard, account, data, value)`, the request itself.
    error OffchainLookup(address sender, string[] urls, bytes callData, bytes4 callbackFunction, bytes extraData);

    /// @notice The gateway's answer is not `abi.encode(Attestation, bytes)`.
    error ResponseMalformed();
    /// @notice `extraData` is not what `lookup` produced.
    error ExtraDataMalformed();
    /// @notice The attestation is for another call than the one that was asked about. `field` is
    ///         "target", "account", "selector", "callDataHash" or "value".
    error AttestationMismatch(bytes32 field);
    /// @notice The guard did not answer, or answered with an error of its own.
    error GuardCallFailed();
    error UrlsInvalid();

    event GatewayUrlsChanged(string[] urls);

    uint256 private constant _MAX_URLS = 8;
    uint256 private constant _SIGNATURE_LENGTH = 65;
    /// @dev Half of the secp256k1 group order; the guard rejects signatures with a larger `s`.
    uint256 private constant _SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    string[] private _urls;

    /// @param owner_ Who may change the gateway URLs.
    /// @param urls_ EIP-3668 URL templates, most important first. A template that contains
    ///        `{data}` is fetched with GET, any other with POST; `{sender}` is this contract.
    constructor(address owner_, string[] memory urls_) Ownable(owner_) {
        _setUrls(urls_);
    }

    /// @notice Replaces the gateway URL templates. An empty list is allowed by EIP-3668: the
    ///         client then has to bring its own URL.
    function setGatewayUrls(string[] calldata urls_) external onlyOwner {
        _setUrls(urls_);
    }

    function gatewayUrls() external view returns (string[] memory) {
        return _urls;
    }

    /// @notice Step 1. Always reverts with `OffchainLookup`. A client that implements EIP-3668
    ///         ends up with the return value of `lookupCallback`: the calldata to send to
    ///         `guard` from `account` with `value`.
    /// @param guard The protected contract.
    /// @param account The account the guarded call will be made by (see `IAttestationGateway`).
    /// @param data The calldata of the guarded call.
    /// @param value The `msg.value` of the guarded call.
    function lookup(address guard, address account, bytes calldata data, uint256 value)
        external
        view
        returns (bytes memory)
    {
        revert OffchainLookup(
            address(this),
            _urls,
            abi.encodeCall(IAttestationGateway.attest, (block.chainid, guard, account, data, value)),
            this.lookupCallback.selector,
            abi.encode(guard, account, data, value)
        );
    }

    /// @notice Step 3. Checks the gateway's answer against the request in `extraData` and
    ///         against the guard as it is now, and returns the calldata of
    ///         `guard.attestedCall(attestation, signatures, data)`.
    /// @dev What is checked: the attestation names this guard, account, selector, calldata and
    ///      value; its deadline and last block have not passed; its nonce is unused; and the
    ///      signatures are a quorum of the guard's current attester set by the guard's own
    ///      rules (65 bytes each, canonical, signers strictly ascending, all of them members).
    ///      `extraData` comes from the client, so it is not trusted either: a changed request
    ///      no longer matches the attestation, or is simply a different request.
    function lookupCallback(bytes calldata response, bytes calldata extraData) external view returns (bytes memory) {
        address guard;
        address account;
        bytes memory data;
        uint256 value;
        try this.decodeRequest(extraData) returns (
            address guard_, address account_, bytes memory data_, uint256 value_
        ) {
            (guard, account, data, value) = (guard_, account_, data_, value_);
        } catch {
            revert ExtraDataMalformed();
        }
        IBreachZeroGuard.Attestation memory att;
        bytes memory signatures;
        try this.decodeResponse(response) returns (IBreachZeroGuard.Attestation memory att_, bytes memory signatures_) {
            (att, signatures) = (att_, signatures_);
        } catch {
            revert ResponseMalformed();
        }

        if (att.target != guard) revert AttestationMismatch("target");
        if (att.account != account) revert AttestationMismatch("account");
        if (att.selector != bytes4(data)) revert AttestationMismatch("selector");
        if (att.callDataHash != keccak256(data)) revert AttestationMismatch("callDataHash");
        if (att.value != value) revert AttestationMismatch("value");
        if (block.timestamp > att.deadline || block.number > att.maxBlock) {
            revert IBreachZeroGuard.AttestationExpired();
        }

        // EIP-3668: an error raised inside a nested call, an `OffchainLookup` included, must not
        // reach the client as if this contract had raised it. (A revert in the block after
        // `returns` is not caught by the `catch`: those are this contract's own findings.)
        try this.readGuard(guard, att) returns (bool used, bytes32 digest, address[] memory attesters, uint256 quorum) {
            if (used) revert IBreachZeroGuard.AttestationReplayed(att.nonce);
            _verifyQuorum(digest, signatures, attesters, quorum);
        } catch {
            revert GuardCallFailed();
        }
        return abi.encodeCall(IBreachZeroGuard.attestedCall, (att, signatures, data));
    }

    // ------------------------------------------------------------------ helpers, callable by anyone

    /// @notice Decodes what `lookup` put into `extraData`.
    function decodeRequest(bytes calldata extraData)
        external
        pure
        returns (address guard, address account, bytes memory data, uint256 value)
    {
        return abi.decode(extraData, (address, address, bytes, uint256));
    }

    /// @notice Decodes a gateway response.
    function decodeResponse(bytes calldata response)
        external
        pure
        returns (IBreachZeroGuard.Attestation memory attestation, bytes memory signatures)
    {
        return abi.decode(response, (IBreachZeroGuard.Attestation, bytes));
    }

    /// @notice What the callback reads from the guard, in one call.
    function readGuard(address guard, IBreachZeroGuard.Attestation calldata att)
        external
        view
        returns (bool nonceUsed, bytes32 digest, address[] memory attesters, uint256 quorum)
    {
        IBreachZeroGuard guard_ = IBreachZeroGuard(guard);
        nonceUsed = guard_.nonceUsed(att.nonce);
        digest = guard_.attestationDigest(att);
        IBreachZeroGuard.GuardRoles memory roles = guard_.guardRoles();
        attesters = roles.attesters;
        quorum = roles.attesterQuorum;
    }

    // ------------------------------------------------------------------ plumbing

    function _setUrls(string[] memory urls_) private {
        uint256 count = urls_.length;
        if (count > _MAX_URLS) revert UrlsInvalid();
        delete _urls;
        for (uint256 i = 0; i < count; ++i) {
            if (bytes(urls_[i]).length == 0) revert UrlsInvalid();
            _urls.push(urls_[i]);
        }
        emit GatewayUrlsChanged(urls_);
    }

    /// @dev The guard's own rule (`BreachZeroGuard._verifySignatures`), repeated on a copy of the
    ///      attester set.
    function _verifyQuorum(bytes32 digest, bytes memory signatures, address[] memory attesters, uint256 quorum)
        private
        pure
    {
        uint256 count = signatures.length / _SIGNATURE_LENGTH;
        if (count == 0 || count * _SIGNATURE_LENGTH != signatures.length || quorum == 0 || count < quorum) {
            revert IBreachZeroGuard.AttestationBadSignature();
        }
        address last;
        for (uint256 i = 0; i < count; ++i) {
            address signer = _recover(digest, signatures, i);
            // Strictly ascending: no duplicate, and a failed recovery (the zero address) fails.
            if (signer <= last || !_isMember(attesters, signer)) revert IBreachZeroGuard.AttestationBadSignature();
            last = signer;
        }
    }

    function _isMember(address[] memory attesters, address signer) private pure returns (bool) {
        for (uint256 i = 0; i < attesters.length; ++i) {
            if (attesters[i] == signer) return true;
        }
        return false;
    }

    /// @dev Returns the zero address for anything that is not a canonical signature.
    function _recover(bytes32 digest, bytes memory signatures, uint256 index) private pure returns (address) {
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            let at := add(add(signatures, 0x20), mul(index, _SIGNATURE_LENGTH))
            r := mload(at)
            s := mload(add(at, 0x20))
            v := byte(0, mload(add(at, 0x40)))
        }
        if (uint256(s) > _SECP256K1_HALF_N) return address(0);
        if (v != 27 && v != 28) return address(0);
        return ecrecover(digest, v, r, s);
    }
}
