// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";

import {IBreachZeroGuard} from "../IBreachZeroGuard.sol";

/// @title AuditRegistry
/// @notice On-chain audit records in the shape of ERC-7512 ("Onchain Representation for
///         Audits"), each tied to the guard configuration it was written for. A record says:
///         this auditor reviewed this deployment, produced this guard spec, and the guard was
///         configured like this. The registry can then be asked whether the configuration that
///         is live on the contract right now is still the audited one.
///
/// What a record is NOT: a statement that the contract is free of defects. ERC-7512 says the
/// same of itself. A record states who reviewed what; `guardConfigMatches` states that the
/// limits and the roles have not been changed since. Neither covers the contract's code, an
/// upgrade of a proxy, or (for the proxy retrofit) its policy set and invariant module.
///
/// @dev ERC-7512 is a DRAFT (status Draft, created 2023-09-05). This contract was written
///      against the text of the draft in ethereum/ERCs as read on 2026-11-28.
///
///      Taken from the draft as it stands:
///        - the structs `Auditor`, `Contract` and `AuditSummary`, field for field and in order;
///        - `Contract.chainId` as the bytes32 form of the EIP-155 chain id;
///        - EIP-712 signing with the domain `EIP712Domain(string name,string version)` and the
///          values the draft gives, name "ERC-7652: Onchain Audit Representation" (the draft's
///          own text says 7652 there, not 7512; it is reproduced as written) and version "1.0";
///        - `SignatureType` and the `Signature` pair of a type and data. Its first field is
///          called `sigType` here because `type` is a reserved word in Solidity;
///        - `signedAt` next to the signature, outside the signed data.
///
///      BreachZero's extension, NOT part of the draft:
///        - the signed message is `GuardedAuditSummary(AuditSummary summary,bytes32
///          guardSpecHash,bytes32 guardConfigHash)`, the draft's summary wrapped with two
///          hashes. The nested `summary` hashes exactly as a plain ERC-7512 `AuditSummary`, but
///          a signature over a plain `AuditSummary` is not accepted: it would not cover the two
///          hashes;
///        - `guardSpecHash` is the keccak256 of the guard spec JSON the audit produced;
///        - `guardConfigHash` is `keccak256(abi.encode(guardConfig(), guardRoles()))` of the
///          audited contract, the very hash the guard's configuration timelock schedules and
///          applies under.
///
///      Where the draft leaves things open and this contract decides:
///        - only `SECP256K1` signatures are accepted, as 65 bytes `r || s || v` (the draft says
///          "the encoded representation of r, s, and v" without fixing a layout). `BLS` is
///          "TBD" in the draft; `ERC1271` and `SECP256R1` are not implemented;
///        - the auditor is identified by the recovered key, checked against a set of keys the
///          registry's owner manages (the draft leaves key management to integrators). The set
///          is flat: any key in it can sign a record for any deployment;
///        - trust is read at the moment of asking, not at the moment of registering. The
///          CURRENT record of a deployment is the newest one whose key is in the set today, so
///          removing a key takes every record it signed out of consideration at once and brings
///          back the newest record of a key that is still trusted. Records are never deleted;
///        - a newer record replaces the current one only if its `issuedAt` is strictly later,
///          and `issuedAt` may not lie in the future. Without that rule anyone could put an old
///          signed record back on top. An audit that was issued earlier than the newest
///          record, trusted or not, can therefore not be registered afterwards: after a key was
///          removed, the auditor signs a fresh summary with a later `issuedAt`;
///        - the domain has no chain id and no verifying contract (the draft's choice). A signed
///          record is a statement about one deployment on one chain, both of which are inside
///          the signed data; it can be registered in any registry that knows the key.
///
///      Anyone may submit a signed record: the signature is the authority, the sender is not.
contract AuditRegistry is Ownable2Step {
    // ------------------------------------------------------------------ ERC-7512 data types (draft)

    struct Auditor {
        string name;
        string uri;
        string[] authors;
    }

    struct Contract {
        bytes32 chainId;
        address deployment;
    }

    struct AuditSummary {
        Auditor auditor;
        uint256 issuedAt;
        uint256[] ercs;
        Contract auditedContract;
        bytes32 auditHash;
        string auditUri;
    }

    enum SignatureType {
        SECP256K1,
        BLS,
        ERC1271,
        SECP256R1
    }

    struct Signature {
        SignatureType sigType;
        bytes data;
    }

    // ------------------------------------------------------------------ BreachZero extension

    /// @notice What the auditor signs.
    struct GuardedAuditSummary {
        AuditSummary summary;
        bytes32 guardSpecHash;
        bytes32 guardConfigHash;
    }

    struct AuditRecord {
        GuardedAuditSummary audit;
        /// @dev As submitted. It is not covered by the signature (nor is it in the draft).
        uint256 signedAt;
        /// @dev The key that signed, recovered from the signature.
        address auditorKey;
        uint64 registeredAt;
        /// @dev One more than the index of the newest earlier record that another key signed,
        ///      zero when there is none. A reader looking for the newest trusted record steps
        ///      over a whole run of records of one key with it, however long that run is.
        uint32 previousOtherKey;
        /// @dev The EIP-712 digest that was signed.
        bytes32 digest;
    }

    /// @notice Where a deployment stands right now.
    struct AuditStatus {
        uint256 records; // how many records the deployment has, trusted or not
        bool trusted; // one of them was signed by a key that is in the auditor set today
        uint256 index; // position of the newest such record: the current one, described below
        bool configMatches; // the live guard configuration is the one that record audited
        bool pendingMatches; // a configuration change is scheduled, and it is the audited one
        bytes32 auditedConfigHash;
        bytes32 liveConfigHash; // zero when the deployment does not answer as a guard
        bytes32 pendingConfigHash; // zero when nothing is scheduled
    }

    // ------------------------------------------------------------------ EIP-712

    bytes32 public constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version)");
    bytes32 public constant AUDITOR_TYPEHASH = keccak256("Auditor(string name,string uri,string[] authors)");
    bytes32 public constant CONTRACT_TYPEHASH = keccak256("Contract(bytes32 chainId,address deployment)");
    bytes32 public constant AUDIT_SUMMARY_TYPEHASH = keccak256(
        "AuditSummary(Auditor auditor,uint256 issuedAt,uint256[] ercs,Contract auditedContract,bytes32 auditHash,string auditUri)Auditor(string name,string uri,string[] authors)Contract(bytes32 chainId,address deployment)"
    );
    bytes32 public constant GUARDED_AUDIT_SUMMARY_TYPEHASH = keccak256(
        "GuardedAuditSummary(AuditSummary summary,bytes32 guardSpecHash,bytes32 guardConfigHash)AuditSummary(Auditor auditor,uint256 issuedAt,uint256[] ercs,Contract auditedContract,bytes32 auditHash,string auditUri)Auditor(string name,string uri,string[] authors)Contract(bytes32 chainId,address deployment)"
    );
    /// @dev The draft's own values, reproduced as written (see the contract notes on "7652").
    string public constant DOMAIN_NAME = "ERC-7652: Onchain Audit Representation";
    string public constant DOMAIN_VERSION = "1.0";
    bytes32 public constant DOMAIN_SEPARATOR =
        keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(DOMAIN_NAME)), keccak256(bytes(DOMAIN_VERSION))));

    uint256 private constant _SIGNATURE_LENGTH = 65;
    uint256 private constant _SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // ------------------------------------------------------------------ state

    /// @notice Whether `key` may sign audit records. Managed by the owner.
    mapping(address key => bool) public isAuditor;
    mapping(address deployment => AuditRecord[]) private _records;

    // ------------------------------------------------------------------ events and errors

    event AuditorSet(address indexed key, bool trusted);
    event AuditRegistered(
        address indexed deployment,
        uint256 indexed index,
        address indexed auditorKey,
        bytes32 digest,
        bytes32 guardSpecHash,
        bytes32 guardConfigHash
    );

    error AuditorKeyInvalid();
    error WrongChain(bytes32 chainId);
    /// @notice The audited address has no code.
    error DeploymentInvalid(address deployment);
    /// @notice The audited address does not answer `guardConfig()` and `guardRoles()`.
    error NotAGuard(address deployment);
    error SignatureTypeUnsupported(SignatureType sigType);
    /// @notice Not 65 bytes, not canonical, or not recoverable.
    error SignatureInvalid();
    /// @notice The record is signed, but not by a key in the auditor set. A record that was
    ///         changed after signing ends up here too, with whatever key it recovers to.
    error UnknownAuditor(address key);
    error IssuedInTheFuture(uint256 issuedAt);
    /// @notice `signedAt` is before `issuedAt` or in the future.
    error SignedAtInvalid(uint256 signedAt);
    /// @notice The deployment already has a record issued at `current` or later.
    error AuditNotNewer(uint256 issuedAt, uint256 current);
    error NoAudit(address deployment);

    constructor(address owner_) Ownable(owner_) {}

    // ------------------------------------------------------------------ auditor keys

    /// @notice Adds or removes an auditor key. Removing a key does not delete the records it
    ///         signed, but none of them is the current record of any deployment any more.
    function setAuditor(address key, bool trusted) external onlyOwner {
        if (key == address(0)) revert AuditorKeyInvalid();
        isAuditor[key] = trusted;
        emit AuditorSet(key, trusted);
    }

    // ------------------------------------------------------------------ registering

    /// @notice Stores a signed audit record for the deployment it names. Anyone may submit it.
    /// @param audit The ERC-7512 summary with the two guard hashes.
    /// @param signedAt When the auditor signed (unix seconds); not covered by the signature.
    /// @param auditorSignature `SECP256K1`, 65 bytes `r || s || v` over `auditDigest(audit)`.
    /// @return index Position of the record in the deployment's history.
    function register(GuardedAuditSummary calldata audit, uint256 signedAt, Signature calldata auditorSignature)
        external
        returns (uint256 index)
    {
        Contract calldata audited = audit.summary.auditedContract;
        if (audited.chainId != bytes32(block.chainid)) revert WrongChain(audited.chainId);
        address deployment = audited.deployment;
        if (deployment.code.length == 0) revert DeploymentInvalid(deployment);
        try this.liveGuardConfigHash(deployment) returns (bytes32) {}
        catch {
            revert NotAGuard(deployment);
        }

        if (auditorSignature.sigType != SignatureType.SECP256K1) {
            revert SignatureTypeUnsupported(auditorSignature.sigType);
        }
        bytes32 digest = auditDigest(audit);
        address key = _recover(digest, auditorSignature.data);
        if (key == address(0)) revert SignatureInvalid();
        if (!isAuditor[key]) revert UnknownAuditor(key);

        uint256 issuedAt = audit.summary.issuedAt;
        if (issuedAt > block.timestamp) revert IssuedInTheFuture(issuedAt);
        if (signedAt < issuedAt || signedAt > block.timestamp) revert SignedAtInvalid(signedAt);
        AuditRecord[] storage history = _records[deployment];
        index = history.length;
        uint32 previousOtherKey;
        if (index != 0) {
            AuditRecord storage newest = history[index - 1];
            uint256 current = newest.audit.summary.issuedAt;
            if (issuedAt <= current) revert AuditNotNewer(issuedAt, current);
            // Issue times are whole seconds and strictly ascending, so the count fits 32 bits.
            previousOtherKey = newest.auditorKey == key ? newest.previousOtherKey : uint32(index);
        }

        AuditRecord storage record = history.push();
        record.audit = audit;
        record.signedAt = signedAt;
        record.auditorKey = key;
        record.registeredAt = uint64(block.timestamp);
        record.previousOtherKey = previousOtherKey;
        record.digest = digest;
        emit AuditRegistered(deployment, index, key, digest, audit.guardSpecHash, audit.guardConfigHash);
    }

    // ------------------------------------------------------------------ records

    /// @notice How many records `deployment` has. Every one of them stays readable.
    function auditCount(address deployment) external view returns (uint256) {
        return _records[deployment].length;
    }

    /// @notice Record `index` of `deployment`, oldest first.
    function auditAt(address deployment, uint256 index) external view returns (AuditRecord memory) {
        return _records[deployment][index];
    }

    /// @notice The current record of `deployment`: the newest one whose key is in the auditor
    ///         set today. Reverts with `NoAudit` when there is none.
    function currentAudit(address deployment) external view returns (AuditRecord memory record, uint256 index) {
        bool trusted;
        (trusted, index) = _current(deployment);
        if (!trusted) revert NoAudit(deployment);
        record = _records[deployment][index];
    }

    // ------------------------------------------------------------------ is the audited configuration still live?

    /// @notice `keccak256(abi.encode(guardConfig(), guardRoles()))` of `deployment`, read now.
    ///         Reverts when `deployment` does not answer as a guard.
    function liveGuardConfigHash(address deployment) public view returns (bytes32) {
        IBreachZeroGuard guard = IBreachZeroGuard(deployment);
        return keccak256(abi.encode(guard.guardConfig(), guard.guardRoles()));
    }

    /// @notice The hash of the configuration change that is scheduled on `deployment`, zero when
    ///         there is none. Reverts when `deployment` does not answer as a guard.
    function pendingGuardConfigHash(address deployment) public view returns (bytes32 pending) {
        (pending,) = IBreachZeroGuard(deployment).pendingConfig();
    }

    /// @notice True when `deployment` has a current record (signed by a key that is trusted
    ///         today) and the guard configuration that is live on it right now hashes to the
    ///         one that record audited. False as soon as a different configuration has been
    ///         applied, as soon as the key is removed, and for anything that is not a guard.
    function guardConfigMatches(address deployment) external view returns (bool) {
        return auditStatus(deployment).configMatches;
    }

    /// @notice Everything a reader needs to weigh the current record of `deployment`.
    function auditStatus(address deployment) public view returns (AuditStatus memory status) {
        status.records = _records[deployment].length;
        (status.trusted, status.index) = _current(deployment);
        if (!status.trusted) return status;
        status.auditedConfigHash = _records[deployment][status.index].audit.guardConfigHash;

        // Both reads go through this contract, so that whatever the deployment does in answer
        // (revert, return something that does not decode) ends in the `catch` and reads as
        // "does not match".
        try this.liveGuardConfigHash(deployment) returns (bytes32 live) {
            status.liveConfigHash = live;
            status.configMatches = live == status.auditedConfigHash;
        } catch {}
        try this.pendingGuardConfigHash(deployment) returns (bytes32 pending) {
            status.pendingConfigHash = pending;
            status.pendingMatches = pending != bytes32(0) && pending == status.auditedConfigHash;
        } catch {}
    }

    /// @dev Newest record first. A record whose key is no longer trusted is skipped together
    ///      with every older record of the same key that directly precedes it.
    function _current(address deployment) private view returns (bool trusted, uint256 index) {
        AuditRecord[] storage history = _records[deployment];
        uint256 next = history.length;
        while (next != 0) {
            AuditRecord storage record = history[next - 1];
            if (isAuditor[record.auditorKey]) return (true, next - 1);
            next = record.previousOtherKey;
        }
    }

    // ------------------------------------------------------------------ hashing

    /// @notice EIP-712 `hashStruct` of an ERC-7512 `AuditSummary`, as the draft defines it.
    function hashAuditSummary(AuditSummary calldata summary) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                AUDIT_SUMMARY_TYPEHASH,
                _hashAuditor(summary.auditor),
                summary.issuedAt,
                keccak256(abi.encodePacked(summary.ercs)),
                keccak256(
                    abi.encode(CONTRACT_TYPEHASH, summary.auditedContract.chainId, summary.auditedContract.deployment)
                ),
                summary.auditHash,
                keccak256(bytes(summary.auditUri))
            )
        );
    }

    /// @notice The digest an auditor signs: EIP-712 over `GuardedAuditSummary` in the draft's
    ///         domain.
    function auditDigest(GuardedAuditSummary calldata audit) public pure returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                GUARDED_AUDIT_SUMMARY_TYPEHASH,
                hashAuditSummary(audit.summary),
                audit.guardSpecHash,
                audit.guardConfigHash
            )
        );
        return keccak256(abi.encodePacked(hex"1901", DOMAIN_SEPARATOR, structHash));
    }

    function _hashAuditor(Auditor calldata auditor) private pure returns (bytes32) {
        uint256 count = auditor.authors.length;
        // EIP-712: an array is the hash of its members' encodings, a string member is its hash.
        bytes32[] memory authors = new bytes32[](count);
        for (uint256 i = 0; i < count; ++i) {
            authors[i] = keccak256(bytes(auditor.authors[i]));
        }
        return keccak256(
            abi.encode(
                AUDITOR_TYPEHASH,
                keccak256(bytes(auditor.name)),
                keccak256(bytes(auditor.uri)),
                keccak256(abi.encodePacked(authors))
            )
        );
    }

    /// @dev Returns the zero address for anything that is not a canonical 65-byte signature.
    function _recover(bytes32 digest, bytes calldata signature) private pure returns (address) {
        if (signature.length != _SIGNATURE_LENGTH) return address(0);
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (uint256(s) > _SECP256K1_HALF_N) return address(0);
        if (v != 27 && v != 28) return address(0);
        return ecrecover(digest, v, r, s);
    }
}
