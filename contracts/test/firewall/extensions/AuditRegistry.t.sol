// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

import {IBreachZeroGuard} from "../../../src/firewall/IBreachZeroGuard.sol";
import {GuardedVault} from "../../../src/firewall/demo/GuardedVault.sol";
import {AuditRegistry} from "../../../src/firewall/extensions/AuditRegistry.sol";
import {FirewallFixture} from "../utils/FirewallFixture.sol";

/// @notice ERC-7512 style audit records that are tied to the guard configuration they were
///         written for, and the question the registry answers about them: is that
///         configuration still the one that is live?
/// @dev The digests the auditor signs in these tests are NOT computed by the registry. They come
///      from Foundry's own EIP-712 implementation, fed with the typed-data JSON an off-chain
///      signer would use, so a mistake in the registry's hashing shows up as a rejected
///      signature.
contract AuditRegistryTest is FirewallFixture {
    string internal constant DOMAIN_NAME = "ERC-7652: Onchain Audit Representation";
    string internal constant DOMAIN_VERSION = "1.0";
    string internal constant AUDITOR_TYPE = "Auditor(string name,string uri,string[] authors)";
    string internal constant CONTRACT_TYPE = "Contract(bytes32 chainId,address deployment)";
    string internal constant AUDIT_SUMMARY_TYPE =
        "AuditSummary(Auditor auditor,uint256 issuedAt,uint256[] ercs,Contract auditedContract,bytes32 auditHash,string auditUri)";
    string internal constant GUARDED_TYPE =
        "GuardedAuditSummary(AuditSummary summary,bytes32 guardSpecHash,bytes32 guardConfigHash)";
    bytes32 internal constant SPEC_HASH = keccak256('{"guard":"vault","invariants":["solvency","admin-auth"]}');

    AuditRegistry internal registry;
    address internal registryOwner = makeAddr("registryOwner");
    uint256 internal auditorKey = uint256(keccak256("breachzero audit agent"));
    address internal auditor;

    function setUp() public override {
        super.setUp();
        auditor = vm.addr(auditorKey);
        registry = new AuditRegistry(registryOwner);
        vm.prank(registryOwner);
        registry.setAuditor(auditor, true);
    }

    // ------------------------------------------------------------------ building and signing a record

    function _liveHash(IBreachZeroGuard guard) internal view returns (bytes32) {
        return keccak256(abi.encode(guard.guardConfig(), guard.guardRoles()));
    }

    function _audit(address deployment, bytes32 configHash, uint256 issuedAt)
        internal
        view
        returns (AuditRegistry.GuardedAuditSummary memory audit)
    {
        audit.summary.auditor.name = "BreachZero";
        audit.summary.auditor.uri = "https://breachzero.example/auditors/agent";
        audit.summary.auditor.authors = new string[](2);
        audit.summary.auditor.authors[0] = "audit agent v1";
        audit.summary.auditor.authors[1] = "Ada Reviewer";
        audit.summary.issuedAt = issuedAt;
        audit.summary.ercs = new uint256[](2);
        audit.summary.ercs[0] = 20;
        audit.summary.ercs[1] = 4626;
        audit.summary.auditedContract =
            AuditRegistry.Contract({chainId: bytes32(block.chainid), deployment: deployment});
        audit.summary.auditHash = keccak256("the audit report, as delivered");
        audit.summary.auditUri = "ipfs://breachzero-demo/audit-1.json";
        audit.guardSpecHash = SPEC_HASH;
        audit.guardConfigHash = configHash;
    }

    /// @dev An audit of the vault as it is configured now, issued a minute ago.
    function _vaultAudit() internal view returns (AuditRegistry.GuardedAuditSummary memory) {
        return _audit(address(vault), _liveHash(vault), vm.getBlockTimestamp() - 60);
    }

    function _quoted(string memory value) private pure returns (string memory) {
        return string.concat('"', value, '"');
    }

    function _list(string[] memory values) private pure returns (string memory list) {
        list = "[";
        for (uint256 i = 0; i < values.length; ++i) {
            list = string.concat(list, i == 0 ? "" : ",", _quoted(values[i]));
        }
        list = string.concat(list, "]");
    }

    function _list(uint256[] memory values) private pure returns (string memory) {
        string[] memory asStrings = new string[](values.length);
        for (uint256 i = 0; i < values.length; ++i) {
            asStrings[i] = vm.toString(values[i]);
        }
        return _list(asStrings);
    }

    /// @dev The EIP-712 typed data an off-chain signer (eth_account, ethers, a wallet) is given.
    function _typedData(AuditRegistry.GuardedAuditSummary memory audit) internal pure returns (string memory) {
        string memory types = string.concat(
            '{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"}],',
            '"Auditor":[{"name":"name","type":"string"},{"name":"uri","type":"string"},{"name":"authors","type":"string[]"}],',
            '"Contract":[{"name":"chainId","type":"bytes32"},{"name":"deployment","type":"address"}],',
            '"AuditSummary":[{"name":"auditor","type":"Auditor"},{"name":"issuedAt","type":"uint256"},{"name":"ercs","type":"uint256[]"},',
            '{"name":"auditedContract","type":"Contract"},{"name":"auditHash","type":"bytes32"},{"name":"auditUri","type":"string"}],',
            '"GuardedAuditSummary":[{"name":"summary","type":"AuditSummary"},{"name":"guardSpecHash","type":"bytes32"},{"name":"guardConfigHash","type":"bytes32"}]}'
        );
        string memory auditorJson = string.concat(
            '{"name":',
            _quoted(audit.summary.auditor.name),
            ',"uri":',
            _quoted(audit.summary.auditor.uri),
            ',"authors":',
            _list(audit.summary.auditor.authors),
            "}"
        );
        string memory contractJson = string.concat(
            '{"chainId":',
            _quoted(vm.toString(audit.summary.auditedContract.chainId)),
            ',"deployment":',
            _quoted(vm.toString(audit.summary.auditedContract.deployment)),
            "}"
        );
        string memory summaryJson = string.concat(
            '{"auditor":',
            auditorJson,
            ',"issuedAt":',
            _quoted(vm.toString(audit.summary.issuedAt)),
            ',"ercs":',
            _list(audit.summary.ercs),
            ',"auditedContract":',
            contractJson,
            ',"auditHash":',
            _quoted(vm.toString(audit.summary.auditHash)),
            ',"auditUri":',
            _quoted(audit.summary.auditUri),
            "}"
        );
        string memory message = string.concat(
            '{"summary":',
            summaryJson,
            ',"guardSpecHash":',
            _quoted(vm.toString(audit.guardSpecHash)),
            ',"guardConfigHash":',
            _quoted(vm.toString(audit.guardConfigHash)),
            "}"
        );
        return string.concat(
            '{"types":',
            types,
            ',"primaryType":"GuardedAuditSummary","domain":{"name":',
            _quoted(DOMAIN_NAME),
            ',"version":',
            _quoted(DOMAIN_VERSION),
            '},"message":',
            message,
            "}"
        );
    }

    function _signature(uint256 key, AuditRegistry.GuardedAuditSummary memory audit)
        internal
        pure
        returns (AuditRegistry.Signature memory)
    {
        return AuditRegistry.Signature({
            sigType: AuditRegistry.SignatureType.SECP256K1, data: _sign(key, vm.eip712HashTypedData(_typedData(audit)))
        });
    }

    function _register(AuditRegistry.GuardedAuditSummary memory audit) internal returns (uint256) {
        return registry.register(audit, audit.summary.issuedAt, _signature(auditorKey, audit));
    }

    // ------------------------------------------------------------------ hashing follows the draft

    function test_TypeHashes_AreTheDraftsTypeStrings() public view {
        assertEq(registry.DOMAIN_TYPEHASH(), keccak256("EIP712Domain(string name,string version)"));
        assertEq(registry.AUDITOR_TYPEHASH(), keccak256(bytes(AUDITOR_TYPE)));
        assertEq(registry.CONTRACT_TYPEHASH(), keccak256(bytes(CONTRACT_TYPE)));
        // EIP-712: the primary type, then the types it refers to in alphabetical order.
        assertEq(
            registry.AUDIT_SUMMARY_TYPEHASH(),
            keccak256(bytes(string.concat(AUDIT_SUMMARY_TYPE, AUDITOR_TYPE, CONTRACT_TYPE)))
        );
        assertEq(
            registry.GUARDED_AUDIT_SUMMARY_TYPEHASH(),
            keccak256(bytes(string.concat(GUARDED_TYPE, AUDIT_SUMMARY_TYPE, AUDITOR_TYPE, CONTRACT_TYPE)))
        );
        // The same, derived by Foundry from the type definitions.
        assertEq(
            registry.AUDIT_SUMMARY_TYPEHASH(),
            vm.eip712HashType(string.concat(AUDIT_SUMMARY_TYPE, AUDITOR_TYPE, CONTRACT_TYPE))
        );
        assertEq(
            registry.GUARDED_AUDIT_SUMMARY_TYPEHASH(),
            vm.eip712HashType(string.concat(GUARDED_TYPE, AUDIT_SUMMARY_TYPE, AUDITOR_TYPE, CONTRACT_TYPE))
        );

        assertEq(registry.DOMAIN_NAME(), DOMAIN_NAME);
        assertEq(registry.DOMAIN_VERSION(), DOMAIN_VERSION);
        assertEq(
            registry.DOMAIN_SEPARATOR(),
            keccak256(
                abi.encode(
                    keccak256("EIP712Domain(string name,string version)"),
                    keccak256(bytes(DOMAIN_NAME)),
                    keccak256(bytes(DOMAIN_VERSION))
                )
            )
        );
    }

    function test_Digest_MatchesAnIndependentEip712Implementation() public view {
        AuditRegistry.GuardedAuditSummary memory audit = _vaultAudit();

        assertEq(
            registry.hashAuditSummary(audit.summary),
            vm.eip712HashStruct(
                string.concat(AUDIT_SUMMARY_TYPE, AUDITOR_TYPE, CONTRACT_TYPE), abi.encode(audit.summary)
            ),
            "the nested summary hashes as a plain ERC-7512 AuditSummary"
        );
        assertEq(registry.auditDigest(audit), vm.eip712HashTypedData(_typedData(audit)), "the digest that is signed");

        // Every field is part of it, the members of both arrays included.
        bytes32 digest = registry.auditDigest(audit);
        audit.summary.auditor.authors[1] = "Someone Else";
        assertTrue(registry.auditDigest(audit) != digest);
        assertEq(registry.auditDigest(audit), vm.eip712HashTypedData(_typedData(audit)));
        audit.summary.ercs = new uint256[](0);
        audit.summary.auditor.authors = new string[](0);
        assertEq(registry.auditDigest(audit), vm.eip712HashTypedData(_typedData(audit)), "empty arrays");
    }

    // ------------------------------------------------------------------ registering

    function test_Register_WithAValidSignature() public {
        AuditRegistry.GuardedAuditSummary memory audit = _vaultAudit();
        bytes32 digest = vm.eip712HashTypedData(_typedData(audit));
        assertEq(registry.auditCount(address(vault)), 0);
        assertFalse(registry.guardConfigMatches(address(vault)), "no record yet");

        vm.expectEmit(address(registry));
        emit AuditRegistry.AuditRegistered(address(vault), 0, auditor, digest, SPEC_HASH, audit.guardConfigHash);
        vm.prank(stranger); // anyone may carry the signed record to the registry
        uint256 index = registry.register(audit, vm.getBlockTimestamp() - 30, _signature(auditorKey, audit));

        assertEq(index, 0);
        assertEq(registry.auditCount(address(vault)), 1);
        (AuditRegistry.AuditRecord memory record, uint256 current) = registry.currentAudit(address(vault));
        assertEq(current, 0);
        assertEq(record.previousOtherKey, 0);
        assertEq(record.auditorKey, auditor);
        assertEq(record.digest, digest);
        assertEq(record.signedAt, vm.getBlockTimestamp() - 30);
        assertEq(record.registeredAt, vm.getBlockTimestamp());
        assertEq(record.audit.guardSpecHash, SPEC_HASH);
        assertEq(record.audit.guardConfigHash, _liveHash(vault));
        assertEq(record.audit.summary.auditor.name, "BreachZero");
        assertEq(record.audit.summary.auditor.uri, "https://breachzero.example/auditors/agent");
        assertEq(record.audit.summary.auditor.authors.length, 2);
        assertEq(record.audit.summary.auditor.authors[1], "Ada Reviewer");
        assertEq(record.audit.summary.issuedAt, audit.summary.issuedAt);
        assertEq(record.audit.summary.ercs.length, 2);
        assertEq(record.audit.summary.ercs[1], 4626);
        assertEq(record.audit.summary.auditedContract.chainId, bytes32(block.chainid));
        assertEq(record.audit.summary.auditedContract.deployment, address(vault));
        assertEq(record.audit.summary.auditHash, audit.summary.auditHash);
        assertEq(record.audit.summary.auditUri, "ipfs://breachzero-demo/audit-1.json");
        assertEq(keccak256(abi.encode(registry.auditAt(address(vault), 0))), keccak256(abi.encode(record)));

        assertTrue(registry.guardConfigMatches(address(vault)));
    }

    function test_Register_RejectsAnUnknownAuditor() public {
        AuditRegistry.GuardedAuditSummary memory audit = _vaultAudit();
        // Correctly signed, by a key the registry's owner never listed.
        vm.expectRevert(abi.encodeWithSelector(AuditRegistry.UnknownAuditor.selector, spare));
        registry.register(audit, audit.summary.issuedAt, _signature(spareKey, audit));

        // The guard's own governance and attester are not auditors either.
        vm.expectRevert(abi.encodeWithSelector(AuditRegistry.UnknownAuditor.selector, governance));
        registry.register(audit, audit.summary.issuedAt, _signature(governanceKey, audit));
        assertEq(registry.auditCount(address(vault)), 0);
    }

    /// @dev One field at a time is changed after the auditor signed. The signature then recovers
    ///      to some other address, which is not an auditor.
    function test_Register_RejectsATamperedSummary() public {
        AuditRegistry.GuardedAuditSummary memory signed = _vaultAudit();
        AuditRegistry.Signature memory signature = _signature(auditorKey, signed);
        uint256 signedAt = signed.summary.issuedAt;

        for (uint256 field = 0; field < 10; ++field) {
            AuditRegistry.GuardedAuditSummary memory audit = _vaultAudit();
            if (field == 0) audit.guardConfigHash = keccak256("a configuration with no caps");
            if (field == 1) audit.guardSpecHash = keccak256("another spec");
            if (field == 2) audit.summary.auditHash = keccak256("another report");
            if (field == 3) audit.summary.issuedAt += 1;
            if (field == 4) audit.summary.ercs[0] = 721;
            if (field == 5) audit.summary.auditor.name = "Somebody Else";
            if (field == 6) audit.summary.auditor.authors[0] = "audit agent v2";
            if (field == 7) audit.summary.auditor.uri = "https://elsewhere.example";
            if (field == 8) audit.summary.auditUri = "ipfs://another";
            if (field == 9) audit.summary.auditedContract.deployment = address(open);
            vm.expectPartialRevert(
                field == 9 ? AuditRegistry.NotAGuard.selector : AuditRegistry.UnknownAuditor.selector
            );
            registry.register(audit, signedAt + 1, signature);
        }
        assertEq(registry.auditCount(address(vault)), 0);
        registry.register(signed, signedAt, signature);
    }

    function test_Register_RejectsAWrongChainId() public {
        // Signed by the auditor, for the same address on another chain.
        AuditRegistry.GuardedAuditSummary memory audit = _vaultAudit();
        audit.summary.auditedContract.chainId = bytes32(uint256(1));
        vm.expectRevert(abi.encodeWithSelector(AuditRegistry.WrongChain.selector, bytes32(uint256(1))));
        registry.register(audit, audit.summary.issuedAt, _signature(auditorKey, audit));
    }

    function test_Register_RejectsAWrongDeployment() public {
        uint256 issuedAt = vm.getBlockTimestamp() - 60;
        bytes32 configHash = _liveHash(vault);

        // An address without code, signed for by the auditor.
        AuditRegistry.GuardedAuditSummary memory audit = _audit(stranger, configHash, issuedAt);
        vm.expectRevert(abi.encodeWithSelector(AuditRegistry.DeploymentInvalid.selector, stranger));
        registry.register(audit, issuedAt, _signature(auditorKey, audit));

        // A contract that has no guard: there is no configuration to tie the audit to.
        audit = _audit(address(open), configHash, issuedAt);
        vm.expectRevert(abi.encodeWithSelector(AuditRegistry.NotAGuard.selector, address(open)));
        registry.register(audit, issuedAt, _signature(auditorKey, audit));

        // The vault's signed record, pointed at another guard after signing.
        vm.prank(governance);
        IBreachZeroGuard other = new GuardedVault(feeRecipient, _roles(), _config(), CONFIG_DELAY);
        AuditRegistry.GuardedAuditSummary memory signed = _vaultAudit();
        AuditRegistry.Signature memory signature = _signature(auditorKey, signed);
        signed.summary.auditedContract.deployment = address(other);
        vm.expectPartialRevert(AuditRegistry.UnknownAuditor.selector);
        registry.register(signed, issuedAt, signature);
        assertEq(registry.auditCount(address(other)), 0);
        assertFalse(registry.guardConfigMatches(address(other)), "an identical configuration elsewhere is not audited");
    }

    function test_Register_RejectsBadSignatures() public {
        AuditRegistry.GuardedAuditSummary memory audit = _vaultAudit();
        uint256 issuedAt = audit.summary.issuedAt;
        AuditRegistry.Signature memory signature = _signature(auditorKey, audit);

        AuditRegistry.Signature memory bad = AuditRegistry.Signature(AuditRegistry.SignatureType.SECP256K1, "");
        vm.expectRevert(AuditRegistry.SignatureInvalid.selector);
        registry.register(audit, issuedAt, bad);
        bad.data = new bytes(64);
        vm.expectRevert(AuditRegistry.SignatureInvalid.selector);
        registry.register(audit, issuedAt, bad);
        bad.data = new bytes(65);
        vm.expectRevert(AuditRegistry.SignatureInvalid.selector);
        registry.register(audit, issuedAt, bad);

        // The malleable twin of the auditor's signature.
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(auditorKey, vm.eip712HashTypedData(_typedData(audit)));
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bad.data = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        vm.expectRevert(AuditRegistry.SignatureInvalid.selector);
        registry.register(audit, issuedAt, bad);

        // The other signature types of the draft are not implemented.
        AuditRegistry.SignatureType[3] memory others = [
            AuditRegistry.SignatureType.BLS, AuditRegistry.SignatureType.ERC1271, AuditRegistry.SignatureType.SECP256R1
        ];
        for (uint256 i = 0; i < others.length; ++i) {
            bad = AuditRegistry.Signature(others[i], signature.data);
            vm.expectRevert(abi.encodeWithSelector(AuditRegistry.SignatureTypeUnsupported.selector, others[i]));
            registry.register(audit, issuedAt, bad);
        }

        // A signature over the plain ERC-7512 summary does not cover the two guard hashes.
        bytes32 plain = keccak256(
            abi.encodePacked(hex"1901", registry.DOMAIN_SEPARATOR(), registry.hashAuditSummary(audit.summary))
        );
        bad = AuditRegistry.Signature(AuditRegistry.SignatureType.SECP256K1, _sign(auditorKey, plain));
        vm.expectPartialRevert(AuditRegistry.UnknownAuditor.selector);
        registry.register(audit, issuedAt, bad);
    }

    function test_Register_ChecksTheTwoTimestamps() public {
        uint256 moment = vm.getBlockTimestamp();
        AuditRegistry.GuardedAuditSummary memory audit = _audit(address(vault), _liveHash(vault), moment + 1);
        vm.expectRevert(abi.encodeWithSelector(AuditRegistry.IssuedInTheFuture.selector, moment + 1));
        registry.register(audit, moment + 1, _signature(auditorKey, audit));

        audit = _audit(address(vault), _liveHash(vault), moment - 60);
        AuditRegistry.Signature memory signature = _signature(auditorKey, audit);
        vm.expectRevert(abi.encodeWithSelector(AuditRegistry.SignedAtInvalid.selector, moment - 61));
        registry.register(audit, moment - 61, signature);
        vm.expectRevert(abi.encodeWithSelector(AuditRegistry.SignedAtInvalid.selector, moment + 1));
        registry.register(audit, moment + 1, signature);
        registry.register(audit, moment, signature);
    }

    // ------------------------------------------------------------------ is the audited configuration live?

    function test_ConfigHash_IsTheHashTheGuardsTimelockUses() public {
        assertEq(registry.liveGuardConfigHash(address(vault)), keccak256(abi.encode(_config(), _roles())));

        IBreachZeroGuard.GuardConfig memory next = _config();
        next.capFloor = 1 ether;
        vm.prank(governance);
        vault.scheduleConfig(next, _roles());
        (bytes32 scheduled,) = vault.pendingConfig();
        assertEq(registry.pendingGuardConfigHash(address(vault)), scheduled);
        assertTrue(registry.liveGuardConfigHash(address(vault)) != scheduled);

        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vault.applyConfig(next, _roles());
        assertEq(registry.liveGuardConfigHash(address(vault)), scheduled, "what was scheduled is what is live");
        assertEq(registry.pendingGuardConfigHash(address(vault)), bytes32(0));
    }

    function test_GuardConfigMatches_TurnsFalseWhenADifferentConfigIsApplied() public {
        _register(_vaultAudit());
        assertTrue(registry.guardConfigMatches(address(vault)));

        // Governance raises the attestation threshold tenfold. Scheduling it changes nothing yet.
        IBreachZeroGuard.GuardConfig memory next = _config();
        next.attestThreshold = 10 * T1;
        next.holdThreshold = 10 * T2;
        vm.prank(governance);
        vault.scheduleConfig(next, _roles());
        AuditRegistry.AuditStatus memory status = registry.auditStatus(address(vault));
        assertTrue(status.configMatches, "the audited configuration is still the live one");
        assertFalse(status.pendingMatches, "and what is scheduled is not what was audited");
        assertTrue(status.pendingConfigHash != bytes32(0));

        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vault.applyConfig(next, _roles());

        assertFalse(registry.guardConfigMatches(address(vault)), "false in the block the change is applied");
        status = registry.auditStatus(address(vault));
        assertEq(status.records, 1);
        assertTrue(status.trusted);
        assertFalse(status.configMatches);
        assertEq(status.auditedConfigHash, keccak256(abi.encode(_config(), _roles())));
        assertEq(status.liveConfigHash, keccak256(abi.encode(next, _roles())));
        assertEq(status.pendingConfigHash, bytes32(0));
    }

    function test_GuardConfigMatches_CoversTheRolesToo() public {
        _register(_vaultAudit());
        // The limits stay as audited; the attester key is replaced.
        IBreachZeroGuard.GuardRoles memory roles = _roles();
        roles.attesters[0] = spare;
        _reconfigure(vault, _config(), roles);
        assertFalse(registry.guardConfigMatches(address(vault)));

        // Putting the audited configuration back makes the record match again.
        _reconfigure(vault, _config(), _roles());
        assertTrue(registry.guardConfigMatches(address(vault)));
    }

    /// @dev The order a careful protocol follows: schedule the change, have the scheduled
    ///      configuration audited while it waits, apply it.
    function test_AuditOfAScheduledConfig_MatchesOnceItIsApplied() public {
        IBreachZeroGuard.GuardConfig memory next = _config();
        next.txCapBps = 1_000;
        vm.prank(governance);
        vault.scheduleConfig(next, _roles());
        (bytes32 scheduled,) = vault.pendingConfig();

        _register(_audit(address(vault), scheduled, vm.getBlockTimestamp()));
        AuditRegistry.AuditStatus memory status = registry.auditStatus(address(vault));
        assertFalse(status.configMatches);
        assertTrue(status.pendingMatches);

        vm.warp(vm.getBlockTimestamp() + CONFIG_DELAY);
        vault.applyConfig(next, _roles());
        status = registry.auditStatus(address(vault));
        assertTrue(status.configMatches);
        assertFalse(status.pendingMatches);
    }

    // ------------------------------------------------------------------ re-audits and history

    function test_ReAudit_ReplacesTheRecord_AndKeepsTheHistory() public {
        AuditRegistry.GuardedAuditSummary memory first = _vaultAudit();
        _register(first);

        IBreachZeroGuard.GuardConfig memory next = _config();
        next.blockCapBps = 1_500;
        _reconfigure(vault, next, _roles());
        assertFalse(registry.guardConfigMatches(address(vault)));

        // The re-audit covers the new configuration and comes with a new spec.
        AuditRegistry.GuardedAuditSummary memory second =
            _audit(address(vault), _liveHash(vault), vm.getBlockTimestamp());
        second.guardSpecHash = keccak256("guard spec, second audit");
        second.summary.auditHash = keccak256("the second report");
        second.summary.auditUri = "ipfs://breachzero-demo/audit-2.json";
        assertEq(_register(second), 1);

        assertTrue(registry.guardConfigMatches(address(vault)));
        assertEq(registry.auditCount(address(vault)), 2);
        (AuditRegistry.AuditRecord memory latest, uint256 current) = registry.currentAudit(address(vault));
        assertEq(current, 1);
        assertEq(latest.audit.guardSpecHash, second.guardSpecHash);
        assertEq(latest.audit.summary.auditUri, "ipfs://breachzero-demo/audit-2.json");
        // The first record is still there, unchanged.
        AuditRegistry.AuditRecord memory old = registry.auditAt(address(vault), 0);
        assertEq(old.audit.guardSpecHash, SPEC_HASH);
        assertEq(old.audit.guardConfigHash, keccak256(abi.encode(_config(), _roles())));
        assertEq(old.audit.summary.auditUri, "ipfs://breachzero-demo/audit-1.json");
        assertEq(old.digest, vm.eip712HashTypedData(_typedData(first)));
        vm.expectRevert();
        registry.auditAt(address(vault), 2);
    }

    /// @dev Records are public and so are their signatures. Without the ordering rule anyone
    ///      could resubmit the first audit after the re-audit and make it the current one.
    function test_OldRecords_CannotBePutBackOnTop() public {
        AuditRegistry.GuardedAuditSummary memory first = _vaultAudit();
        AuditRegistry.Signature memory firstSignature = _signature(auditorKey, first);
        registry.register(first, first.summary.issuedAt, firstSignature);

        // The very same record again.
        vm.expectRevert(
            abi.encodeWithSelector(AuditRegistry.AuditNotNewer.selector, first.summary.issuedAt, first.summary.issuedAt)
        );
        registry.register(first, first.summary.issuedAt, firstSignature);

        _nextBlock();
        AuditRegistry.GuardedAuditSummary memory second =
            _audit(address(vault), keccak256("the re-audited configuration"), vm.getBlockTimestamp());
        _register(second);
        vm.expectRevert(
            abi.encodeWithSelector(
                AuditRegistry.AuditNotNewer.selector, first.summary.issuedAt, second.summary.issuedAt
            )
        );
        vm.prank(attacker);
        registry.register(first, first.summary.issuedAt, firstSignature);

        assertEq(registry.auditCount(address(vault)), 2);
        (AuditRegistry.AuditRecord memory current,) = registry.currentAudit(address(vault));
        assertEq(current.audit.guardConfigHash, second.guardConfigHash);
        assertFalse(registry.guardConfigMatches(address(vault)));
    }

    // ------------------------------------------------------------------ auditor keys

    function test_Auditors_OnlyTheOwnerManagesThem() public {
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, governance));
        vm.prank(governance);
        registry.setAuditor(spare, true);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, auditor));
        vm.prank(auditor);
        registry.setAuditor(spare, true);
        vm.expectRevert(AuditRegistry.AuditorKeyInvalid.selector);
        vm.prank(registryOwner);
        registry.setAuditor(address(0), true);

        vm.expectEmit(address(registry));
        emit AuditRegistry.AuditorSet(spare, true);
        vm.prank(registryOwner);
        registry.setAuditor(spare, true);
        assertTrue(registry.isAuditor(spare));

        AuditRegistry.GuardedAuditSummary memory audit = _vaultAudit();
        registry.register(audit, audit.summary.issuedAt, _signature(spareKey, audit));
        (AuditRegistry.AuditRecord memory current,) = registry.currentAudit(address(vault));
        assertEq(current.auditorKey, spare);
    }

    function test_RemovedAuditor_ItsRecordsStay_ButAreNoLongerCurrent() public {
        _register(_vaultAudit());
        assertTrue(registry.guardConfigMatches(address(vault)));
        vm.prank(registryOwner);
        registry.setAuditor(auditor, false);

        // The configuration has not changed. The key behind the record is no longer trusted,
        // so the deployment has no current record and nothing to match.
        AuditRegistry.AuditStatus memory status = registry.auditStatus(address(vault));
        assertEq(status.records, 1);
        assertFalse(status.trusted);
        assertFalse(status.configMatches);
        assertFalse(registry.guardConfigMatches(address(vault)));
        vm.expectRevert(abi.encodeWithSelector(AuditRegistry.NoAudit.selector, address(vault)));
        registry.currentAudit(address(vault));
        assertEq(registry.auditAt(address(vault), 0).auditorKey, auditor, "the record itself is still readable");

        // And the key can sign nothing new.
        _nextBlock();
        AuditRegistry.GuardedAuditSummary memory audit =
            _audit(address(vault), _liveHash(vault), vm.getBlockTimestamp());
        vm.expectRevert(abi.encodeWithSelector(AuditRegistry.UnknownAuditor.selector, auditor));
        registry.register(audit, audit.summary.issuedAt, _signature(auditorKey, audit));

        // Trusting the key again brings its record back.
        vm.prank(registryOwner);
        registry.setAuditor(auditor, true);
        assertTrue(registry.guardConfigMatches(address(vault)));
    }

    /// @dev A second trusted key is compromised and signs records for a deployment it never
    ///      audited, claiming whatever configuration is live. While the key is trusted the
    ///      registry cannot tell. Once the owner removes it, its records stop counting and the
    ///      honest record underneath is current again, without anybody having to re-register.
    function test_CompromisedKey_RevokingItBringsTheHonestRecordBack() public {
        _register(_vaultAudit());
        vm.prank(registryOwner);
        registry.setAuditor(spare, true);

        // The vault's configuration changes; the honest record no longer matches.
        IBreachZeroGuard.GuardConfig memory weak = _config();
        weak.attestThreshold = 10 * T1;
        weak.holdThreshold = 10 * T2;
        _reconfigure(vault, weak, _roles());
        assertFalse(registry.guardConfigMatches(address(vault)));

        // The compromised key vouches for the weakened configuration, three times over.
        for (uint256 i = 0; i < 3; ++i) {
            _nextBlock();
            AuditRegistry.GuardedAuditSummary memory forged =
                _audit(address(vault), _liveHash(vault), vm.getBlockTimestamp());
            registry.register(forged, forged.summary.issuedAt, _signature(spareKey, forged));
        }
        assertTrue(registry.guardConfigMatches(address(vault)), "indistinguishable while the key is trusted");
        assertEq(registry.auditCount(address(vault)), 4);
        // Each forged record points back past the whole run, to the honest one.
        for (uint256 i = 1; i < 4; ++i) {
            assertEq(registry.auditAt(address(vault), i).previousOtherKey, 1);
        }

        vm.prank(registryOwner);
        registry.setAuditor(spare, false);

        AuditRegistry.AuditStatus memory status = registry.auditStatus(address(vault));
        assertEq(status.records, 4);
        assertTrue(status.trusted);
        assertEq(status.index, 0, "the honest record is the current one again");
        assertEq(status.auditedConfigHash, keccak256(abi.encode(_config(), _roles())));
        assertFalse(status.configMatches, "and it says the truth: this configuration was not audited");
        assertFalse(registry.guardConfigMatches(address(vault)));
        (AuditRegistry.AuditRecord memory current, uint256 index) = registry.currentAudit(address(vault));
        assertEq(index, 0);
        assertEq(current.auditorKey, auditor);

        // A new record of the honest auditor goes on top as usual and points back at the run.
        _nextBlock();
        AuditRegistry.GuardedAuditSummary memory reaudit =
            _audit(address(vault), _liveHash(vault), vm.getBlockTimestamp());
        assertEq(_register(reaudit), 4);
        assertEq(registry.auditAt(address(vault), 4).previousOtherKey, 4);
        assertTrue(registry.guardConfigMatches(address(vault)));
    }

    function test_Status_OfADeploymentWithoutARecord() public {
        AuditRegistry.AuditStatus memory status = registry.auditStatus(address(vault));
        assertEq(status.records, 0);
        assertFalse(status.trusted);
        assertFalse(status.configMatches);
        assertEq(status.liveConfigHash, bytes32(0));
        assertFalse(registry.guardConfigMatches(stranger));
        vm.expectRevert(abi.encodeWithSelector(AuditRegistry.NoAudit.selector, address(vault)));
        registry.currentAudit(address(vault));
        vm.expectRevert();
        registry.liveGuardConfigHash(address(open));
    }
}
