// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {IBreachZeroGuard} from "../../../src/firewall/IBreachZeroGuard.sol";
import {GuardedVault} from "../../../src/firewall/demo/GuardedVault.sol";
import {OpenVault} from "../../../src/firewall/demo/OpenVault.sol";
import {VaultCore} from "../../../src/firewall/demo/VaultCore.sol";

/// @notice Shared setup and helpers for the firewall tests.
/// @dev Run with `FOUNDRY_PROFILE=firewall forge test`. That profile turns on isolation mode: every
///      call a test makes is its own transaction, so the guard's transient state (lock, outflow
///      accumulator, staged attestations) starts empty for each call, as it does on a chain.
///      "One transaction" in a test therefore always means one call into a helper contract.
///
///      Tests read the clock through `vm.getBlockTimestamp()` and `vm.getBlockNumber()`: with the
///      IR pipeline the optimizer may reuse an earlier `block.timestamp` after a `vm.warp`.
///
///      Accounts are the first ten of Anvil's public development mnemonic, in the role order the
///      Python services use (`breachzero/firewall/keys.py`): keep the two in sync.
abstract contract FirewallFixture is Test {
    string internal constant DEV_MNEMONIC = "test test test test test test test test test test test junk";

    /// @dev keccak256 of the EIP-712 type strings, spelled out here so that the tests check the
    ///      contract against the documented strings and not against itself.
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant ATTESTATION_TYPEHASH = keccak256(
        "Attestation(address account,address target,bytes4 selector,bytes32 callDataHash,uint256 value,uint256 nonce,uint64 deadline,uint64 maxBlock)"
    );
    /// @dev keccak256(abi.encode(uint256(keccak256("breachzero.guard.storage.v2")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant GUARD_STORAGE_SLOT = 0x4971c69e6bae30265dce78a754de6fac64517edb32d68464839d639e1b3e9a00;

    uint256 internal constant START_TIME = 1_800_000_000;
    uint256 internal constant START_BLOCK = 1_000;

    // Demo defaults of the ETH vault (FIREWALL_SPEC.md).
    uint128 internal constant T1 = 5 ether;
    uint128 internal constant T2 = 25 ether;
    uint128 internal constant CAP_FLOOR = 10 ether;
    uint16 internal constant TX_CAP_BPS = 2_000;
    uint16 internal constant BLOCK_CAP_BPS = 2_500;
    uint16 internal constant WINDOW_CAP_BPS = 5_000;
    uint32 internal constant WINDOW = 3_600;
    uint32 internal constant HOLD_DELAY = 3_600;
    uint32 internal constant FORCED_HOLD_DELAY = 21_600;
    uint32 internal constant MAX_PAUSE = 3_600;
    uint32 internal constant PAUSE_COOLDOWN = 3_600;
    uint32 internal constant CONFIG_DELAY = 86_400;

    // What the members hold in each vault after `setUp`: 200 ETH of deposits, so the percentage
    // caps of a window that opens on them are 40 ETH per transaction, 50 ETH per block and 100
    // ETH per window.
    uint256 internal constant WHALE_DEPOSIT = 150 ether;
    uint256 internal constant ALICE_DEPOSIT = 30 ether;
    uint256 internal constant BOB_DEPOSIT = 20 ether;
    uint256 internal constant TVL = 200 ether;
    uint256 internal constant FEE_BPS = 50;

    bytes32 internal constant SCOPE_WITHDRAW = "withdrawals";
    bytes32 internal constant SCOPE_DEPOSIT = "deposits";
    bytes32 internal constant SCOPE_ADMIN = "admin";

    uint256 internal governanceKey;
    uint256 internal attesterKey;
    uint256 internal verdictKey;
    uint256 internal guardianKey;
    uint256 internal spareKey;

    address internal governance;
    address internal attester;
    address internal verdictSigner;
    address internal guardian;
    address internal alice;
    address internal bob;
    address internal whale;
    address internal attacker;
    address internal routerOperator;
    address internal spare;
    address internal feeRecipient = makeAddr("feeRecipient");
    address internal stranger = makeAddr("stranger");

    OpenVault internal open;
    GuardedVault internal vault;

    uint256 private _nextNonce = 1;

    function setUp() public virtual {
        vm.warp(START_TIME);
        vm.roll(START_BLOCK);

        governanceKey = _key(0, "governance");
        attesterKey = _key(1, "attester");
        verdictKey = _key(2, "verdictSigner");
        guardianKey = _key(3, "guardian");
        spareKey = _key(9, "spare");
        governance = vm.addr(governanceKey);
        attester = vm.addr(attesterKey);
        verdictSigner = vm.addr(verdictKey);
        guardian = vm.addr(guardianKey);
        alice = vm.addr(_key(4, "alice"));
        bob = vm.addr(_key(5, "bob"));
        whale = vm.addr(_key(6, "whale"));
        attacker = vm.addr(_key(7, "attacker"));
        routerOperator = vm.addr(_key(8, "routerOperator"));
        spare = vm.addr(spareKey);

        address[6] memory funded = [alice, bob, whale, attacker, routerOperator, spare];
        for (uint256 i = 0; i < funded.length; ++i) {
            vm.deal(funded[i], 10_000 ether);
        }

        vm.startPrank(governance);
        open = new OpenVault(feeRecipient);
        vault = new GuardedVault(feeRecipient, _roles(), _config(), CONFIG_DELAY);
        vm.stopPrank();

        _seed(VaultCore(address(open)));
        _seed(VaultCore(address(vault)));
        // The first deposit opened the guard's first outflow window on an empty vault, so until
        // that window ends every cap is the floor. The tests start in the window after it, whose
        // base is the 200 ETH of deposits: its first guarded call opens it. Moving on also takes
        // the deposits out of the current block (round trip ban) and out of the current window
        // (inflow credit).
        _nextWindow();
    }

    function _key(uint32 index, string memory label) private returns (uint256 key) {
        key = vm.deriveKey(DEV_MNEMONIC, index);
        vm.label(vm.addr(key), label);
    }

    function _seed(VaultCore target) internal {
        vm.prank(whale);
        target.deposit{value: WHALE_DEPOSIT}();
        vm.prank(alice);
        target.deposit{value: ALICE_DEPOSIT}();
        vm.prank(bob);
        target.deposit{value: BOB_DEPOSIT}();
    }

    function _nextBlock() internal {
        vm.roll(vm.getBlockNumber() + 1);
        vm.warp(vm.getBlockTimestamp() + 12);
    }

    /// @dev Moves past the end of any outflow window of the demo configuration that is open now
    ///      (and into a new block). The next guarded call opens a new window on what the
    ///      contract holds then.
    function _nextWindow() internal {
        vm.roll(vm.getBlockNumber() + 1);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
    }

    // ------------------------------------------------------------------ configuration

    function _config() internal pure returns (IBreachZeroGuard.GuardConfig memory) {
        return IBreachZeroGuard.GuardConfig({
            enabled: true,
            banSameBlockRoundTrip: true,
            txCapBps: TX_CAP_BPS,
            blockCapBps: BLOCK_CAP_BPS,
            windowCapBps: WINDOW_CAP_BPS,
            windowSeconds: WINDOW,
            holdDelay: HOLD_DELAY,
            forcedHoldDelay: FORCED_HOLD_DELAY,
            maxPauseDuration: MAX_PAUSE,
            pauseCooldown: PAUSE_COOLDOWN,
            attestThreshold: T1,
            holdThreshold: T2,
            capFloor: CAP_FLOOR,
            capCeiling: 0
        });
    }

    function _roles() internal view returns (IBreachZeroGuard.GuardRoles memory roles) {
        roles.governance = governance;
        roles.verdictSigner = verdictSigner;
        roles.guardian = guardian;
        roles.attesters = new address[](1);
        roles.attesters[0] = attester;
        roles.attesterQuorum = 1;
    }

    /// @dev Schedules `config` and `roles` on `guard`, waits out the delay and applies them.
    function _reconfigure(
        IBreachZeroGuard guard,
        IBreachZeroGuard.GuardConfig memory config,
        IBreachZeroGuard.GuardRoles memory roles
    ) internal {
        vm.prank(guard.guardRoles().governance);
        guard.scheduleConfig(config, roles);
        vm.warp(vm.getBlockTimestamp() + guard.configDelay());
        vm.roll(vm.getBlockNumber() + 1);
        guard.applyConfig(config, roles);
    }

    // ------------------------------------------------------------------ verdicts

    /// @dev The verdict signer approves hold `id` of `guard`, naming it by its digest. The digest
    ///      is read first: `vm.prank` and `vm.expectRevert` apply to the very next call.
    function _approveHold(IBreachZeroGuard guard, uint256 id) internal {
        bytes32 digest = guard.holdDigest(id);
        vm.prank(verdictSigner);
        guard.approveHold(id, digest);
    }

    /// @dev The verdict signer cancels hold `id` of `guard`.
    function _cancelHold(IBreachZeroGuard guard, uint256 id, bytes32 reason) internal {
        bytes32 digest = guard.holdDigest(id);
        vm.prank(verdictSigner);
        guard.cancelHold(id, reason, digest);
    }

    // ------------------------------------------------------------------ attestations

    function _attestation(address target, address account, bytes memory data, uint256 value)
        internal
        returns (IBreachZeroGuard.Attestation memory)
    {
        return IBreachZeroGuard.Attestation({
            account: account,
            target: target,
            selector: bytes4(data),
            callDataHash: keccak256(data),
            value: value,
            nonce: _nextNonce++,
            deadline: uint64(vm.getBlockTimestamp() + 300),
            maxBlock: uint64(vm.getBlockNumber() + 20)
        });
    }

    /// @dev The EIP-712 digest, computed here from the documented type strings.
    function _digest(IBreachZeroGuard.Attestation memory att) internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("BreachZeroGuard"), keccak256("1"), block.chainid, att.target)
        );
        return _digestFor(att, domain);
    }

    function _digestFor(IBreachZeroGuard.Attestation memory att, bytes32 domain) internal pure returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                ATTESTATION_TYPEHASH,
                att.account,
                att.target,
                att.selector,
                att.callDataHash,
                att.value,
                att.nonce,
                att.deadline,
                att.maxBlock
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    /// @dev An attestation for `account` calling `target` with `data` and `value`, signed by the
    ///      default attester.
    function _attest(address target, address account, bytes memory data, uint256 value)
        internal
        returns (IBreachZeroGuard.Attestation memory att, bytes memory signature)
    {
        att = _attestation(target, account, data, value);
        signature = _sign(attesterKey, _digest(att));
    }

    /// @dev `account` makes the guarded call `data` on `target` through `attestedCall`.
    function _attestedCall(address target, address account, bytes memory data, uint256 value)
        internal
        returns (bytes memory)
    {
        (IBreachZeroGuard.Attestation memory att, bytes memory signature) = _attest(target, account, data, value);
        vm.prank(account);
        return IBreachZeroGuard(target).attestedCall{value: value}(att, signature, data);
    }

    function _withdrawData(uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeCall(VaultCore.withdraw, (amount));
    }

    function _fee(uint256 amount) internal pure returns (uint256) {
        return (amount * FEE_BPS) / 10_000;
    }
}
