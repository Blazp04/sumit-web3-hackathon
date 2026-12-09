// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC2771Context} from "@openzeppelin/contracts/metatx/ERC2771Context.sol";

import {BreachZeroGuard} from "../../../src/firewall/BreachZeroGuard.sol";
import {GuardHarness} from "./GuardHarness.sol";

/// @notice Test helpers that came with the independent review of the guard: the hosts and
///         accounts its proofs of concept were built on, kept so that the regression tests in
///         `Guard.review.*.t.sol` run the reviewer's scenarios and not an imitation of them.

/// @dev A gasless vault: OpenZeppelin's ERC2771Context (unmodified) for meta-transactions, and
///      the guard. Balances keyed on `_msgSender()`, a withdrawal to an address of the member's
///      choice, and a hold path. What the two concrete versions below differ in is whether the
///      host tells the guard about its sender.
abstract contract MetaVaultCore is ERC2771Context, BreachZeroGuard {
    bytes32 public constant SCOPE = "vault";

    mapping(address => uint256) public balanceOf;

    constructor(address forwarder, GuardRoles memory roles, GuardConfig memory config, uint32 configDelay_)
        ERC2771Context(forwarder)
    {
        _guardInit(roles, config, configDelay_);
    }

    function deposit() external payable guarded(SCOPE) {
        balanceOf[_msgSender()] += msg.value;
    }

    function withdrawTo(address to, uint256 amount) external guarded(SCOPE) {
        balanceOf[_msgSender()] -= amount; // checked: reverts when the member has less
        (bool ok,) = to.call{value: amount}("");
        require(ok, "send failed");
    }

    function requestWithdraw(uint256 amount) external guarded(SCOPE) returns (uint256) {
        balanceOf[_msgSender()] -= amount;
        return _openHold(SCOPE, _msgSender(), amount);
    }

    function guardScopes() public pure override returns (bytes32[] memory scopes) {
        scopes = new bytes32[](1);
        scopes[0] = SCOPE;
    }

    function _onHoldReleased(address account, uint256 amount) internal override {
        (bool ok,) = account.call{value: amount}("");
        require(ok, "send failed");
    }

    function _onHoldCancelled(address account, uint256 amount) internal override {
        balanceOf[account] += amount;
    }
}

/// @dev The host done right: the guard's two sender hooks say what `_msgSender()` says.
contract MetaVault is MetaVaultCore {
    constructor(address forwarder, GuardRoles memory roles, GuardConfig memory config, uint32 configDelay_)
        MetaVaultCore(forwarder, roles, config, configDelay_)
    {}

    function _guardActor() internal view override returns (address) {
        return _msgSender();
    }

    /// @dev Exactly the condition under which `ERC2771Context._msgSender()` reads the suffix.
    function _guardContextSuffixLength() internal view override returns (uint256) {
        uint256 length = _contextSuffixLength();
        return isTrustedForwarder(msg.sender) && msg.data.length >= length ? length : 0;
    }
}

/// @dev The host that forgot the hooks: the guard takes the forwarder for the sender and knows
///      nothing of the suffix. This is the contract of the reviewer's proof of concept.
contract NaiveMetaVault is MetaVaultCore {
    constructor(address forwarder, GuardRoles memory roles, GuardConfig memory config, uint32 configDelay_)
        MetaVaultCore(forwarder, roles, config, configDelay_)
    {}
}

/// @dev An account that can deposit and ask for a hold but cannot be paid (no receive function):
///      a contract wallet that only takes ETH through a function, a module, a misconfigured Safe.
contract NoReceive {
    function run(address to, uint256 value, bytes calldata data) external payable returns (bytes memory) {
        (bool ok, bytes memory result) = to.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 0x20), mload(result))
            }
        }
        return result;
    }
}

/// @dev The harness plus two functions of very common shapes.
///
///      `multicall` runs several of the contract's own functions by delegatecall inside one
///      call. Every item sees the `msg.value` of the outer call: the classic way to have one
///      payment counted several times.
///
///      `depositAndPay` pulls the guarded token from the caller, credits it, and pays the
///      guarded token out to an address (a zap, a migrate, a deposit-and-claim).
contract BatchingHarness is GuardHarness {
    constructor() payable {}

    function multicall(bytes[] calldata calls) external payable returns (bytes[] memory results) {
        results = new bytes[](calls.length);
        for (uint256 i = 0; i < calls.length; ++i) {
            (bool ok, bytes memory result) = address(this).delegatecall(calls[i]);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(result, 0x20), mload(result))
                }
            }
            results[i] = result;
        }
    }

    /// @dev Credits `msg.value` to the caller and opens no hold: a deposit.
    function deposit() external payable guarded(SCOPE) {
        credited[msg.sender] += msg.value;
    }

    /// @dev Pays the caller out of what it was credited.
    function withdraw(uint256 amount) external guarded(SCOPE) {
        credited[msg.sender] -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }

    /// @dev Opens a hold for `account` although the caller is somebody else.
    function holdTo(address account, uint256 amount) external guarded(SCOPE) returns (uint256) {
        return _openHold(SCOPE, account, amount);
    }

    function depositAndPay(uint256 amountIn, address to, uint256 amountOut) external guarded(SCOPE) {
        assetToken.transferFrom(msg.sender, address(this), amountIn);
        credited[msg.sender] += amountIn;
        assetToken.transfer(to, amountOut);
    }
}

/// @dev A host that declares it has no hold path (as the proxy retrofit does), with the harness's
///      `hold` functions still there to show what happens if such a host opened one anyway.
contract NoHoldsHarness is GuardHarness {
    constructor() payable {}

    function _guardHasHolds() internal pure override returns (bool) {
        return false;
    }
}

/// @dev When it is paid, tries every prepared call on the target and records how each one ended.
///      It never reverts itself, so the outer call completes and the record survives.
contract Reenterer {
    address public target;
    bytes[] public payloads;
    bytes4[] public outcomes; // 0xffffffff = the call went through
    bool public armed;

    function arm(address target_, bytes[] calldata payloads_) external {
        target = target_;
        delete payloads;
        delete outcomes;
        for (uint256 i = 0; i < payloads_.length; ++i) {
            payloads.push(payloads_[i]);
        }
        armed = true;
    }

    function outcomeCount() external view returns (uint256) {
        return outcomes.length;
    }

    function run(address to, uint256 value, bytes calldata data) external payable {
        (bool ok, bytes memory result) = to.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 0x20), mload(result))
            }
        }
    }

    receive() external payable {
        if (!armed) return;
        armed = false;
        for (uint256 i = 0; i < payloads.length; ++i) {
            (bool ok, bytes memory result) = target.call(payloads[i]);
            outcomes.push(ok ? bytes4(0xffffffff) : bytes4(result));
        }
    }
}

/// @dev Destroys itself and forces its balance into `to`.
contract Bomb {
    constructor(address payable to) payable {
        selfdestruct(to);
    }
}

/// @dev When paid, forces `giveBack` wei back into the payer (a donation: nobody is credited).
contract Donor {
    uint256 public giveBack;

    function setGiveBack(uint256 amount) external {
        giveBack = amount;
    }

    function run(address to, uint256 value, bytes calldata data) external payable {
        (bool ok, bytes memory result) = to.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 0x20), mload(result))
            }
        }
    }

    receive() external payable {
        if (giveBack != 0) new Bomb{value: giveBack}(payable(msg.sender));
    }
}
