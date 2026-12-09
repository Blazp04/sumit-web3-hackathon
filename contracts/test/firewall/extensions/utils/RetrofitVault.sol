// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

import {IBreachZeroGuard} from "../../../../src/firewall/IBreachZeroGuard.sol";
import {DemoToken} from "../../../../src/firewall/demo/DemoToken.sol";
import {IFirewallInvariantModule} from "../../../../src/firewall/extensions/IFirewallInvariantModule.sol";

/// @notice CONTROLLED TEST FIXTURE. An upgradeable (UUPS) savings vault that stands for a
///         contract deployed long before the firewall existed: it knows nothing about the guard,
///         it is initialised, and its state starts at storage slot 0.
/// @dev The business logic is that of the demo `VaultCore`, with the same three deliberate
///      defects, plus a fourth one that only a proxied contract can have:
///
///      1. `withdraw` pays before it reduces the balance and reduces it unchecked (reentrancy).
///      2. `claimLoyaltyRebate` pays out of the pool without booking the payment.
///      3. `setFeeRecipient` has no access control.
///      4. `emergencyMigrate` rewrites the proxy's implementation slot with no access control.
contract RetrofitVaultLogic is Initializable, UUPSUpgradeable {
    uint256 public constant MAX_FEE_BPS = 1_000;
    uint256 public constant REBATE_BPS = 100;
    uint256 internal constant BPS = 10_000;
    /// @dev The ERC-1967 implementation slot.
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    address public owner; // slot 0
    address public feeRecipient; // slot 1
    uint256 public feeBps; // slot 2
    mapping(address => uint256) public balanceOf; // slot 3
    uint256 public totalDeposits; // slot 4

    event Deposited(address indexed member, uint256 amount);
    event Withdrawn(address indexed member, uint256 amount, uint256 fee);
    event RebateClaimed(address indexed member, uint256 amount);
    event FeeRecipientChanged(address indexed previous, address indexed next);
    event FeeChanged(uint256 previous, uint256 next);
    event Donated(address indexed from, uint256 amount);

    error NotOwner();
    error ZeroAmount();
    error InsufficientBalance();
    error FeeTooHigh();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_, address feeRecipient_) external initializer {
        owner = owner_;
        feeRecipient = feeRecipient_;
        feeBps = 50;
    }

    function deposit() external payable {
        if (msg.value == 0) revert ZeroAmount();
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @dev DELIBERATE DEFECT 1.
    function withdraw(uint256 amount) external {
        if (amount == 0) revert ZeroAmount();
        if (balanceOf[msg.sender] < amount) revert InsufficientBalance();
        uint256 fee = (amount * feeBps) / BPS;
        emit Withdrawn(msg.sender, amount, fee);
        _send(feeRecipient, fee);
        _send(msg.sender, amount - fee);
        unchecked {
            balanceOf[msg.sender] -= amount;
            totalDeposits -= amount;
        }
    }

    /// @dev DELIBERATE DEFECT 2.
    function claimLoyaltyRebate() external returns (uint256 rebate) {
        rebate = (balanceOf[msg.sender] * REBATE_BPS) / BPS;
        if (rebate == 0) revert ZeroAmount();
        emit RebateClaimed(msg.sender, rebate);
        _send(msg.sender, rebate);
    }

    /// @dev DELIBERATE DEFECT 3: missing `onlyOwner`.
    function setFeeRecipient(address next) external {
        emit FeeRecipientChanged(feeRecipient, next);
        feeRecipient = next;
    }

    function setFee(uint256 bps) external onlyOwner {
        if (bps > MAX_FEE_BPS) revert FeeTooHigh();
        emit FeeChanged(feeBps, bps);
        feeBps = bps;
    }

    /// @dev DELIBERATE DEFECT 4: anyone can point the proxy at any code.
    function emergencyMigrate(address newImplementation) external {
        assembly ("memory-safe") {
            sstore(IMPLEMENTATION_SLOT, newImplementation)
        }
    }

    /// @notice What the logic sees as its caller and as itself.
    function whoAmI() external view returns (address caller, address self) {
        return (msg.sender, address(this));
    }

    function version() external pure virtual returns (string memory) {
        return "v1";
    }

    /// @dev A plain ETH transfer is a donation to the pool.
    receive() external payable {
        emit Donated(msg.sender, msg.value);
    }

    function _authorizeUpgrade(address) internal view override onlyOwner {}

    function _send(address to, uint256 amount) internal {
        if (amount == 0) return;
        (bool ok, bytes memory reason) = to.call{value: amount}("");
        if (!ok) {
            if (reason.length == 0) revert TransferFailed();
            assembly ("memory-safe") {
                revert(add(reason, 0x20), mload(reason))
            }
        }
    }
}

/// @notice CONTROLLED TEST FIXTURE. The next version of the vault logic: one appended state
///         variable, a migration step and a function that pays out a token.
contract RetrofitVaultLogicV2 is RetrofitVaultLogic {
    uint256 public migratedAt; // slot 5
    address public migratedBy; // slot 6

    error MigrationRefused();

    /// @dev The setup call of the upgrade.
    function migrate(bool refuse) external {
        if (refuse) revert MigrationRefused();
        migratedAt = block.timestamp;
        migratedBy = msg.sender;
    }

    function payToken(DemoToken token, address to, uint256 amount) external onlyOwner {
        token.transfer(to, amount);
    }

    function version() external pure override returns (string memory) {
        return "v2";
    }
}

/// @notice CONTROLLED TEST FIXTURE. Logic that does one thing: send everything the proxy holds
///         to an address. It stands for "whatever the holder of the upgrade power decides to run".
contract SweepLogic {
    function sweep(address payable to) external {
        (bool ok,) = to.call{value: address(this).balance}("");
        require(ok);
    }
}

/// @notice The getters of the vault the invariant module reads.
interface IRetrofitVaultView {
    function owner() external view returns (address);
    function feeRecipient() external view returns (address);
    function totalDeposits() external view returns (uint256);
}

/// @notice TEST FIXTURE. The invariant module an audit of `RetrofitVaultLogic` would produce:
///         the same two post-conditions `GuardedVault` compiles in.
/// @dev No storage and no owner: its answers depend only on the protected contract's state.
///
///      - `solvency`    the ETH balance covers `totalDeposits`;
///      - `admin-auth`  `owner` and `feeRecipient` only change in a call made by the address that
///                      was the owner before the call.
contract RetrofitVaultInvariants is IFirewallInvariantModule {
    bytes32 public constant INV_SOLVENCY = "solvency";
    bytes32 public constant INV_ADMIN_AUTH = "admin-auth";

    function snapshot(address target, address, bytes4, bytes calldata, uint256) external view returns (bytes memory) {
        IRetrofitVaultView vault = IRetrofitVaultView(target);
        return abi.encode(vault.owner(), vault.feeRecipient());
    }

    function check(address target, address caller, bytes4, bytes calldata, uint256, bytes calldata pre) external view {
        (address ownerBefore, address feeRecipientBefore) = abi.decode(pre, (address, address));
        IRetrofitVaultView vault = IRetrofitVaultView(target);
        if ((vault.owner() != ownerBefore || vault.feeRecipient() != feeRecipientBefore) && caller != ownerBefore) {
            revert IBreachZeroGuard.InvariantViolated(INV_ADMIN_AUTH);
        }
        if (target.balance < vault.totalDeposits()) revert IBreachZeroGuard.InvariantViolated(INV_SOLVENCY);
    }
}

/// @notice TEST FIXTURE. A module that tries to write: its `snapshot` is declared `view` in the
///         interface the firewall calls it through, but the code behind it stores a value.
contract WritingModule {
    uint256 public writes;

    function snapshot(address, address, bytes4, bytes calldata, uint256) external returns (bytes memory) {
        ++writes;
        return "";
    }

    function check(address, address, bytes4, bytes calldata, uint256, bytes calldata) external view {}
}
