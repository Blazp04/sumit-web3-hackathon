// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title VaultCore
/// @notice CONTROLLED TEST FIXTURE. Do not deploy outside a local development chain.
/// @dev A small community savings vault: members deposit ETH, withdraw it minus a fee, and can
///      claim a loyalty rebate. It is the business logic of the two demo twins of the BreachZero
///      contract firewall: `OpenVault` runs it as it is, `GuardedVault` runs the very same code
///      behind `BreachZeroGuard`. The twins differ only in what the two virtual modifiers below
///      do, so whatever the guard stops, it stops without a single line of this file changing.
///
///      The contract contains three deliberate, documented defects:
///
///      1. `withdraw` pays out before it updates the balance, and does the subtraction in an
///         `unchecked` block (a "gas optimisation"). A recipient that calls back into `withdraw`
///         is paid again and again from other members' deposits, and the wrapped subtraction
///         does not revert when the calls unwind.
///      2. `claimLoyaltyRebate` pays out of the shared pool without booking the payment against
///         any liability and without limiting repeated claims.
///      3. `setFeeRecipient` has no access control.
abstract contract VaultCore {
    uint256 public constant MAX_FEE_BPS = 1_000;
    uint256 public constant REBATE_BPS = 100;
    uint256 internal constant BPS = 10_000;

    /// @notice Scope of everything that takes ETH out: withdrawals, rebates, held withdrawals.
    bytes32 public constant SCOPE_WITHDRAW = "withdrawals";
    bytes32 public constant SCOPE_DEPOSIT = "deposits";
    /// @notice Scope of the administrative functions.
    bytes32 public constant SCOPE_ADMIN = "admin";

    address public owner;
    address public feeRecipient;
    uint256 public feeBps = 50;

    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposits;

    event Deposited(address indexed member, uint256 amount);
    event Withdrawn(address indexed member, uint256 amount, uint256 fee);
    event RebateClaimed(address indexed member, uint256 amount);
    event FeeRecipientChanged(address indexed previous, address indexed next);
    event FeeChanged(uint256 previous, uint256 next);

    error NotOwner();
    error ZeroAmount();
    error InsufficientBalance();
    error FeeTooHigh();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    /// @dev Protection of a function that can move assets. Nothing here; the guarded twin
    ///      overrides it.
    modifier protect(bytes32 scope) virtual {
        _;
    }

    /// @dev Protection of an administrative function. Nothing here; the guarded twin overrides it.
    modifier protectPrivileged(bytes32 scope) virtual {
        _;
    }

    constructor(address feeRecipient_) {
        owner = msg.sender;
        feeRecipient = feeRecipient_;
    }

    function deposit() external payable protect(SCOPE_DEPOSIT) {
        if (msg.value == 0) revert ZeroAmount();
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Withdraws `amount` of the caller's deposit; `feeBps` of it goes to the fee recipient.
    /// @dev DELIBERATE DEFECT 1: the ETH leaves before the balance is reduced, and the reduction
    ///      is unchecked. See the contract notes.
    function withdraw(uint256 amount) external protect(SCOPE_WITHDRAW) {
        if (amount == 0) revert ZeroAmount();
        if (balanceOf[msg.sender] < amount) revert InsufficientBalance();
        uint256 fee = (amount * feeBps) / BPS;
        emit Withdrawn(msg.sender, amount, fee);
        _send(feeRecipient, fee);
        _send(msg.sender, amount - fee);
        // "Cannot underflow: checked above." It can, once the recipient has called back in.
        unchecked {
            balanceOf[msg.sender] -= amount;
            totalDeposits -= amount;
        }
    }

    /// @notice Pays the caller a 1% loyalty rebate on their deposit.
    /// @dev DELIBERATE DEFECT 2: the rebate leaves the pool, but neither `totalDeposits` nor any
    ///      member balance is reduced, and nothing records that the caller already claimed.
    function claimLoyaltyRebate() external protect(SCOPE_WITHDRAW) returns (uint256 rebate) {
        rebate = (balanceOf[msg.sender] * REBATE_BPS) / BPS;
        if (rebate == 0) revert ZeroAmount();
        emit RebateClaimed(msg.sender, rebate);
        _send(msg.sender, rebate);
    }

    /// @dev DELIBERATE DEFECT 3: missing `onlyOwner`.
    function setFeeRecipient(address next) external protectPrivileged(SCOPE_ADMIN) {
        emit FeeRecipientChanged(feeRecipient, next);
        feeRecipient = next;
    }

    function setFee(uint256 bps) external onlyOwner protectPrivileged(SCOPE_ADMIN) {
        if (bps > MAX_FEE_BPS) revert FeeTooHigh();
        emit FeeChanged(feeBps, bps);
        feeBps = bps;
    }

    /// @dev Sends ETH and passes the recipient's own revert data on when it has any, so a caller
    ///      sees why a payment was refused and not only that it was.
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
