// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title DemoCommunityVault
/// @notice CONTROLLED TEST FIXTURE. Do not deploy outside a local development chain.
/// @dev A small community savings vault: members deposit ETH, withdraw it minus a fee, and can
///      claim a loyalty rebate. It is the demonstration target of the BreachZero ZK pipeline and
///      contains two deliberate, documented defects so that a registered invariant can be shown
///      to go from true to false through ordinary transactions:
///
///      1. `setFeeRecipient` has no access control (configuration invariant
///         `inv_feeRecipientUnchanged`).
///      2. `claimLoyaltyRebate` pays out of the shared pool without booking the payment against
///         any liability and without limiting repeated claims (accounting invariant
///         `inv_solvent`).
///
///      The contract has no immutables, so its runtime bytecode (and therefore `targetCodeHash`)
///      does not depend on constructor arguments.
contract DemoCommunityVault {
    uint256 public constant MAX_FEE_BPS = 1_000;
    uint256 public constant REBATE_BPS = 100;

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
    error FeeTooHigh();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address feeRecipient_) {
        owner = msg.sender;
        feeRecipient = feeRecipient_;
    }

    function deposit() external payable {
        if (msg.value == 0) revert ZeroAmount();
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Withdraws `amount` of the caller's deposit; `feeBps` of it goes to the fee recipient.
    function withdraw(uint256 amount) external {
        if (amount == 0) revert ZeroAmount();
        balanceOf[msg.sender] -= amount;
        totalDeposits -= amount;
        uint256 fee = (amount * feeBps) / 10_000;
        emit Withdrawn(msg.sender, amount, fee);
        _send(feeRecipient, fee);
        _send(msg.sender, amount - fee);
    }

    /// @notice Pays the caller a 1% loyalty rebate on their deposit.
    /// @dev DELIBERATE DEFECT 2: the rebate leaves the pool, but neither `totalDeposits` nor any
    ///      member balance is reduced, and nothing records that the caller already claimed.
    function claimLoyaltyRebate() external returns (uint256 rebate) {
        rebate = (balanceOf[msg.sender] * REBATE_BPS) / 10_000;
        if (rebate == 0) revert ZeroAmount();
        emit RebateClaimed(msg.sender, rebate);
        _send(msg.sender, rebate);
    }

    /// @dev DELIBERATE DEFECT 1: missing `onlyOwner`.
    function setFeeRecipient(address next) external {
        emit FeeRecipientChanged(feeRecipient, next);
        feeRecipient = next;
    }

    function setFee(uint256 bps) external onlyOwner {
        if (bps > MAX_FEE_BPS) revert FeeTooHigh();
        emit FeeChanged(feeBps, bps);
        feeBps = bps;
    }

    function _send(address to, uint256 amount) private {
        if (amount == 0) return;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }
}
