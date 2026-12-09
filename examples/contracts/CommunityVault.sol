// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title CommunityVault (intentionally vulnerable demo contract)
/// @notice Members deposit ETH, earn a share of protocol fees, and withdraw.
///         This contract contains deliberate security bugs for demonstrating BreachZero.
///         DO NOT DEPLOY.
contract CommunityVault {
    address public owner;
    address public feeRecipient;
    uint256 public feeBps = 50; // 0.5% withdrawal fee
    bool public paused;

    mapping(address => uint256) public balances;
    uint256 public totalDeposits;

    event Deposited(address indexed user, uint256 amount);
    event Withdrawn(address indexed user, uint256 amount, uint256 fee);
    event FeeRecipientChanged(address indexed previous, address indexed next);
    event OwnershipTransferred(address indexed previous, address indexed next);
    event Paused(address account);

    constructor() {
        owner = msg.sender;
        feeRecipient = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier whenNotPaused() {
        require(!paused, "paused");
        _;
    }

    function deposit() external payable whenNotPaused {
        require(msg.value > 0, "zero deposit");
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Withdraw `amount` of your own deposit, minus the fee.
    function withdraw(uint256 amount) external whenNotPaused {
        require(balances[msg.sender] >= amount, "insufficient balance");
        uint256 fee = (amount * feeBps) / 10_000;

        (bool ok, ) = msg.sender.call{value: amount - fee}("");
        require(ok, "transfer failed");
        (bool feeOk, ) = feeRecipient.call{value: fee}("");
        require(feeOk, "fee transfer failed");

        balances[msg.sender] -= amount;
        totalDeposits -= amount;
        emit Withdrawn(msg.sender, amount, fee);
    }

    function setFeeRecipient(address next) external {
        emit FeeRecipientChanged(feeRecipient, next);
        feeRecipient = next;
    }

    function setFee(uint256 bps) external onlyOwner {
        require(bps <= 1_000, "fee too high");
        feeBps = bps;
    }

    function transferOwnership(address next) external {
        require(tx.origin == owner, "not owner");
        emit OwnershipTransferred(owner, next);
        owner = next;
    }

    function pause() external onlyOwner {
        paused = true;
        emit Paused(msg.sender);
    }

    /// @notice Owner can recover ETH sent to the contract by mistake (not member funds).
    function sweepExcess(address to) external onlyOwner {
        uint256 excess = address(this).balance - totalDeposits;
        (bool ok, ) = to.call{value: excess}("");
        require(ok, "sweep failed");
    }

    receive() external payable {}
}
