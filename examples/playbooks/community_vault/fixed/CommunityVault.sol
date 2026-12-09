// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title CommunityVault (remediated)
/// @notice Members deposit ETH, earn a share of protocol fees, and withdraw.
contract CommunityVault {
    address public owner;
    address public feeRecipient;
    uint256 public feeBps = 50; // 0.5% withdrawal fee
    bool public paused;

    mapping(address => uint256) public balances;
    uint256 public totalDeposits;
    /// Fees the recipient could not receive; held here until claimFees() is called.
    uint256 public pendingFees;

    uint256 private _entered = 1;

    event Deposited(address indexed user, uint256 amount);
    event Withdrawn(address indexed user, uint256 amount, uint256 fee);
    event FeeRecipientChanged(address indexed previous, address indexed next);
    event OwnershipTransferred(address indexed previous, address indexed next);
    event FeesAccrued(uint256 amount);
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

    modifier nonReentrant() {
        require(_entered == 1, "reentrant call");
        _entered = 2;
        _;
        _entered = 1;
    }

    function deposit() external payable whenNotPaused {
        require(msg.value > 0, "zero deposit");
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Withdraw `amount` of your own deposit, minus the fee.
    function withdraw(uint256 amount) external whenNotPaused nonReentrant {
        require(balances[msg.sender] >= amount, "insufficient balance");
        uint256 fee = (amount * feeBps) / 10_000;

        // Effects before interactions.
        balances[msg.sender] -= amount;
        totalDeposits -= amount;
        emit Withdrawn(msg.sender, amount, fee);

        (bool ok, ) = msg.sender.call{value: amount - fee}("");
        require(ok, "transfer failed");

        if (fee > 0) {
            // A recipient that rejects ETH must never block a member's withdrawal.
            (bool feeOk, ) = feeRecipient.call{value: fee, gas: 50_000}("");
            if (!feeOk) {
                pendingFees += fee;
                emit FeesAccrued(fee);
            }
        }
    }

    /// @notice Deliver fees that could not be pushed during a withdrawal.
    function claimFees() external nonReentrant {
        require(msg.sender == feeRecipient || msg.sender == owner, "not authorized");
        uint256 amount = pendingFees;
        pendingFees = 0;
        (bool ok, ) = feeRecipient.call{value: amount}("");
        require(ok, "fee claim failed");
    }

    function setFeeRecipient(address next) external onlyOwner {
        require(next != address(0), "zero address");
        emit FeeRecipientChanged(feeRecipient, next);
        feeRecipient = next;
    }

    function setFee(uint256 bps) external onlyOwner {
        require(bps <= 1_000, "fee too high");
        feeBps = bps;
    }

    function transferOwnership(address next) external onlyOwner {
        require(next != address(0), "zero address");
        emit OwnershipTransferred(owner, next);
        owner = next;
    }

    function pause() external onlyOwner {
        paused = true;
        emit Paused(msg.sender);
    }

    /// @notice Owner can recover ETH sent to the contract by mistake (not member funds or owed fees).
    function sweepExcess(address to) external onlyOwner nonReentrant {
        require(to != address(0), "zero address");
        uint256 excess = address(this).balance - totalDeposits - pendingFees;
        (bool ok, ) = to.call{value: excess}("");
        require(ok, "sweep failed");
    }

    receive() external payable {}
}
