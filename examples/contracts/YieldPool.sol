// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title YieldPool (intentionally flawed demo contract)
/// @notice Stake ETH and earn 1% per day, paid from a reward reserve the owner funds.
///         Contains deliberate business-logic and accounting flaws for demonstrating
///         BreachZero. DO NOT DEPLOY.
contract YieldPool {
    address public owner;
    uint256 public constant DAILY_RATE_BPS = 100; // 1% per day

    mapping(address => uint256) public stakeOf;
    mapping(address => uint256) public lastAccrual;
    uint256 public totalStaked;
    uint256 public rewardReserve;

    event Staked(address indexed user, uint256 amount);
    event Claimed(address indexed user, uint256 reward);
    event Unstaked(address indexed user, uint256 amount);

    constructor() {
        owner = msg.sender;
    }

    function fundRewards() external payable {
        rewardReserve += msg.value;
    }

    function stake() external payable {
        require(msg.value > 0, "zero stake");
        if (stakeOf[msg.sender] == 0) {
            lastAccrual[msg.sender] = block.timestamp;
        }
        stakeOf[msg.sender] += msg.value;
        totalStaked += msg.value;
        emit Staked(msg.sender, msg.value);
    }

    /// @notice Rewards accrued since the last claim, at 1% of the stake per day.
    function pendingReward(address user) public view returns (uint256) {
        return (stakeOf[user] * (block.timestamp - lastAccrual[user]) * DAILY_RATE_BPS) / (10_000 * 1 days);
    }

    function claim() public {
        uint256 reward = pendingReward(msg.sender);
        lastAccrual[msg.sender] = block.timestamp;
        if (reward == 0) return;
        (bool ok, ) = msg.sender.call{value: reward}("");
        require(ok, "reward transfer failed");
        emit Claimed(msg.sender, reward);
    }

    function unstake(uint256 amount) external {
        require(stakeOf[msg.sender] >= amount, "insufficient stake");
        claim();
        stakeOf[msg.sender] -= amount;
        totalStaked -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "unstake transfer failed");
        emit Unstaked(msg.sender, amount);
    }
}
