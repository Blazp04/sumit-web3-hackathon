// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title MockPriceFeed
/// @notice MOCK. A stand-in for a Chainlink price feed for the local firewall demo. Anyone can
///         set the price and the update time; it reports whatever it was last told and has no
///         connection to any oracle network.
/// @dev Implements the two functions of Chainlink's `AggregatorV3Interface` that the demo reads:
///      `decimals()` and `latestRoundData()`.
contract MockPriceFeed {
    uint8 public decimals;
    string public constant description = "MOCK demo token / ETH";

    int256 private _answer;
    uint256 private _updatedAt;
    uint80 private _roundId;

    event AnswerUpdated(int256 answer, uint256 updatedAt);

    constructor(uint8 decimals_, int256 answer_) {
        decimals = decimals_;
        _set(answer_, block.timestamp);
    }

    /// @notice Sets the price and stamps it with the current block time.
    function setAnswer(int256 answer_) external {
        _set(answer_, block.timestamp);
    }

    /// @notice Sets only the update time, to make the feed stale (or fresh) without a new price.
    function setUpdatedAt(uint256 updatedAt_) external {
        _updatedAt = updatedAt_;
        emit AnswerUpdated(_answer, updatedAt_);
    }

    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound)
    {
        return (_roundId, _answer, _updatedAt, _updatedAt, _roundId);
    }

    function _set(int256 answer_, uint256 updatedAt_) private {
        ++_roundId;
        _answer = answer_;
        _updatedAt = updatedAt_;
        emit AnswerUpdated(answer_, updatedAt_);
    }
}
