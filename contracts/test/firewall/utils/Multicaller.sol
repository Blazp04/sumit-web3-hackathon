// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Test helper: runs several calls as ONE transaction with this contract as `msg.sender`.
/// @dev The firewall suite runs in isolation mode, where every call a test makes is its own
///      transaction. Anything that has to share a transaction (staging an attestation and then
///      using it, using it twice, splitting a withdrawal) goes through here.
contract Multicaller {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    function run(Call[] calldata calls) external payable returns (bytes[] memory results) {
        results = new bytes[](calls.length);
        for (uint256 i = 0; i < calls.length; ++i) {
            (bool ok, bytes memory result) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(result, 0x20), mload(result))
                }
            }
            results[i] = result;
        }
    }

    receive() external payable {}
}

/// @notice Test helper: an account that, when it is paid, makes one prepared call and passes a
///         revert of that call on unchanged. Used to call back into a contract mid-payment.
contract CallbackAccount {
    address public target;
    bytes public payload;
    bool public armed;

    function arm(address target_, bytes calldata payload_) external {
        target = target_;
        payload = payload_;
        armed = true;
    }

    function disarm() external {
        armed = false;
    }

    function call(address to, uint256 value, bytes calldata data) external payable returns (bytes memory) {
        (bool ok, bytes memory result) = to.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 0x20), mload(result))
            }
        }
        return result;
    }

    receive() external payable {
        if (!armed) return;
        armed = false;
        (bool ok, bytes memory result) = target.call(payload);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 0x20), mload(result))
            }
        }
    }
}
