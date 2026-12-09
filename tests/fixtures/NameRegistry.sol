// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Small fixture for harness tests: setPrice is missing its owner check.
contract NameRegistry {
    address public owner;
    uint256 public price = 1 ether;
    mapping(bytes32 => address) public holder;

    constructor() {
        owner = msg.sender;
    }

    function register(bytes32 name) external payable {
        require(msg.value >= price, "price");
        require(holder[name] == address(0), "taken");
        holder[name] = msg.sender;
    }

    function withdraw() external {
        require(msg.sender == owner, "not owner");
        payable(owner).transfer(address(this).balance);
    }

    function setPrice(uint256 p) external {
        price = p;
    }
}
