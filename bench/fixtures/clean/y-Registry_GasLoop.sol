// SPDX-License-Identifier: MIT
// @bench-expect: none
pragma solidity 0.8.24;

/// Fixed: one entry per call and a hard cap on the list.
contract Registry {
    address[] public members;
    mapping(address => bool) public registered;
    uint256 public constant MAX = 500;

    function register(uint256 copies) external {
        require(copies <= 1, "one");
        require(!registered[msg.sender], "dup");
        require(members.length < MAX, "full");
        registered[msg.sender] = true;
        for (uint256 i = 0; i < copies; i++) {
            members.push(msg.sender);
        }
    }
}
