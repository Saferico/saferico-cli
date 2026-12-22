// SPDX-License-Identifier: MIT
// @bench-expect: none
pragma solidity 0.8.24;

/// Gas-saving loop increment inside unchecked: safe, and everywhere in real code.
contract Batch {
    address public immutable owner;
    mapping(address => uint256) public points;

    event Awarded(address indexed who, uint256 amount);

    constructor() {
        owner = msg.sender;
    }

    function award(address[] calldata who, uint256 amount) external {
        require(msg.sender == owner, "owner");
        require(who.length <= 100, "too many");
        for (uint256 i = 0; i < who.length; ) {
            points[who[i]] += amount;
            emit Awarded(who[i], amount);
            unchecked { ++i; }
        }
    }
}
