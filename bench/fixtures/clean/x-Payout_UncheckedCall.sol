// SPDX-License-Identifier: MIT
// @bench-expect: none
pragma solidity 0.8.24;

/// Pull payment with the call result checked and state cleared first.
contract Payout {
    address public immutable owner;
    mapping(address => uint256) public owed;

    event Claimed(address indexed who, uint256 amount);

    constructor() {
        owner = msg.sender;
    }

    function credit(address who, uint256 amount) external payable {
        require(msg.sender == owner, "owner");
        require(who != address(0), "zero");
        owed[who] += amount;
    }

    function claim() external {
        uint256 amount = owed[msg.sender];
        require(amount > 0, "nothing");
        owed[msg.sender] = 0;
        emit Claimed(msg.sender, amount);
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "send failed");
    }
}
