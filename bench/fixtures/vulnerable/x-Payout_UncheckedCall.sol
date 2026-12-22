// SPDX-License-Identifier: MIT
// @bench-expect: unchecked_low_level_calls
pragma solidity 0.8.24;

/// The payout's return value is ignored: a failed send still marks the claim paid.
contract Payout {
    address public immutable owner;
    mapping(address => uint256) public owed;
    mapping(address => bool) public paid;

    constructor() {
        owner = msg.sender;
    }

    function credit(address who, uint256 amount) external payable {
        require(msg.sender == owner, "owner");
        owed[who] += amount;
    }

    function claim() external {
        require(!paid[msg.sender], "paid");
        paid[msg.sender] = true;
        payable(msg.sender).call{value: owed[msg.sender]}("");
    }
}
