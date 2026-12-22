// SPDX-License-Identifier: MIT
// @bench-expect: front_running
pragma solidity 0.8.24;

/// Planted flaw: the owner can lower the reward in a transaction mined just
/// before the hunter's claim, and the hunter gets whatever is there.
contract Bounty {
    address public immutable owner;
    uint256 public reward;
    bool public claimed;

    constructor() { owner = msg.sender; }

    function fund() external payable {
        require(msg.sender == owner, "owner");
        reward = msg.value;
    }

    function claim(uint256 proof) external {
        require(!claimed && proof % 7 == 3, "no");
        claimed = true;
        payable(msg.sender).transfer(reward);
    }
}
