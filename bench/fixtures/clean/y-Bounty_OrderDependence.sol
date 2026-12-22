// SPDX-License-Identifier: MIT
// @bench-expect: none
pragma solidity 0.8.24;

/// Fixed: the hunter states the reward they expect, and the claim fails if it moved.
contract Bounty {
    address public immutable owner;
    uint256 public reward;
    bool public claimed;

    constructor() { owner = msg.sender; }

    function fund() external payable {
        require(msg.sender == owner, "owner");
        reward = msg.value;
    }

    function claim(uint256 proof, uint256 expectedReward) external {
        require(!claimed && proof % 7 == 3, "no");
        require(reward == expectedReward, "reward moved");
        claimed = true;
        (bool ok, ) = payable(msg.sender).call{value: expectedReward}("");
        require(ok, "send");
    }
}
