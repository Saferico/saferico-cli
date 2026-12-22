// SPDX-License-Identifier: MIT
// @bench-expect: denial_of_service
pragma solidity 0.8.24;

/// Planted flaw: distribute() loops over a list anyone can grow, so the list
/// can be pushed past the block gas limit and every payout stops.
contract Rewards {
    address[] public holders;
    mapping(address => uint256) public reward;

    function join() external {
        holders.push(msg.sender);
    }

    function distribute() external payable {
        uint256 share = msg.value / holders.length;
        for (uint256 i = 0; i < holders.length; i++) {
            reward[holders[i]] += share;
        }
    }
}
