// SPDX-License-Identifier: MIT
// @bench-expect: bad_randomness|time_manipulation
pragma solidity 0.8.24;

/// Planted flaw: the winner is drawn from block values the miner and every
/// caller can see and influence.
contract Lottery {
    address[] public players;
    uint256 public pot;

    function enter() external payable {
        require(msg.value == 1 ether, "one ether");
        players.push(msg.sender);
        pot += msg.value;
    }

    function draw() external returns (address winner) {
        require(players.length > 1, "not enough players");
        uint256 seed = uint256(keccak256(abi.encodePacked(block.prevrandao, block.timestamp, players.length)));
        winner = players[seed % players.length];
        pot = 0;
        players = new address[](0);
    }
}
