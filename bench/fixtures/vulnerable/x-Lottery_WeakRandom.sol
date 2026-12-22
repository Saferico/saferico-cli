// SPDX-License-Identifier: MIT
// @bench-expect: bad_randomness
pragma solidity 0.8.24;

/// The winner is computed from values a miner or a calling contract can predict.
contract Lottery {
    address[] public players;
    address public immutable owner;

    constructor() {
        owner = msg.sender;
    }

    function enter() external payable {
        require(msg.value == 0.01 ether, "price");
        players.push(msg.sender);
    }

    function draw() external {
        require(msg.sender == owner, "owner");
        uint256 r = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao, players.length)));
        address winner = players[r % players.length];
        delete players;
        (bool ok, ) = payable(winner).call{value: address(this).balance}("");
        require(ok, "pay");
    }
}
