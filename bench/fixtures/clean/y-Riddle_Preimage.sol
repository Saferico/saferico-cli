// SPDX-License-Identifier: MIT
// @bench-expect: none
pragma solidity 0.8.24;

/// Fixed: commit-reveal; the commitment binds the answer to the solver.
contract Riddle {
    bytes32 public immutable answerHash;
    bool public solved;
    mapping(address => bytes32) public commits;
    mapping(address => uint256) public committedAt;

    constructor(bytes32 h) payable { answerHash = h; }

    function commit(bytes32 c) external {
        commits[msg.sender] = c;
        committedAt[msg.sender] = block.number;
    }

    function reveal(string calldata answer, bytes32 salt) external {
        require(!solved, "done");
        require(block.number > committedAt[msg.sender], "same block");
        require(commits[msg.sender] == keccak256(abi.encode(answer, salt, msg.sender)), "commit");
        require(keccak256(bytes(answer)) == answerHash, "wrong");
        solved = true;
        (bool ok, ) = payable(msg.sender).call{value: address(this).balance}("");
        require(ok, "send");
    }
}
