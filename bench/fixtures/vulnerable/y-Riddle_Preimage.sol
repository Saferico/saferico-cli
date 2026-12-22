// SPDX-License-Identifier: MIT
// @bench-expect: front_running
pragma solidity 0.8.24;

/// Planted flaw: the first to submit the answer is paid; the answer sits in
/// the mempool, so a bot copies it with more gas.
contract Riddle {
    bytes32 public immutable answerHash;
    bool public solved;

    constructor(bytes32 h) payable { answerHash = h; }

    function solve(string calldata answer) external {
        require(!solved, "done");
        require(keccak256(bytes(answer)) == answerHash, "wrong");
        solved = true;
        (bool ok, ) = payable(msg.sender).call{value: address(this).balance}("");
        require(ok, "send");
    }
}
