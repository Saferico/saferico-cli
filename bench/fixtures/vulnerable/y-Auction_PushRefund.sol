// SPDX-License-Identifier: MIT
// @bench-expect: denial_of_service
pragma solidity 0.8.24;

/// Planted flaw: the previous leader is refunded inside bid(). A leader that
/// is a contract rejecting ether makes every later bid revert, and wins.
contract Auction {
    address public leader;
    uint256 public best;

    function bid() external payable {
        require(msg.value > best, "low");
        if (leader != address(0)) {
            payable(leader).transfer(best);
        }
        leader = msg.sender;
        best = msg.value;
    }
}
