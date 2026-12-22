// SPDX-License-Identifier: MIT
// @bench-expect: none
pragma solidity 0.8.24;

/// Fixed: outbid amounts are credited and pulled by their owner.
contract Auction {
    address public leader;
    uint256 public best;
    mapping(address => uint256) public refunds;

    function bid() external payable {
        require(msg.value > best, "low");
        if (leader != address(0)) refunds[leader] += best;
        leader = msg.sender;
        best = msg.value;
    }

    function withdrawRefund() external {
        uint256 amount = refunds[msg.sender];
        require(amount > 0, "none");
        refunds[msg.sender] = 0;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "send");
    }
}
