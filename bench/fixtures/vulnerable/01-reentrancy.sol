// SPDX-License-Identifier: MIT
// @bench-expect: reentrancy
pragma solidity 0.8.24;

/// Planted flaw: withdraw() sends ether before it zeroes the balance, so a
/// contract that re-enters drains the pot.
contract EtherBank {
    mapping(address => uint256) public balanceOf;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balanceOf[msg.sender] = 0;
    }
}
