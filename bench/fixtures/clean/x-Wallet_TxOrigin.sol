// SPDX-License-Identifier: MIT
// @bench-expect: none
pragma solidity 0.8.24;

/// Authorises with msg.sender.
contract TxOriginWallet {
    address public immutable owner;

    event Sent(address indexed to, uint256 amount);

    constructor() {
        owner = msg.sender;
    }

    receive() external payable {}

    function sendTo(address payable to, uint256 amount) external {
        require(msg.sender == owner, "not owner");
        require(to != address(0), "zero");
        emit Sent(to, amount);
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "failed");
    }
}
