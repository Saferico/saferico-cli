// SPDX-License-Identifier: MIT
// @bench-expect: access_control
pragma solidity 0.8.24;

/// Planted flaw: anyone can destroy the contract and take its balance.
contract Ephemeral {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    receive() external payable {}

    function destroy() external {
        selfdestruct(payable(msg.sender));
    }
}
