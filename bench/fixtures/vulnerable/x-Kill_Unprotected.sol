// SPDX-License-Identifier: MIT
// @bench-expect: access_control
pragma solidity 0.8.19;

/// Anyone can destroy the contract and take its balance.
contract Killable {
    address public owner;

    constructor() payable {
        owner = msg.sender;
    }

    function kill() public returns (bool) {
        selfdestruct(payable(msg.sender));
        return true;
    }
}
