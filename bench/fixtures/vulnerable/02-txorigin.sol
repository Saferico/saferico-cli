// SPDX-License-Identifier: MIT
// @bench-expect: access_control
pragma solidity 0.8.24;

/// Planted flaw: authorization checks tx.origin, so any contract that tricks
/// the owner into calling it can act as the owner.
contract OriginVault {
    address public owner;
    mapping(address => uint256) public balances;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function drain(address to) external {
        require(tx.origin == owner, "not owner");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "send failed");
    }
}
