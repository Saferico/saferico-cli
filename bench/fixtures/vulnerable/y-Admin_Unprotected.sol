// SPDX-License-Identifier: MIT
// @bench-expect: access_control
pragma solidity 0.8.24;

/// Planted flaw: setAdmin() writes the variable every other function checks,
/// and nobody guards it. Written for round 2 of the bench, not from SmartBugs.
contract Treasury {
    address public admin;
    uint256 public limit;

    constructor() { admin = msg.sender; }

    function setLimit(uint256 l) external {
        require(msg.sender == admin, "admin");
        limit = l;
    }

    function setAdmin(address next) external {
        admin = next;
    }

    function sweep(address payable to) external {
        require(msg.sender == admin, "admin");
        to.transfer(address(this).balance);
    }

    receive() external payable {}
}
