// SPDX-License-Identifier: MIT
// @bench-expect: none
pragma solidity 0.8.24;

/// Fixed: the admin hand-over is guarded and two-step.
contract Treasury {
    address public admin;
    address public pendingAdmin;
    uint256 public limit;

    event AdminProposed(address indexed next);
    event AdminChanged(address indexed previous, address indexed next);

    modifier onlyAdmin() {
        require(msg.sender == admin, "admin");
        _;
    }

    constructor() { admin = msg.sender; }

    function setLimit(uint256 l) external onlyAdmin { limit = l; }

    function proposeAdmin(address next) external onlyAdmin {
        require(next != address(0), "zero");
        pendingAdmin = next;
        emit AdminProposed(next);
    }

    function acceptAdmin() external {
        require(msg.sender == pendingAdmin, "pending");
        emit AdminChanged(admin, pendingAdmin);
        admin = pendingAdmin;
        pendingAdmin = address(0);
    }
}
