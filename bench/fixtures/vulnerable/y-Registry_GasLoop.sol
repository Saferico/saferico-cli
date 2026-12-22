// SPDX-License-Identifier: MIT
// @bench-expect: denial_of_service
pragma solidity 0.8.24;

/// Planted flaw: register() appends as many entries as the caller asks for,
/// and payAll() walks the whole list, so the list can be grown until payAll()
/// no longer fits in a block.
contract Registry {
    address[] public members;

    function register(uint256 copies) external {
        for (uint256 i = 0; i < copies; i++) {
            members.push(msg.sender);
        }
    }

    function count() external view returns (uint256) { return members.length; }
}
