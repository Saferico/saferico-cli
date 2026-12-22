// SPDX-License-Identifier: MIT
// @bench-expect: oracle
pragma solidity 0.8.24;

interface IPair {
    function getReserves() external view returns (uint112 r0, uint112 r1, uint32 ts);
}

/// Prices collateral from an AMM pair's live reserves: one flash loan moves the price.
contract Lending {
    IPair public immutable pair;
    mapping(address => uint256) public collateral;
    mapping(address => uint256) public debt;

    constructor(IPair p) {
        pair = p;
    }

    function price() public view returns (uint256) {
        (uint112 r0, uint112 r1, ) = pair.getReserves();
        return (uint256(r1) * 1e18) / uint256(r0);
    }

    function deposit() external payable {
        collateral[msg.sender] += msg.value;
    }

    function maxBorrow(address who) public view returns (uint256) {
        return (collateral[who] * price()) / 1e18 / 2;
    }

    function borrow(uint256 amount) external {
        require(debt[msg.sender] + amount <= maxBorrow(msg.sender), "ltv");
        debt[msg.sender] += amount;
    }
}
