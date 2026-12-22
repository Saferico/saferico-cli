// SPDX-License-Identifier: MIT
// @bench-expect: oracle
pragma solidity 0.8.24;

interface IPair {
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
}

/// Planted flaw: the price comes from an AMM's current reserves, which a flash
/// loan can move inside one transaction.
contract CollateralValuer {
    IPair public pair;

    constructor(IPair pair_) {
        pair = pair_;
    }

    function priceOfToken0() public view returns (uint256) {
        (uint112 r0, uint112 r1, ) = pair.getReserves();
        return (uint256(r1) * 1e18) / uint256(r0);
    }

    function collateralValue(uint256 amount) external view returns (uint256) {
        return (amount * priceOfToken0()) / 1e18;
    }
}
