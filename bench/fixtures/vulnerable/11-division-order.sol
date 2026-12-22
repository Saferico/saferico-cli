// SPDX-License-Identifier: MIT
// @bench-expect: precision
pragma solidity 0.8.24;

/// Planted flaw: divides before multiplying, so the fee rounds to zero on
/// small amounts and the protocol collects nothing.
contract FeeCalc {
    uint256 public constant RATE_BPS = 30;

    function fee(uint256 amount) public pure returns (uint256) {
        return (amount / 10000) * RATE_BPS;
    }

    function net(uint256 amount) public pure returns (uint256) {
        return amount - fee(amount);
    }
}
