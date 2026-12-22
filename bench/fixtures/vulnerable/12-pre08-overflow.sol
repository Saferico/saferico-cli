// SPDX-License-Identifier: MIT
// @bench-expect: arithmetic
pragma solidity 0.7.6;

/// Planted flaw: compiled before Solidity 0.8, with no SafeMath, so the
/// balance wraps on underflow.
contract LegacyLedger {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
        totalSupply += amount;
    }

    function withdraw(uint256 amount) external {
        balances[msg.sender] -= amount;
        totalSupply -= amount;
    }
}
