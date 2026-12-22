// SPDX-License-Identifier: MIT
// @bench-expect: reentrancy
pragma solidity 0.8.24;

/// Classic single-function reentrancy: the balance is zeroed after the call.
contract Vault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] = 0;
    }
}
