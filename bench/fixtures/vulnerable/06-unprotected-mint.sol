// SPDX-License-Identifier: MIT
// @bench-expect: access_control
pragma solidity 0.8.24;

/// Planted flaw: mint() is external with no owner check, so anyone can create
/// supply and sell it.
contract RewardToken {
    string public name = "Reward";
    string public symbol = "RWD";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 amount);

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }
}
