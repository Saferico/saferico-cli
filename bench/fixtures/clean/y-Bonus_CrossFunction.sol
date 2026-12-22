// SPDX-License-Identifier: MIT
// @bench-expect: none
pragma solidity 0.8.24;

/// Fixed: the claim is recorded before any ether moves, and the payout helper is internal.
contract Bonus {
    mapping(address => uint256) public credit;
    mapping(address => bool) public claimed;

    function _payOut(address to) internal {
        uint256 a = credit[to];
        credit[to] = 0;
        (bool ok, ) = payable(to).call{value: a}("");
        require(ok, "send");
    }

    function claimBonus() external {
        require(!claimed[msg.sender], "claimed");
        claimed[msg.sender] = true;
        credit[msg.sender] += 1 ether;
        _payOut(msg.sender);
    }

    receive() external payable {}
}
