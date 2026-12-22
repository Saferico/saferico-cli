// SPDX-License-Identifier: MIT
// @bench-expect: reentrancy
pragma solidity 0.8.24;

/// Planted flaw: claimBonus() pays through payOut() and only then marks the
/// bonus claimed; the recipient re-enters claimBonus() from its receive().
contract Bonus {
    mapping(address => uint256) public credit;
    mapping(address => bool) public claimed;

    function payOut(address to) public {
        uint256 a = credit[to];
        credit[to] = 0;
        (bool ok, ) = payable(to).call{value: a}("");
        require(ok, "send");
    }

    function claimBonus() external {
        require(!claimed[msg.sender], "claimed");
        credit[msg.sender] += 1 ether;
        payOut(msg.sender);
        claimed[msg.sender] = true;
    }

    receive() external payable {}
}
