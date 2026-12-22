// SPDX-License-Identifier: MIT
// @bench-expect: unchecked_low_level_calls
pragma solidity 0.8.24;

/// Planted flaw: the low-level call's success flag is ignored, so a failed
/// payout still records the payment as made.
contract Payouts {
    mapping(address => uint256) public owed;
    mapping(address => bool) public paid;

    function credit(address who, uint256 amount) external {
        owed[who] += amount;
    }

    function pay(address payable who) external {
        require(!paid[who], "already paid");
        who.call{value: owed[who]}("");
        paid[who] = true;
        owed[who] = 0;
    }

    receive() external payable {}
}
