// SPDX-License-Identifier: MIT
// @bench-expect: signatures
pragma solidity 0.8.24;

/// A signed voucher has no nonce and no "used" flag, so it can be replayed forever.
contract VoucherClaim {
    address public immutable signer;
    mapping(address => uint256) public balance;

    constructor(address s) {
        signer = s;
    }

    function claim(address to, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 h = keccak256(abi.encodePacked(to, amount));
        address who = ecrecover(h, v, r, s);
        require(who == signer, "bad sig");
        balance[to] += amount;
    }
}
