// SPDX-License-Identifier: MIT
// @bench-expect: none
pragma solidity 0.8.24;

/// Voucher bound to chain, contract and a per-user nonce, with a deadline and
/// a zero-address check on the recovered signer.
contract VoucherClaim {
    address public immutable signer;
    mapping(address => uint256) public balance;
    mapping(address => uint256) public nonces;

    event Claimed(address indexed to, uint256 amount, uint256 nonce);

    constructor(address s) {
        require(s != address(0), "zero");
        signer = s;
    }

    function claim(address to, uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "expired");
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0, "malleable");
        uint256 nonce = nonces[to]++;
        bytes32 h = keccak256(abi.encode(block.chainid, address(this), to, amount, nonce, deadline));
        address who = ecrecover(h, v, r, s);
        require(who != address(0) && who == signer, "bad sig");
        balance[to] += amount;
        emit Claimed(to, amount, nonce);
    }
}
