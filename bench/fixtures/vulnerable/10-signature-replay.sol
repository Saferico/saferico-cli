// SPDX-License-Identifier: MIT
// @bench-expect: signatures
pragma solidity 0.8.24;

/// Planted flaw: the signed message carries no nonce and no chain id, so the
/// same signature can be submitted again, and again on a fork.
contract Claim {
    address public signer;
    mapping(address => uint256) public claimed;

    constructor(address signer_) {
        signer = signer_;
    }

    function claim(uint256 amount, bytes memory signature) external {
        bytes32 hash = keccak256(abi.encodePacked(msg.sender, amount));
        require(recover(hash, signature) == signer, "bad signature");
        claimed[msg.sender] += amount;
    }

    function recover(bytes32 hash, bytes memory signature) internal pure returns (address) {
        (bytes32 r, bytes32 s, uint8 v) = split(signature);
        return ecrecover(hash, v, r, s);
    }

    function split(bytes memory signature) internal pure returns (bytes32 r, bytes32 s, uint8 v) {
        assembly {
            r := mload(add(signature, 32))
            s := mload(add(signature, 64))
            v := byte(0, mload(add(signature, 96)))
        }
    }
}
