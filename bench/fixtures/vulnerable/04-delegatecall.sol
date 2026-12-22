// SPDX-License-Identifier: MIT
// @bench-expect: delegatecall
pragma solidity 0.8.24;

/// Planted flaw: delegatecall to an address the caller supplies, with no
/// access control, hands over this contract's storage.
contract Forwarder {
    address public owner;
    bytes public lastResult;

    constructor() {
        owner = msg.sender;
    }

    function forward(address target, bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory out) = target.delegatecall(data);
        require(ok, "call failed");
        lastResult = out;
        return out;
    }
}
