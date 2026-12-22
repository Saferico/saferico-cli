// SPDX-License-Identifier: MIT
// @bench-expect: delegatecall
pragma solidity 0.8.24;

/// Lets any caller run any code in this contract's storage context.
contract Forwarder {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function execute(address target, bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory ret) = target.delegatecall(data);
        require(ok, "failed");
        return ret;
    }
}
