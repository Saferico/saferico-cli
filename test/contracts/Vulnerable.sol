// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * A deliberately broken contract, used by this repository's own CI.
 *
 * It is NOT an example to learn from and NOT a template. Its only job is to
 * make the scanner produce findings at a known severity, so the workflow can
 * assert that a real audit ran: a smoke test that only checks `--version`
 * proves the binary starts, not that the engine works.
 *
 * If a future engine release stops finding anything here, CI fails — which is
 * exactly the alarm worth having on a security tool.
 */
contract Vulnerable {
    address public owner;
    mapping(address => uint256) public balances;

    constructor() {
        owner = msg.sender;
    }

    // No access control on a privileged function.
    function setOwner(address newOwner) external {
        owner = newOwner;
    }

    // Withdraw before the balance is cleared: reentrancy.
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] = 0;
    }

    // Anyone can destroy the contract and take the balance with them.
    function kill(address payable to) external {
        selfdestruct(to);
    }

    // A low-level call to an address the caller chooses.
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok, "call failed");
    }

    receive() external payable {
        balances[msg.sender] += msg.value;
    }
}
