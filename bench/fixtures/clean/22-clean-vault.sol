// SPDX-License-Identifier: MIT
// @bench-expect: none
pragma solidity 0.8.24;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// Nothing planted. Checks-effects-interactions with a reentrancy guard,
/// events, and a two-step owner.
contract CleanVault {
    IERC20 public immutable asset;
    address public owner;
    address public pendingOwner;
    bool private locked;
    uint256 public totalShares;
    mapping(address => uint256) public shares;

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);
    event OwnerChanged(address indexed previous, address indexed current);

    error NotOwner();
    error Reentrant();
    error ZeroAmount();
    error InsufficientShares();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier nonReentrant() {
        if (locked) revert Reentrant();
        locked = true;
        _;
        locked = false;
    }

    constructor(IERC20 asset_) {
        asset = asset_;
        owner = msg.sender;
    }

    function transferOwnership(address next) external onlyOwner {
        pendingOwner = next;
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotOwner();
        emit OwnerChanged(owner, pendingOwner);
        owner = pendingOwner;
        pendingOwner = address(0);
    }

    function deposit(uint256 amount) external nonReentrant {
        if (amount == 0) revert ZeroAmount();
        if (!asset.transferFrom(msg.sender, address(this), amount)) revert TransferFailed();
        shares[msg.sender] += amount;
        totalShares += amount;
        emit Deposited(msg.sender, amount);
    }

    function withdraw(uint256 amount) external nonReentrant {
        if (shares[msg.sender] < amount) revert InsufficientShares();
        shares[msg.sender] -= amount;
        totalShares -= amount;
        if (!asset.transfer(msg.sender, amount)) revert TransferFailed();
        emit Withdrawn(msg.sender, amount);
    }
}
