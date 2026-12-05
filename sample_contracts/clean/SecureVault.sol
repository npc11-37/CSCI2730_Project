// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

/// @title SecureVault (Clean Reference Sample)
/// @notice Demonstrates pinned pragma, access control, Checks-Effects-Interactions, and reentrancy guard.
contract SecureVault {
    address public owner;
    bool private _locked;
    mapping(address => uint256) private _balances;

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    error NotOwner();
    error ReentrancyDetected();
    error ZeroAmount();
    error InsufficientBalance();
    error ZeroAddress();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) {
            revert NotOwner();
        }
        _;
    }

    modifier nonReentrant() {
        if (_locked) {
            revert ReentrancyDetected();
        }
        _locked = true;
        _;
        _locked = false;
    }

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        if (msg.value == 0) {
            revert ZeroAmount();
        }
        _balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) external nonReentrant {
        if (amount == 0) {
            revert ZeroAmount();
        }
        uint256 currentBalance = _balances[msg.sender];
        if (currentBalance < amount) {
            revert InsufficientBalance();
        }

        // Effects before interaction (Checks-Effects-Interactions).
        _balances[msg.sender] = currentBalance - amount;

        (bool success, ) = payable(msg.sender).call{value: amount}("");
        if (!success) {
            revert TransferFailed();
        }
        emit Withdrawn(msg.sender, amount);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) {
            revert ZeroAddress();
        }
        address previousOwner = owner;
        owner = newOwner;
        emit OwnershipTransferred(previousOwner, newOwner);
    }

    function balanceOf(address account) external view returns (uint256) {
        return _balances[account];
    }
}
