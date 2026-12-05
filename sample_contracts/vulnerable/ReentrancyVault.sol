// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title ReentrancyVault (Intentionally Vulnerable Sample)
/// @notice Demonstrates classic reentrancy (state update after external call) and unchecked low-level call.
contract ReentrancyVault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    /// @dev Vulnerable: sends ETH before zeroing `balances[msg.sender]`.
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "Zero balance");

        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "ETH transfer failed");

        balances[msg.sender] = 0;
    }

    /// @dev Vulnerable: ignores boolean return value of low-level call.
    function notifyReceiver(address target, bytes calldata payload) external {
        target.call(payload);
    }
}
