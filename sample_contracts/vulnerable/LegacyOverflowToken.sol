// SPDX-License-Identifier: MIT
pragma solidity 0.7.6;

/// @title LegacyOverflowToken (Intentionally Vulnerable Sample)
/// @notice Demonstrates integer overflow/underflow in Solidity <0.8.0 without SafeMath.
contract LegacyOverflowToken {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    constructor(uint256 initialSupply) {
        balances[msg.sender] = initialSupply;
        totalSupply = initialSupply;
    }

    /// @dev Vulnerable: subtraction underflows if balances[msg.sender] < value in Solidity 0.7.x.
    function transfer(address to, uint256 value) external returns (bool) {
        balances[msg.sender] -= value;
        balances[to] += value;
        return true;
    }
}
