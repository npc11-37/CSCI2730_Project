// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title InsecureBank (Intentionally Vulnerable Sample)
/// @notice Demonstrates tx.origin phishing risk, missing access control, and timestamp dependence.
contract InsecureBank {
    address public owner;
    address public feeRecipient;
    uint256 public lastPayoutTime;

    constructor() payable {
        owner = msg.sender;
        feeRecipient = msg.sender;
        lastPayoutTime = block.timestamp;
    }

    receive() external payable {}

    /// @dev Vulnerable: relies on tx.origin instead of msg.sender.
    function ownerAction() external view returns (address) {
        require(tx.origin == owner, "Not owner");
        return feeRecipient;
    }

    /// @dev Vulnerable: missing access control modifier or msg.sender check.
    function setFeeRecipient(address newRecipient) external {
        feeRecipient = newRecipient;
    }

    /// @dev Vulnerable: missing access control on sensitive withdraw function.
    function withdrawAll(address payable recipient) external {
        recipient.transfer(address(this).balance);
    }

    /// @dev Vulnerable: relies on block.timestamp for modulo winner selection.
    function isLuckyMinute() external view returns (bool) {
        return block.timestamp % 2 == 0;
    }
}
