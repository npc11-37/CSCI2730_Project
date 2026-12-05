// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

/// @title AuditRegistry
/// @notice Stores immutable cryptographic hashes and severity summaries of smart contract audit reports.
/// @dev Designed for local and EVM-compatible networks to anchor off-chain static analysis results on-chain.
contract AuditRegistry {
    /// @notice Metadata and severity summary for a single recorded audit report.
    struct AuditRecord {
        bytes32 reportHash;
        uint256 timestamp;
        address auditor;
        string contractId;
        uint16 highCount;
        uint16 mediumCount;
        uint16 lowCount;
        uint16 infoCount;
        bool exists;
    }

    /// @dev Mapping from canonical report hash to its immutable audit record.
    mapping(bytes32 => AuditRecord) private _audits;

    /// @dev Mapping from keccak256(bytes(contractId)) to all associated report hashes in chronological order.
    mapping(bytes32 => bytes32[]) private _contractAuditHashes;

    /// @dev Ordered list of all recorded report hashes.
    bytes32[] private _allAuditHashes;

    /// @notice Emitted whenever a new audit report hash is recorded on-chain.
    event AuditRecorded(
        bytes32 indexed reportHash,
        address indexed auditor,
        bytes32 indexed contractIdHash,
        string contractId,
        uint256 timestamp,
        uint16 highCount,
        uint16 mediumCount,
        uint16 lowCount,
        uint16 infoCount
    );

    error InvalidReportHash();
    error EmptyContractId();
    error AuditAlreadyRecorded(bytes32 reportHash);
    error AuditNotFound(bytes32 reportHash);
    error IndexOutOfBounds(uint256 index, uint256 length);

    /// @notice Record a new audit report hash and severity summary on-chain.
    /// @param reportHash Canonical 32-byte hash of the off-chain audit report JSON.
    /// @param contractId Identifier of the audited contract or project path.
    /// @param highCount Number of High-severity findings.
    /// @param mediumCount Number of Medium-severity findings.
    /// @param lowCount Number of Low-severity findings.
    /// @param infoCount Number of Informational findings.
    /// @return index Zero-based index of this record in the global audit list.
    function recordAudit(
        bytes32 reportHash,
        string calldata contractId,
        uint16 highCount,
        uint16 mediumCount,
        uint16 lowCount,
        uint16 infoCount
    ) external returns (uint256 index) {
        if (reportHash == bytes32(0)) {
            revert InvalidReportHash();
        }
        if (bytes(contractId).length == 0) {
            revert EmptyContractId();
        }
        if (_audits[reportHash].exists) {
            revert AuditAlreadyRecorded(reportHash);
        }

        uint256 recordedAt = block.timestamp;

        _audits[reportHash] = AuditRecord({
            reportHash: reportHash,
            timestamp: recordedAt,
            auditor: msg.sender,
            contractId: contractId,
            highCount: highCount,
            mediumCount: mediumCount,
            lowCount: lowCount,
            infoCount: infoCount,
            exists: true
        });

        bytes32 contractIdHash = keccak256(bytes(contractId));
        _contractAuditHashes[contractIdHash].push(reportHash);

        index = _allAuditHashes.length;
        _allAuditHashes.push(reportHash);

        emit AuditRecorded(
            reportHash,
            msg.sender,
            contractIdHash,
            contractId,
            recordedAt,
            highCount,
            mediumCount,
            lowCount,
            infoCount
        );
    }

    /// @notice Verify whether a report hash exists on-chain and return its stored metadata.
    /// @param reportHash Canonical 32-byte hash to look up.
    /// @return exists True if the report hash has been recorded.
    /// @return timestamp Block timestamp when the audit was recorded (0 if missing).
    /// @return auditor Address that submitted the audit record.
    /// @return contractId Identifier of the audited contract.
    /// @return highCount Number of High-severity findings.
    /// @return mediumCount Number of Medium-severity findings.
    /// @return lowCount Number of Low-severity findings.
    /// @return infoCount Number of Informational findings.
    function verifyAudit(bytes32 reportHash)
        external
        view
        returns (
            bool exists,
            uint256 timestamp,
            address auditor,
            string memory contractId,
            uint16 highCount,
            uint16 mediumCount,
            uint16 lowCount,
            uint16 infoCount
        )
    {
        AuditRecord storage record = _audits[reportHash];
        return (
            record.exists,
            record.timestamp,
            record.auditor,
            record.contractId,
            record.highCount,
            record.mediumCount,
            record.lowCount,
            record.infoCount
        );
    }

    /// @notice Fetch the full AuditRecord struct for a recorded report hash.
    /// @param reportHash Canonical 32-byte hash to retrieve.
    /// @return record Stored AuditRecord struct.
    function getAudit(bytes32 reportHash) external view returns (AuditRecord memory record) {
        record = _audits[reportHash];
        if (!record.exists) {
            revert AuditNotFound(reportHash);
        }
    }

    /// @notice Return all report hashes recorded for a given contract identifier.
    /// @param contractId Identifier of the audited contract.
    /// @return hashes Ordered array of report hashes for the contract.
    function getAuditsByContract(string calldata contractId) external view returns (bytes32[] memory hashes) {
        return _contractAuditHashes[keccak256(bytes(contractId))];
    }

    /// @notice Return the total number of audit records stored in this registry.
    function getAuditCount() external view returns (uint256) {
        return _allAuditHashes.length;
    }

    /// @notice Return the report hash at a specific index in the global audit list.
    /// @param index Zero-based index into the global audit list.
    function getAuditHashAt(uint256 index) external view returns (bytes32) {
        uint256 length = _allAuditHashes.length;
        if (index >= length) {
            revert IndexOutOfBounds(index, length);
        }
        return _allAuditHashes[index];
    }
}
