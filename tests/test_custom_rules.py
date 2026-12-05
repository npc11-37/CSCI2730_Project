"""Unit tests for the custom rule-based Solidity static analyzer."""

from pathlib import Path

from auditor.custom_rules import analyze_solidity_source, strip_comments_and_strings
from auditor.models import Severity

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "sample_contracts"


def test_strip_comments_preserves_line_numbers() -> None:
    source = (
        "// tx.origin comment\n"
        "/* multi-line\n"
        "   selfdestruct(payable(msg.sender)); */\n"
        'string constant S = "tx.origin == owner";\n'
        "uint256 x = 1;\n"
    )
    sanitized = strip_comments_and_strings(source)
    assert sanitized.count("\n") == source.count("\n")
    assert "tx.origin" not in sanitized
    assert "selfdestruct" not in sanitized
    assert "uint256 x = 1;" in sanitized


def test_detects_reentrancy_and_unchecked_call() -> None:
    source = (SAMPLES_DIR / "vulnerable" / "ReentrancyVault.sol").read_text(encoding="utf-8")
    findings = analyze_solidity_source(source, "ReentrancyVault.sol")
    rule_ids = {f.rule_id for f in findings}

    assert "CUSTOM-REENTRANCY-CEI" in rule_ids
    assert "CUSTOM-UNCHECKED-CALL" in rule_ids
    assert "CUSTOM-FLOATING-PRAGMA" in rule_ids


def test_detects_tx_origin_access_control_and_timestamp() -> None:
    source = (SAMPLES_DIR / "vulnerable" / "InsecureBank.sol").read_text(encoding="utf-8")
    findings = analyze_solidity_source(source, "InsecureBank.sol")
    rule_ids = {f.rule_id for f in findings}

    assert "CUSTOM-TX-ORIGIN" in rule_ids
    assert "CUSTOM-ACCESS-CONTROL" in rule_ids
    assert "CUSTOM-TIMESTAMP-DEPENDENCE" in rule_ids


def test_detects_legacy_integer_overflow() -> None:
    source = (SAMPLES_DIR / "vulnerable" / "LegacyOverflowToken.sol").read_text(encoding="utf-8")
    findings = analyze_solidity_source(source, "LegacyOverflowToken.sol")
    rule_ids = {f.rule_id for f in findings}

    assert "CUSTOM-INTEGER-OVERFLOW" in rule_ids
    high_findings = [f for f in findings if f.severity == Severity.HIGH]
    assert high_findings


def test_detects_unchecked_block_and_selfdestruct() -> None:
    source = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;
contract Demo {
    function addUnsafe(uint256 a, uint256 b) external pure returns (uint256) {
        unchecked {
            return a + b;
        }
    }
    function destroy(address payable target) external {
        selfdestruct(target);
    }
}
"""
    findings = analyze_solidity_source(source, "Demo.sol")
    rule_ids = {f.rule_id for f in findings}
    assert "CUSTOM-UNCHECKED-ARITHMETIC" in rule_ids
    assert "CUSTOM-SELFDESTRUCT" in rule_ids
    assert "CUSTOM-ACCESS-CONTROL" in rule_ids


def test_clean_contract_has_zero_custom_findings() -> None:
    source = (SAMPLES_DIR / "clean" / "SecureVault.sol").read_text(encoding="utf-8")
    findings = analyze_solidity_source(source, "SecureVault.sol")
    assert findings == []


def test_audit_registry_contract_passes_custom_rules() -> None:
    registry_path = Path(__file__).resolve().parent.parent / "contracts" / "AuditRegistry.sol"
    source = registry_path.read_text(encoding="utf-8")
    findings = analyze_solidity_source(source, "contracts/AuditRegistry.sol")
    assert findings == []
