"""Integration tests for Slither execution and graceful fallback handling."""

from pathlib import Path
from unittest.mock import patch

from auditor.scanner import scan_target
from auditor.slither_runner import run_slither

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "sample_contracts"


def test_slither_runs_on_reentrancy_sample() -> None:
    target = SAMPLES_DIR / "vulnerable" / "ReentrancyVault.sol"
    findings, status, err = run_slither(target)
    assert status == "ok", f"Slither failed unexpectedly: {err}"
    checks = {f.rule_id for f in findings}
    assert any("REENTRANCY" in c for c in checks)


def test_slither_runs_on_insecure_bank_and_secure_vault() -> None:
    bank_findings, bank_status, bank_err = run_slither(
        SAMPLES_DIR / "vulnerable" / "InsecureBank.sol"
    )
    assert bank_status == "ok", f"Slither failed on InsecureBank: {bank_err}"
    assert any("TX-ORIGIN" in f.rule_id for f in bank_findings)

    clean_findings, clean_status, clean_err = run_slither(
        SAMPLES_DIR / "clean" / "SecureVault.sol"
    )
    assert clean_status == "ok", f"Slither failed on SecureVault: {clean_err}"
    assert all(f.severity.value != "High" for f in clean_findings)


def test_legacy_076_scan_still_reports_integer_overflow_via_custom_rules() -> None:
    target = SAMPLES_DIR / "vulnerable" / "LegacyOverflowToken.sol"
    report = scan_target(target, use_slither=True, use_custom=True)
    assert "custom_rules" in report.engines
    assert any(f.rule_id == "CUSTOM-INTEGER-OVERFLOW" for f in report.findings)


def test_scanner_falls_back_gracefully_when_slither_missing() -> None:
    target = SAMPLES_DIR / "vulnerable" / "InsecureBank.sol"
    with patch("auditor.slither_runner._resolve_slither_executable", return_value=None):
        report = scan_target(target, use_slither=True, use_custom=True)

    assert report.slither_status == "unavailable"
    assert report.engines == ["custom_rules"]
    assert report.summary.high >= 2
