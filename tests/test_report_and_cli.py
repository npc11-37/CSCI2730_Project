"""Tests for canonical hashing, report serialization, and CLI scan/dry-run flow."""

import json
from pathlib import Path

import pytest

from auditor.cli import main
from auditor.models import AuditReport, Finding, Severity
from auditor.report import load_report_json, save_report_json

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "sample_contracts"


def test_report_hash_is_deterministic_and_ignores_on_chain_field() -> None:
    finding_a = Finding(
        rule_id="R2",
        title="Second",
        severity=Severity.LOW,
        source="custom",
        file_path="B.sol",
        lines=[10],
    )
    finding_b = Finding(
        rule_id="R1",
        title="First",
        severity=Severity.HIGH,
        source="slither",
        file_path="A.sol",
        lines=[4],
    )

    report1 = AuditReport(
        contract_id="Vault.sol",
        target_path="Vault.sol",
        findings=[finding_a, finding_b],
        engines=["custom_rules", "slither"],
        generated_at="2026-12-04T00:00:00+00:00",
    )
    report2 = AuditReport(
        contract_id="Vault.sol",
        target_path="Vault.sol",
        findings=[finding_b, finding_a],
        engines=["slither", "custom_rules"],
        generated_at="2026-12-04T00:00:00+00:00",
        on_chain={"tx_hash": "0x1234", "block_number": 5},
    )

    assert report1.report_hash == report2.report_hash
    assert report1.report_hash.startswith("0x")
    assert len(report1.report_hash) == 66


def test_save_and_load_detects_tampering(tmp_path: Path) -> None:
    report = AuditReport(
        contract_id="Token.sol",
        target_path="Token.sol",
        findings=[
            Finding(
                rule_id="CUSTOM-TX-ORIGIN",
                title="Authorization relies on tx.origin",
                severity=Severity.HIGH,
                source="custom",
                file_path="Token.sol",
                lines=[12],
            )
        ],
        engines=["custom_rules"],
        generated_at="2026-12-04T00:00:00+00:00",
    )
    out = save_report_json(report, tmp_path / "token.audit.json")

    loaded, stored_hash = load_report_json(out)
    assert stored_hash == loaded.report_hash

    # Simulate tampering with severity in the JSON file
    data = json.loads(out.read_text(encoding="utf-8"))
    data["findings"][0]["severity"] = "Low"
    out.write_text(json.dumps(data), encoding="utf-8")

    tampered, stored_after = load_report_json(out)
    assert stored_after != tampered.report_hash


def test_cli_scan_json_and_dry_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    deployment_file = tmp_path / "local.json"
    deployment_file.write_text(
        json.dumps(
            {
                "address": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
                "network": "localhost",
                "abi": [
                    {
                        "inputs": [
                            {"name": "reportHash", "type": "bytes32"},
                            {"name": "contractId", "type": "string"},
                            {"name": "highCount", "type": "uint16"},
                            {"name": "mediumCount", "type": "uint16"},
                            {"name": "lowCount", "type": "uint16"},
                            {"name": "infoCount", "type": "uint16"},
                        ],
                        "name": "recordAudit",
                        "outputs": [{"name": "index", "type": "uint256"}],
                        "stateMutability": "nonpayable",
                        "type": "function",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    out_report = tmp_path / "reentrancy.audit.json"
    exit_code = main(
        [
            "scan",
            str(SAMPLES_DIR / "vulnerable" / "ReentrancyVault.sol"),
            "--no-slither",
            "--dry-run",
            "--rpc-url",
            "http://127.0.0.1:59999",
            "--deployment",
            str(deployment_file),
            "-o",
            str(out_report),
        ]
    )
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "Dry-Run Preview" in captured.out
    assert out_report.exists()

    saved = json.loads(out_report.read_text(encoding="utf-8"))
    assert saved["summary"]["high"] >= 1
    assert saved["report_hash"].startswith("0x")
