"""Console formatting and JSON export/loading for AuditReport."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from .models import AuditReport, Severity


_SEVERITY_LABELS = {
    Severity.HIGH: "[HIGH]",
    Severity.MEDIUM: "[MED ]",
    Severity.LOW: "[LOW ]",
    Severity.INFO: "[INFO]",
}


def format_report_console(report: AuditReport) -> str:
    """Format an AuditReport as a clear, human-readable terminal report."""
    summary = report.summary
    lines = [
        "=" * 76,
        "Smart Contract Security Audit Report",
        "=" * 76,
        f"Contract ID   : {report.contract_id}",
        f"Target Path   : {report.target_path}",
        f"Generated At  : {report.generated_at}",
        f"Engines       : {', '.join(report.engines)}",
        f"Slither Status: {report.slither_status}",
    ]
    if report.slither_error:
        lines.append(f"Slither Note  : {report.slither_error}")

    lines.extend(
        [
            f"Report Hash   : {report.report_hash}",
            "-" * 76,
            (
                f"Summary: High={summary.high} | Medium={summary.medium} | "
                f"Low={summary.low} | Info={summary.info} | Total={summary.total}"
            ),
            "-" * 76,
        ]
    )

    if not report.findings:
        lines.append("No issues detected by the enabled analysis engines.")
    else:
        ordered = sorted(
            report.findings,
            key=lambda f: (f.severity.rank, f.file_path, f.lines[0] if f.lines else 0, f.rule_id),
        )
        for idx, finding in enumerate(ordered, start=1):
            label = _SEVERITY_LABELS[finding.severity]
            loc = finding.file_path
            if finding.lines:
                loc = f"{loc}:{','.join(str(line) for line in finding.lines)}"
            lines.append(
                f"{idx:>2}. {label} {finding.title} ({finding.rule_id} via {finding.source})"
            )
            lines.append(f"    Location   : {loc}")
            if finding.description:
                lines.append(f"    Detail     : {finding.description}")
            if finding.recommendation:
                lines.append(f"    Mitigation : {finding.recommendation}")

    if report.on_chain:
        lines.append("-" * 76)
        lines.append("On-Chain Record:")
        for key, value in report.on_chain.items():
            lines.append(f"  {key:<14}: {value}")

    lines.append("=" * 76)
    return "\n".join(lines)


def save_report_json(report: AuditReport, output_path: Path) -> Path:
    """Write the AuditReport JSON to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return output_path


def load_report_json(input_path: Path) -> tuple[AuditReport, Optional[str]]:
    """Load an AuditReport JSON file and return (report, stored_hash_if_present)."""
    raw = json.loads(input_path.read_text(encoding="utf-8"))
    stored_hash = raw.get("report_hash")
    report = AuditReport.from_dict(raw)
    return report, stored_hash
