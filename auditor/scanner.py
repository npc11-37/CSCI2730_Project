"""Orchestrates Slither and custom rules into a unified AuditReport."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from .custom_rules import analyze_paths
from .models import AuditReport, Finding
from .slither_runner import run_slither


def discover_solidity_files(target: Path) -> List[Path]:
    """Return sorted list of .sol files for a file or directory target."""
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: '{target}'")

    if target.is_file():
        if target.suffix.lower() != ".sol":
            raise ValueError(f"Expected a .sol file, got '{target}'")
        return [target]

    ignored_dirs = {"node_modules", "artifacts", "cache", ".venv", ".git"}
    files = [
        path
        for path in sorted(target.rglob("*.sol"))
        if not any(part in ignored_dirs for part in path.parts)
    ]
    if not files:
        raise ValueError(f"No .sol files found under directory '{target}'")
    return files


def _deduplicate_findings(findings: List[Finding]) -> List[Finding]:
    seen = set()
    unique: List[Finding] = []
    for finding in findings:
        key = (
            finding.source,
            finding.rule_id,
            finding.file_path,
            tuple(finding.lines),
            finding.title,
        )
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def scan_target(
    target: Path,
    contract_id: Optional[str] = None,
    use_slither: bool = True,
    use_custom: bool = True,
    require_slither: bool = False,
) -> AuditReport:
    """Scan a Solidity file or directory and return a structured AuditReport."""
    sol_files = discover_solidity_files(target)
    base_dir = target.parent if target.is_file() else target

    if contract_id:
        resolved_id = contract_id
    else:
        try:
            resolved_id = str(target.resolve().relative_to(Path.cwd().resolve()))
        except ValueError:
            resolved_id = target.name if target.is_file() else str(target)

    engines: List[str] = []
    findings: List[Finding] = []
    slither_status = "skipped"
    slither_error: Optional[str] = None

    if use_slither:
        slither_findings, slither_status, slither_error = run_slither(target)
        if slither_status == "ok":
            engines.append("slither")
            findings.extend(slither_findings)
        elif require_slither:
            raise RuntimeError(slither_error or "Slither analysis failed.")

    if use_custom:
        engines.append("custom_rules")
        findings.extend(analyze_paths(sol_files, base_dir=base_dir))

    if not engines:
        raise ValueError("At least one analysis engine (Slither or custom rules) must be enabled.")

    return AuditReport(
        contract_id=resolved_id,
        target_path=str(target),
        findings=_deduplicate_findings(findings),
        engines=engines,
        slither_status=slither_status,
        slither_error=slither_error,
    )
