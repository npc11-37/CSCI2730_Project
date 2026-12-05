"""Slither static analysis subprocess runner and finding normalizer."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import Finding, Severity

_PRAGMA_VERSION_RE = re.compile(r"pragma\s+solidity\s+[^;]*?(\d+\.\d+\.\d+)")


def _find_venv_root() -> Optional[Path]:
    exe_dir = Path(sys.executable).parent
    candidate = exe_dir.parent
    if (candidate / ".solc-select").exists() or (exe_dir / "slither").exists():
        return candidate
    return None


def _resolve_slither_executable() -> Optional[str]:
    exe_dir = Path(sys.executable).parent
    local_slither = exe_dir / "slither"
    if local_slither.is_file():
        return str(local_slither)
    return shutil.which("slither")


def _detect_solc_version(target: Path, venv_root: Optional[Path]) -> Optional[str]:
    sol_files = [target] if target.is_file() else sorted(target.rglob("*.sol"))
    detected_versions: List[str] = []
    for path in sol_files:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        match = _PRAGMA_VERSION_RE.search(text)
        if match:
            detected_versions.append(match.group(1))

    if not detected_versions:
        return None

    # Only auto-pin SOLC_VERSION when all files agree on a single version or one file is targeted.
    desired = detected_versions[0]
    if venv_root is not None:
        artifacts_dir = venv_root / ".solc-select" / "artifacts"
        if (artifacts_dir / f"solc-{desired}").is_dir():
            return desired
        # Try matching major.minor among installed versions
        major_minor = ".".join(desired.split(".")[:2])
        if artifacts_dir.is_dir():
            candidates = sorted(
                d.name.removeprefix("solc-")
                for d in artifacts_dir.iterdir()
                if d.is_dir() and d.name.startswith(f"solc-{major_minor}.")
            )
            if candidates:
                return candidates[-1]
    return None


def _build_env(target: Path) -> Dict[str, str]:
    env = os.environ.copy()
    exe_dir = str(Path(sys.executable).parent)
    current_path = env.get("PATH", "")
    if exe_dir not in current_path.split(os.pathsep):
        env["PATH"] = f"{exe_dir}{os.pathsep}{current_path}" if current_path else exe_dir

    venv_root = _find_venv_root()
    if venv_root is not None and (venv_root / ".solc-select").exists():
        env.setdefault("VIRTUAL_ENV", str(venv_root))

    if "SOLC_VERSION" not in env:
        detected = _detect_solc_version(target, venv_root)
        if detected:
            env["SOLC_VERSION"] = detected

    return env


def _parse_slither_detectors(payload: dict, base_dir: Path) -> List[Finding]:
    findings: List[Finding] = []
    results = payload.get("results") or {}
    detectors = results.get("detectors") or []

    for detector in detectors:
        check_id = str(detector.get("check", "slither-detector"))
        impact = str(detector.get("impact", "Informational"))
        confidence = str(detector.get("confidence", "Medium"))
        description = " ".join(str(detector.get("description", "")).split())

        file_path = ""
        lines: List[int] = []
        for elem in detector.get("elements") or []:
            source_mapping = elem.get("source_mapping") or {}
            rel_name = source_mapping.get("filename_relative") or source_mapping.get("filename_short")
            if rel_name and not file_path:
                candidate = Path(rel_name)
                try:
                    file_path = str(candidate.resolve().relative_to(base_dir.resolve()))
                except ValueError:
                    file_path = str(rel_name)
            for ln in source_mapping.get("lines") or []:
                if isinstance(ln, int) and ln not in lines:
                    lines.append(ln)

        findings.append(
            Finding(
                rule_id=f"SLITHER-{check_id.upper()}",
                title=check_id.replace("-", " ").title(),
                severity=Severity.from_str(impact),
                source="slither",
                file_path=file_path or "<unknown>",
                lines=sorted(lines)[:10],
                description=description,
                recommendation=f"Review Slither detector `{check_id}` and apply standard Solidity security remediation.",
                confidence=confidence,
            )
        )

    return findings


def run_slither(target: Path, timeout_seconds: int = 90) -> Tuple[List[Finding], str, Optional[str]]:
    """Run Slither on a Solidity file or project directory.

    Returns (findings, status, error_message) where status is one of:
    'ok', 'unavailable', or 'error'.
    """
    slither_bin = _resolve_slither_executable()
    if not slither_bin:
        return (
            [],
            "unavailable",
            "Slither executable not found. Install `slither-analyzer` and `solc-select` to enable Slither checks.",
        )

    base_dir = target.parent if target.is_file() else target
    cmd = [slither_bin, str(target), "--json", "-"]
    env = _build_env(target)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], "error", f"Slither timed out after {timeout_seconds}s."
    except OSError as exc:
        return [], "error", f"Failed to execute Slither: {exc}"

    stdout = proc.stdout.strip()
    if not stdout:
        stderr_summary = (proc.stderr or "").strip().splitlines()
        tail = " | ".join(stderr_summary[-3:]) if stderr_summary else "No output from Slither."
        return [], "error", f"Slither exited with code {proc.returncode}: {tail}"

    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return [], "error", f"Could not parse Slither JSON output: {exc}"

    if not payload.get("success", True) and not (payload.get("results") or {}).get("detectors"):
        error_text = str(payload.get("error") or proc.stderr or "Slither analysis failed.").strip()
        return [], "error", error_text

    return _parse_slither_detectors(payload, base_dir), "ok", None
