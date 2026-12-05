"""Core data models, severity normalization, and canonical report hashing."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from eth_utils import keccak


class Severity(str, Enum):
    """Normalized severity levels shared across Slither and custom rules."""

    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        normalized = (value or "").strip().lower()
        mapping = {
            "high": cls.HIGH,
            "critical": cls.HIGH,
            "medium": cls.MEDIUM,
            "low": cls.LOW,
            "informational": cls.INFO,
            "info": cls.INFO,
            "optimization": cls.INFO,
        }
        return mapping.get(normalized, cls.INFO)

    @property
    def rank(self) -> int:
        order = {
            Severity.HIGH: 0,
            Severity.MEDIUM: 1,
            Severity.LOW: 2,
            Severity.INFO: 3,
        }
        return order[self]


@dataclass
class Finding:
    """Represents a single vulnerability or code-quality finding."""

    rule_id: str
    title: str
    severity: Severity
    source: str  # "slither" or "custom"
    file_path: str
    lines: List[int] = field(default_factory=list)
    description: str = ""
    recommendation: str = ""
    confidence: str = "Medium"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        return cls(
            rule_id=str(data["rule_id"]),
            title=str(data["title"]),
            severity=Severity.from_str(str(data["severity"])),
            source=str(data.get("source", "custom")),
            file_path=str(data.get("file_path", "")),
            lines=[int(line) for line in data.get("lines", [])],
            description=str(data.get("description", "")),
            recommendation=str(data.get("recommendation", "")),
            confidence=str(data.get("confidence", "Medium")),
        )


@dataclass
class SeveritySummary:
    """Counts of findings grouped by normalized severity."""

    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    @property
    def total(self) -> int:
        return self.high + self.medium + self.low + self.info

    def to_dict(self) -> Dict[str, int]:
        return {
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
            "info": self.info,
            "total": self.total,
        }

    @classmethod
    def from_findings(cls, findings: List[Finding]) -> "SeveritySummary":
        counts = {Severity.HIGH: 0, Severity.MEDIUM: 0, Severity.LOW: 0, Severity.INFO: 0}
        for finding in findings:
            counts[finding.severity] += 1
        return cls(
            high=counts[Severity.HIGH],
            medium=counts[Severity.MEDIUM],
            low=counts[Severity.LOW],
            info=counts[Severity.INFO],
        )


@dataclass
class AuditReport:
    """Structured audit report produced by the analysis pipeline."""

    contract_id: str
    target_path: str
    findings: List[Finding]
    engines: List[str]
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    schema_version: str = "1.0"
    slither_status: str = "ok"
    slither_error: Optional[str] = None
    on_chain: Optional[Dict[str, Any]] = None

    @property
    def summary(self) -> SeveritySummary:
        return SeveritySummary.from_findings(self.findings)

    def canonical_payload(self) -> Dict[str, Any]:
        """Return the deterministic report body used to compute report_hash."""
        sorted_findings = sorted(
            [f.to_dict() for f in self.findings],
            key=lambda item: (
                Severity.from_str(item["severity"]).rank,
                item["file_path"],
                item["lines"][0] if item["lines"] else 0,
                item["rule_id"],
                item["source"],
            ),
        )
        return {
            "schema_version": self.schema_version,
            "contract_id": self.contract_id,
            "target_path": self.target_path,
            "generated_at": self.generated_at,
            "engines": sorted(self.engines),
            "slither_status": self.slither_status,
            "slither_error": self.slither_error,
            "summary": self.summary.to_dict(),
            "findings": sorted_findings,
        }

    @property
    def report_hash(self) -> str:
        """Compute canonical Keccak-256 bytes32 hex digest (0x-prefixed)."""
        return compute_report_hash(self.canonical_payload())

    def to_dict(self) -> Dict[str, Any]:
        payload = self.canonical_payload()
        payload["report_hash"] = self.report_hash
        if self.on_chain is not None:
            payload["on_chain"] = self.on_chain
        return payload

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditReport":
        findings = [Finding.from_dict(item) for item in data.get("findings", [])]
        return cls(
            schema_version=str(data.get("schema_version", "1.0")),
            contract_id=str(data["contract_id"]),
            target_path=str(data.get("target_path", data["contract_id"])),
            generated_at=str(data["generated_at"]),
            engines=list(data.get("engines", [])),
            slither_status=str(data.get("slither_status", "ok")),
            slither_error=data.get("slither_error"),
            findings=findings,
            on_chain=data.get("on_chain"),
        )


def canonical_json_bytes(payload: Dict[str, Any]) -> bytes:
    """Serialize a dictionary into canonical UTF-8 JSON bytes."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_report_hash(payload: Dict[str, Any]) -> str:
    """Compute 0x-prefixed Keccak-256 hash of a canonical report payload."""
    excluded = {"report_hash", "on_chain"}
    filtered = {k: v for k, v in payload.items() if k not in excluded}
    digest = keccak(canonical_json_bytes(filtered))
    return "0x" + digest.hex()
