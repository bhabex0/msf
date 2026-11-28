"""Normalised result schema shared by native modules and wrapped tools.

For authorized security testing only.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

AUTHORIZATION = "For authorized security testing only."

SEVERITIES = ("critical", "high", "medium", "low", "informational")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    confidence: str = "medium"
    category: str = ""
    evidence: str = ""
    recommendation: str = ""
    references: list[str] = field(default_factory=list)
    redacted: bool = True

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity {self.severity!r}; expected one of {SEVERITIES}")
        self.evidence = str(self.evidence)
        self.recommendation = str(self.recommendation)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CoverageItem:
    name: str
    status: str  # tested | not_tested | gap | skipped | unavailable
    note: str = ""


@dataclass
class ToolResult:
    tool_id: str
    domain: str
    execution: str  # native | wrapped
    target: str = ""
    started: str = field(default_factory=utcnow)
    finished: str = ""
    status: str = "completed"  # completed | failed | skipped | unavailable
    findings: list[Finding] = field(default_factory=list)
    coverage: list[CoverageItem] = field(default_factory=list)
    stdout: str = ""
    error: str = ""
    authorization: str = AUTHORIZATION

    def finish(self, status: str | None = None) -> "ToolResult":
        self.finished = utcnow()
        if status:
            self.status = status
        return self

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def cover(self, name: str, status: str, note: str = "") -> None:
        self.coverage.append(CoverageItem(name, status, note))

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_id": self.tool_id,
            "domain": self.domain,
            "execution": self.execution,
            "target": self.target,
            "started": self.started,
            "finished": self.finished,
            "status": self.status,
            "findings": [f.to_dict() for f in self.findings],
            "coverage": [asdict(c) for c in self.coverage],
            "stdout": self.stdout,
            "error": self.error,
            "authorization": self.authorization,
        }


def result_from_dict(data: dict[str, Any]) -> ToolResult:
    """Validate and rebuild a ToolResult from a persisted JSON record."""
    return ToolResult(
        tool_id=data["tool_id"],
        domain=data["domain"],
        execution=data.get("execution", "native"),
        target=data.get("target", ""),
        started=data.get("started", utcnow()),
        finished=data.get("finished", ""),
        status=data.get("status", "completed"),
        findings=[Finding(**f) for f in data.get("findings", [])],
        coverage=[CoverageItem(**c) for c in data.get("coverage", [])],
        stdout=data.get("stdout", ""),
        error=data.get("error", ""),
        authorization=data.get("authorization", AUTHORIZATION),
    )
