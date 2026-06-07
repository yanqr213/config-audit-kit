from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    file: str
    line: int | None
    message: str
    evidence: str | None = None
    recommendation: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }


@dataclass(frozen=True)
class FileRecord:
    path: Path
    relpath: str
    kind: str
    text: str
    lines: tuple[str, ...]
    data: Any = None
    pairs: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ScanOptions:
    required_keys: tuple[str, ...] = ()
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    max_file_size: int = 1_000_000


class ConfigAuditError(Exception):
    """Base exception for user-facing audit errors."""


class RuleValidationError(ConfigAuditError):
    """Raised when a rules file is invalid."""
