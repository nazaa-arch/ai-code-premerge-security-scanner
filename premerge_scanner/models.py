"""Core data models for pre-merge security scanning."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered from lowest to highest impact."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


class Category(str, Enum):
    """Security finding categories targeting AI-generated code risks."""

    HALLUCINATED_PACKAGE = "hallucinated_package"
    UNDECLARED_DEPENDENCY = "undeclared_dependency"
    HARDCODED_SECRET = "hardcoded_secret"
    UNSAFE_PATTERN = "unsafe_pattern"


@dataclass(frozen=True)
class Finding:
    """Single security issue discovered during a pre-merge scan."""

    rule_id: str
    title: str
    category: Category
    severity: Severity
    file_path: str
    line: int
    column: int = 1
    snippet: str = ""
    message: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["severity"] = self.severity.value
        return data


@dataclass
class ScanConfig:
    """Configuration options controlling what and how the scanner checks."""

    fail_on: Severity | None = Severity.HIGH
    online: bool = False
    max_file_bytes: int = 1_048_576  # 1 MiB
    ignore_dirs: tuple[str, ...] = (
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".venv",
        "venv",
        "env",
        "node_modules",
        ".next",
        "dist",
        "build",
        "out",
        "coverage",
    )
    allowed_packages: tuple[str, ...] = ()
    ignore_rules: tuple[str, ...] = ()
    check_undeclared_imports: bool = True


@dataclass
class ScanResult:
    """Aggregated outcome of scanning target files or directories."""

    target: str
    scanned_files: int
    findings: list[Finding] = field(default_factory=list)
    fail_on: Severity | None = Severity.HIGH
    errors: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        if self.fail_on is None:
            return True
        return not any(f.severity >= self.fail_on for f in self.findings)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in reversed(list(Severity))}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def counts_by_category(self) -> dict[str, int]:
        counts = {cat.value: 0 for cat in Category}
        for finding in self.findings:
            counts[finding.category.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "scanned_files": self.scanned_files,
            "passed": self.passed,
            "fail_on": self.fail_on.value if self.fail_on else None,
            "summary": {
                "total": len(self.findings),
                "by_severity": self.counts_by_severity(),
                "by_category": self.counts_by_category(),
            },
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors),
        }
