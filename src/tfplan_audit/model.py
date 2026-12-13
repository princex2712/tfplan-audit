"""Shared result and severity models."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    """Ordered finding severity."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        """Return a stable lower-case label for output formats."""

        return self.name.lower()

    @property
    def sarif_level(self) -> str:
        """Map the severity to a SARIF result level."""

        if self >= Severity.HIGH:
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"


@dataclass(frozen=True, slots=True)
class Finding:
    """One risk detected in the planned state."""

    rule_id: str
    title: str
    severity: Severity
    address: str
    resource_type: str
    actions: tuple[str, ...]
    message: str
    remediation: str
    policy_denied: bool = False
    policy_reason: str | None = None


@dataclass(frozen=True, slots=True)
class PlanWarning:
    """A non-fatal issue encountered while reading a partial plan."""

    code: str
    message: str
    location: str | None = None


@dataclass(frozen=True, slots=True)
class AuditResult:
    """Findings after policy filtering and the policy exit decision."""

    findings: tuple[Finding, ...]
    suppressed: tuple[Finding, ...]
    fail_on: Severity
    failed: bool

    @property
    def failing_count(self) -> int:
        """Return active findings that meet the failure policy."""

        return sum(
            1
            for finding in self.findings
            if finding.policy_denied or finding.severity >= self.fail_on
        )
