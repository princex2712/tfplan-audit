"""TOML policy loading, matching, and exit decisions."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType

from tfplan_audit.model import AuditResult, Finding, Severity
from tfplan_audit.rules import RULES


class PolicyConfigError(ValueError):
    """Raised for unreadable or invalid policy configuration."""


@dataclass(frozen=True, slots=True)
class PolicySelector:
    """An allow or deny selector matched against a finding."""

    rule_id: str | None = None
    address: str | None = None
    reason: str | None = None

    def matches(self, finding: Finding) -> bool:
        """Return true when every configured selector matches."""

        if self.rule_id is None and self.address is None:
            return False
        if self.rule_id is not None and not pattern_matches(
            self.rule_id, finding.rule_id
        ):
            return False
        return not (
            self.address is not None
            and not pattern_matches(self.address, finding.address)
        )


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    """Effective policy used to filter findings and decide the exit code."""

    fail_on: Severity = Severity.HIGH
    severity_overrides: Mapping[str, Severity] = field(
        default_factory=lambda: MappingProxyType({})
    )
    allow: tuple[PolicySelector, ...] = ()
    deny: tuple[PolicySelector, ...] = ()
    source: str | None = None

    def severity_for(self, rule_id: str, fallback: Severity) -> Severity:
        """Return the configured or built-in severity for a rule."""

        return self.severity_overrides.get(rule_id, fallback)


def load_policy(path: Path | None) -> PolicyConfig:
    """Load and validate a TOML policy, or return built-in defaults."""

    if path is None:
        return PolicyConfig()
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyConfigError(f"cannot read policy file '{path}': {exc}") from exc
    except UnicodeError as exc:
        raise PolicyConfigError(f"policy file '{path}' is not valid UTF-8: {exc}") from exc

    try:
        raw: object = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyConfigError(f"invalid TOML in '{path}': {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyConfigError(f"policy file '{path}' must contain a TOML table")
    root = raw

    allowed_top_level = {"allow", "deny", "policy", "severity"}
    unknown = sorted(set(root) - allowed_top_level)
    if unknown:
        raise PolicyConfigError(
            f"unknown top-level policy key(s): {', '.join(unknown)}"
        )

    fail_on = Severity.HIGH
    raw_policy = root.get("policy")
    if raw_policy is not None:
        policy_table = _require_table(raw_policy, "[policy]")
        unknown_policy = sorted(set(policy_table) - {"fail_on"})
        if unknown_policy:
            raise PolicyConfigError(
                "unknown [policy] key(s): " + ", ".join(unknown_policy)
            )
        if "fail_on" in policy_table:
            fail_on = _parse_severity(policy_table["fail_on"], "policy.fail_on")

    overrides: dict[str, Severity] = {}
    raw_severity = root.get("severity")
    if raw_severity is not None:
        severity_table = _require_table(raw_severity, "[severity]")
        for rule_id, raw_value in severity_table.items():
            if rule_id not in RULES:
                raise PolicyConfigError(f"unknown rule ID in [severity]: {rule_id}")
            overrides[rule_id] = _parse_severity(
                raw_value, f"severity.{rule_id}"
            )

    allow = _parse_selectors(root.get("allow"), "allow")
    deny = _parse_selectors(root.get("deny"), "deny")
    return PolicyConfig(
        fail_on=fail_on,
        severity_overrides=MappingProxyType(overrides),
        allow=allow,
        deny=deny,
        source=str(path),
    )


def apply_policy(
    findings: Sequence[Finding], config: PolicyConfig
) -> AuditResult:
    """Apply severity overrides, allow/deny selectors, and exit threshold."""

    visible: list[Finding] = []
    suppressed: list[Finding] = []
    for finding in findings:
        adjusted = replace(
            finding,
            severity=config.severity_for(finding.rule_id, finding.severity),
        )
        deny_match = next(
            (entry for entry in config.deny if entry.matches(adjusted)), None
        )
        if deny_match is not None:
            visible.append(
                replace(
                    adjusted,
                    severity=Severity.CRITICAL,
                    policy_denied=True,
                    policy_reason=deny_match.reason,
                )
            )
            continue

        allow_match = next(
            (entry for entry in config.allow if entry.matches(adjusted)), None
        )
        if allow_match is not None:
            suppressed.append(
                replace(adjusted, policy_reason=allow_match.reason)
            )
            continue
        visible.append(adjusted)

    failed = any(
        finding.policy_denied or finding.severity >= config.fail_on
        for finding in visible
    )
    return AuditResult(
        findings=tuple(visible),
        suppressed=tuple(suppressed),
        fail_on=config.fail_on,
        failed=failed,
    )


def pattern_matches(pattern: str, value: str) -> bool:
    """Match a Terraform address with ``*`` and ``?`` wildcards.

    Brackets are treated literally so indexed addresses remain easy to match.
    """

    return _compiled_pattern(pattern).fullmatch(value) is not None


@lru_cache(maxsize=512)
def _compiled_pattern(pattern: str) -> re.Pattern[str]:
    parts: list[str] = []
    for character in pattern:
        if character == "*":
            parts.append(".*")
        elif character == "?":
            parts.append(".")
        else:
            parts.append(re.escape(character))
    return re.compile("".join(parts))


def _require_table(value: object, context: str) -> Mapping[str, object]:
    if not isinstance(value, dict):
        raise PolicyConfigError(f"{context} must be a TOML table")
    return value


def _parse_severity(value: object, context: str) -> Severity:
    if not isinstance(value, str):
        raise PolicyConfigError(
            f"{context} must be one of low, medium, high, or critical"
        )
    try:
        return Severity[value.strip().upper()]
    except KeyError as exc:
        raise PolicyConfigError(
            f"{context} must be one of low, medium, high, or critical; got '{value}'"
        ) from exc


def _parse_selectors(value: object, context: str) -> tuple[PolicySelector, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise PolicyConfigError(f"[[{context}]] entries must be an array of tables")

    selectors: list[PolicySelector] = []
    for index, raw_entry in enumerate(value):
        entry_context = f"{context}[{index}]"
        if not isinstance(raw_entry, dict):
            raise PolicyConfigError(f"[[{context}]] entry {index} must be a table")
        unknown = sorted(set(raw_entry) - {"address", "reason", "rule_id"})
        if unknown:
            raise PolicyConfigError(
                f"unknown key(s) in [[{context}]] entry {index}: "
                + ", ".join(unknown)
            )
        address = _optional_nonempty_string(raw_entry.get("address"), entry_context)
        rule_id = _optional_nonempty_string(raw_entry.get("rule_id"), entry_context)
        reason = _optional_nonempty_string(raw_entry.get("reason"), entry_context)
        if address is None and rule_id is None:
            raise PolicyConfigError(
                f"[[{context}]] entry {index} must set address, rule_id, or both"
            )
        if (
            rule_id is not None
            and "*" not in rule_id
            and "?" not in rule_id
            and rule_id not in RULES
        ):
            raise PolicyConfigError(
                f"[[{context}]] entry {index} uses unknown rule_id '{rule_id}'"
            )
        selectors.append(
            PolicySelector(rule_id=rule_id, address=address, reason=reason)
        )
    return tuple(selectors)


def _optional_nonempty_string(value: object, context: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise PolicyConfigError(f"{context} fields must be non-empty strings")
    return value.strip()
