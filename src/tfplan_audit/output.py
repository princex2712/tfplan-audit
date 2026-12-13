"""Text, JSON, and SARIF 2.1.0 renderers."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path
from urllib.parse import quote

from tfplan_audit import __version__
from tfplan_audit.model import AuditResult, Finding, Severity
from tfplan_audit.plan import PlanDocument
from tfplan_audit.rules import RULES


def sort_findings(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """Return findings in a stable, severity-first order."""

    return tuple(
        sorted(
            findings,
            key=lambda finding: (
                -int(finding.severity),
                finding.address.casefold(),
                finding.rule_id,
                finding.message,
            ),
        )
    )


def render_text(
    plan: PlanDocument, result: AuditResult, policy_source: str | None
) -> str:
    """Render a concise terminal report."""

    lines = [
        f"tfplan-audit {__version__}",
        f"Plan: {plan.source_path}",
    ]
    if plan.terraform_version:
        lines.append(f"Terraform: {plan.terraform_version}")
    if plan.format_version:
        lines.append(f"Plan format: {plan.format_version}")
    lines.append(f"Audited managed changes: {len(plan.resource_changes)}")
    lines.append(f"Policy: {policy_source or 'built-in defaults'}")
    lines.append("")

    findings = sort_findings(result.findings)
    if findings:
        for finding in findings:
            lines.append(
                f"[{finding.severity.label.upper()}] "
                f"{finding.rule_id} {RULES[finding.rule_id].name}"
            )
            lines.append(
                f"  Resource: {finding.address} ({finding.resource_type})"
            )
            lines.append(f"  Actions: {', '.join(finding.actions)}")
            lines.append(f"  {finding.message}")
            lines.append(f"  Remediation: {finding.remediation}")
            if finding.policy_denied:
                reason = f" ({finding.policy_reason})" if finding.policy_reason else ""
                lines.append(f"  Policy: denied{reason}")
            lines.append("")
    else:
        lines.append("No findings.")
        lines.append("")

    if plan.warnings:
        lines.append("Warnings:")
        for warning in plan.warnings:
            location = f" [{warning.location}]" if warning.location else ""
            lines.append(f"- {warning.code}{location}: {warning.message}")
        lines.append("")

    counts = _severity_counts(findings)
    count_text = ", ".join(f"{count} {severity}" for severity, count in counts.items())
    lines.append(f"Summary: {len(findings)} finding(s): {count_text}.")
    lines.append(
        f"Policy threshold: {result.fail_on.label}; "
        f"{result.failing_count} finding(s) meet or exceed it."
    )
    if result.suppressed:
        lines.append(f"Suppressed by policy: {len(result.suppressed)}.")
    if plan.warnings:
        lines.append(f"Parser warnings: {len(plan.warnings)}.")
    lines.append(f"Result: {'FAIL' if result.failed else 'PASS'}")
    return "\n".join(lines) + "\n"


def render_json(
    plan: PlanDocument, result: AuditResult, policy_source: str | None
) -> str:
    """Render a machine-readable audit report."""

    findings = sort_findings(result.findings)
    suppressed = sort_findings(result.suppressed)
    payload: dict[str, object] = {
        "schema_version": "1.0",
        "tool": {"name": "tfplan-audit", "version": __version__},
        "plan": {
            "path": plan.source_path,
            "terraform_version": plan.terraform_version,
            "format_version": plan.format_version,
            "managed_resource_changes": len(plan.resource_changes),
        },
        "policy": {
            "source": policy_source,
            "fail_on": result.fail_on.label,
            "failed": result.failed,
            "failing_count": result.failing_count,
            "suppressed_count": len(suppressed),
        },
        "summary": {
            "findings": len(findings),
            "by_severity": _severity_counts(findings),
            "by_rule": dict(sorted(Counter(f.rule_id for f in findings).items())),
            "warnings": len(plan.warnings),
        },
        "findings": [_finding_payload(finding) for finding in findings],
        "suppressed": [_finding_payload(finding) for finding in suppressed],
        "warnings": [
            {
                "code": warning.code,
                "message": warning.message,
                "location": warning.location,
            }
            for warning in plan.warnings
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _finding_payload(finding: Finding) -> dict[str, object]:
    return {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.label,
        "resource_address": finding.address,
        "resource_type": finding.resource_type,
        "actions": list(finding.actions),
        "message": finding.message,
        "remediation": finding.remediation,
        "policy_denied": finding.policy_denied,
        "policy_reason": finding.policy_reason,
    }


def _severity_counts(findings: Sequence[Finding]) -> dict[str, int]:
    counts = Counter(finding.severity for finding in findings)
    return {
        severity.label: counts.get(severity, 0)
        for severity in reversed(Severity)
    }


def render_sarif(
    plan: PlanDocument, result: AuditResult, policy_source: str | None
) -> str:
    """Render SARIF 2.1.0 suitable for code-scanning integrations."""

    findings = sort_findings(result.findings)
    ordered_rules = [RULES[rule_id] for rule_id in sorted(RULES)]
    rule_indexes = {rule.rule_id: index for index, rule in enumerate(ordered_rules)}
    artifact_uri = _sarif_uri(plan.source_path)
    notifications: list[dict[str, object]] = [
        {
            "level": "warning",
            "message": {"text": f"{warning.code}: {warning.message}"},
            "properties": {"location": warning.location},
        }
        for warning in plan.warnings
    ]
    payload: dict[str, object] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tfplan-audit",
                        "version": __version__,
                        "rules": [
                            {
                                "id": rule.rule_id,
                                "name": rule.name,
                                "shortDescription": {"text": rule.title},
                                "fullDescription": {"text": rule.description},
                                "defaultConfiguration": {
                                    "level": rule.default_severity.sarif_level
                                },
                                "properties": {
                                    "tags": ["terraform", "security"],
                                    "severity": rule.default_severity.label,
                                },
                            }
                            for rule in ordered_rules
                        ],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": notifications,
                        "properties": {
                            "policy_source": policy_source,
                            "fail_on": result.fail_on.label,
                            "policy_failed": result.failed,
                        },
                    }
                ],
                "results": [
                    _sarif_result(finding, artifact_uri, rule_indexes[finding.rule_id])
                    for finding in findings
                ],
                "properties": {
                    "terraform_version": plan.terraform_version,
                    "plan_format_version": plan.format_version,
                    "suppressed_findings": len(result.suppressed),
                    "parser_warnings": len(plan.warnings),
                },
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _sarif_result(
    finding: Finding, artifact_uri: str, rule_index: int
) -> dict[str, object]:
    fingerprint = hashlib.sha256(
        f"{finding.rule_id}\0{finding.address}\0{finding.message}".encode()
    ).hexdigest()
    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": finding.severity.sarif_level,
        "message": {"text": f"{finding.address}: {finding.message}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri},
                }
            }
        ],
        "partialFingerprints": {"tfplanAudit/v1": fingerprint},
        "properties": {
            "resource_address": finding.address,
            "resource_type": finding.resource_type,
            "terraform_actions": list(finding.actions),
            "severity": finding.severity.label,
            "policy_denied": finding.policy_denied,
            "policy_reason": finding.policy_reason,
        },
    }


def _sarif_uri(path: str) -> str:
    return quote(Path(path).as_posix(), safe="/:@!$&'()*+,;=-._~[]")
