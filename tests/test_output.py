from __future__ import annotations

import json
from pathlib import Path

from tfplan_audit.model import Severity
from tfplan_audit.output import render_json, render_sarif, render_text
from tfplan_audit.plan import PlanDocument, load_plan
from tfplan_audit.policy import (
    PolicyConfig,
    PolicySelector,
    apply_policy,
)
from tfplan_audit.rules import audit_changes


def audited(path: Path, config: PolicyConfig | None = None) -> tuple[PlanDocument, object]:
    plan = load_plan(path)
    result = apply_policy(
        audit_changes(plan.resource_changes), config or PolicyConfig()
    )
    return plan, result


def test_text_report_contains_summary_and_fail_state(fixture_dir: Path) -> None:
    plan, result = audited(fixture_dir / "mixed_plan.json")

    content = render_text(plan, result, None)

    assert "tfplan-audit 0.1.0" in content
    assert "[CRITICAL] TFPLAN003 stateful-destruction" in content
    assert "aws_db_instance.primary" in content
    assert "Result: FAIL" in content
    assert "Suppressed by policy: 0" not in content


def test_text_report_passes_clean_plan(fixture_dir: Path) -> None:
    plan, result = audited(fixture_dir / "clean_plan.json")

    content = render_text(plan, result, None)

    assert "No findings." in content
    assert "Result: PASS" in content


def test_text_report_displays_parser_warnings(fixture_dir: Path) -> None:
    plan, result = audited(fixture_dir / "partial_plan.json")

    content = render_text(plan, result, None)

    assert "Warnings:" in content
    assert "invalid_resource_change" in content
    assert "Parser warnings: 5." in content


def test_json_report_is_structured_and_includes_suppressed(fixture_dir: Path) -> None:
    config = PolicyConfig(
        allow=(PolicySelector(address="aws_db_instance.primary", reason="restore test"),)
    )
    plan, result = audited(fixture_dir / "mixed_plan.json", config)

    payload = json.loads(render_json(plan, result, "policy.toml"))

    assert payload["schema_version"] == "1.0"
    assert payload["policy"]["source"] == "policy.toml"
    assert payload["policy"]["failed"] is True
    assert payload["policy"]["suppressed_count"] == 2
    assert payload["findings"]
    assert {finding["resource_address"] for finding in payload["suppressed"]} == {
        "aws_db_instance.primary"
    }
    severities = {finding["severity"] for finding in payload["findings"]}
    assert "critical" in severities


def test_json_report_has_all_severity_keys(fixture_dir: Path) -> None:
    plan, result = audited(fixture_dir / "clean_plan.json")

    payload = json.loads(render_json(plan, result, None))

    assert payload["summary"]["by_severity"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }
    assert payload["findings"] == []


def test_sarif_report_has_rules_results_and_locations(fixture_dir: Path) -> None:
    plan, result = audited(fixture_dir / "mixed_plan.json")

    payload = json.loads(render_sarif(plan, result, None))

    run = payload["runs"][0]
    assert payload["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "tfplan-audit"
    assert len(run["tool"]["driver"]["rules"]) == 7
    assert run["invocations"][0]["properties"]["policy_failed"] is True
    assert run["results"]
    first = run["results"][0]
    assert first["ruleId"].startswith("TFPLAN")
    assert first["level"] in {"error", "warning", "note"}
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith(
        "mixed_plan.json"
    )
    assert first["partialFingerprints"]["tfplanAudit/v1"]


def test_sarif_report_includes_parser_warnings(fixture_dir: Path) -> None:
    plan, result = audited(fixture_dir / "partial_plan.json")

    payload = json.loads(render_sarif(plan, result, None))
    notifications = payload["runs"][0]["invocations"][0][
        "toolExecutionNotifications"
    ]

    assert len(notifications) == 5
    assert notifications[0]["level"] == "warning"


def test_reports_are_deterministic(fixture_dir: Path) -> None:
    plan, result = audited(fixture_dir / "mixed_plan.json")

    assert render_json(plan, result, None) == render_json(plan, result, None)
    assert render_sarif(plan, result, None) == render_sarif(plan, result, None)


def test_sarif_levels_follow_severity() -> None:
    assert Severity.CRITICAL.sarif_level == "error"
    assert Severity.HIGH.sarif_level == "error"
    assert Severity.MEDIUM.sarif_level == "warning"
    assert Severity.LOW.sarif_level == "note"
