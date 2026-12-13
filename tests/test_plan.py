from __future__ import annotations

import json
from pathlib import Path

import pytest

from tfplan_audit.plan import PlanLoadError, load_plan


def test_loads_mixed_plan_and_skips_data_changes(fixture_dir: Path) -> None:
    plan = load_plan(fixture_dir / "mixed_plan.json")

    assert plan.terraform_version == "1.9.8"
    assert plan.format_version == "1.2"
    assert len(plan.resource_changes) == 15
    assert plan.warnings == ()
    assert "data.aws_s3_bucket.existing" not in {
        change.address for change in plan.resource_changes
    }


def test_partial_entries_are_skipped_with_warnings(fixture_dir: Path) -> None:
    plan = load_plan(fixture_dir / "partial_plan.json")

    addresses = {change.address for change in plan.resource_changes}
    assert addresses == {
        "aws_instance.missing_type",
        "aws_s3_bucket.partial_public",
    }
    assert len(plan.warnings) == 5
    assert {warning.code for warning in plan.warnings} == {
        "invalid_resource_change",
        "missing_address",
        "missing_change",
        "invalid_actions",
        "missing_resource_type",
    }


def test_invalid_json_has_clear_error(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{not-json", encoding="utf-8")

    with pytest.raises(PlanLoadError, match="invalid JSON"):
        load_plan(path)


def test_root_must_be_object(tmp_path: Path) -> None:
    path = tmp_path / "array.json"
    path.write_text("[]", encoding="utf-8")

    with pytest.raises(PlanLoadError, match="JSON object at the root"):
        load_plan(path)


def test_unrecognized_document_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "other.json"
    path.write_text('{"hello": "world"}', encoding="utf-8")

    with pytest.raises(PlanLoadError, match="does not look like Terraform plan JSON"):
        load_plan(path)


def test_state_document_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps({"format_version": "1.0", "terraform_version": "1.9.8", "values": {}}),
        encoding="utf-8",
    )

    with pytest.raises(PlanLoadError, match="looks like Terraform state"):
        load_plan(path)


def test_missing_resource_changes_is_a_warning(tmp_path: Path) -> None:
    path = tmp_path / "empty.json"
    path.write_text(
        json.dumps({"format_version": "1.2", "terraform_version": "1.9.8"}),
        encoding="utf-8",
    )

    plan = load_plan(path)

    assert plan.resource_changes == ()
    assert [warning.code for warning in plan.warnings] == ["missing_resource_changes"]


def test_non_array_resource_changes_is_fatal(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps({"format_version": "1.2", "resource_changes": {}}),
        encoding="utf-8",
    )

    with pytest.raises(PlanLoadError, match="non-array resource_changes"):
        load_plan(path)


def test_missing_file_is_clear(tmp_path: Path) -> None:
    with pytest.raises(PlanLoadError, match="cannot read plan file"):
        load_plan(tmp_path / "missing.json")
