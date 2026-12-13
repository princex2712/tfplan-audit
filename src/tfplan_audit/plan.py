"""Defensive reader for ``terraform show -json`` plan documents."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from tfplan_audit.model import PlanWarning

JsonObject = Mapping[str, object]


class PlanLoadError(ValueError):
    """Raised when a file cannot be interpreted safely as plan JSON."""


@dataclass(frozen=True, slots=True)
class ResourceChange:
    """The subset of a Terraform resource change used by the auditors."""

    address: str
    resource_type: str
    actions: tuple[str, ...]
    before: JsonObject | None
    after: JsonObject | None
    mode: str

    @property
    def is_delete(self) -> bool:
        """Return true only for a delete without a re-create."""

        return "delete" in self.actions and "create" not in self.actions

    @property
    def is_replace(self) -> bool:
        """Return true when Terraform will delete and re-create the resource."""

        return "delete" in self.actions and "create" in self.actions

    @property
    def has_resulting_state(self) -> bool:
        """Return true when the plan leaves a desired state to inspect."""

        return not self.is_delete and self.after is not None


@dataclass(frozen=True, slots=True)
class PlanDocument:
    """Auditable content and non-fatal warnings from a plan file."""

    source_path: str
    terraform_version: str | None
    format_version: str | None
    resource_changes: tuple[ResourceChange, ...]
    warnings: tuple[PlanWarning, ...]


_PLAN_MARKERS = {
    "configuration",
    "format_version",
    "planned_values",
    "prior_state",
    "resource_changes",
    "terraform_version",
}


def load_plan(path: Path) -> PlanDocument:
    """Read a Terraform plan JSON file without invoking Terraform."""

    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PlanLoadError(f"cannot read plan file '{path}': {exc}") from exc
    except UnicodeError as exc:
        raise PlanLoadError(f"plan file '{path}' is not valid UTF-8: {exc}") from exc

    try:
        raw_root: object = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PlanLoadError(
            f"invalid JSON in '{path}' at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc

    if not isinstance(raw_root, dict):
        raise PlanLoadError(f"plan file '{path}' must contain a JSON object at the root")

    root = cast("dict[str, object]", raw_root)
    if not _PLAN_MARKERS.intersection(root):
        raise PlanLoadError(
            f"plan file '{path}' does not look like Terraform plan JSON "
            "(expected format_version, terraform_version, planned_values, "
            "resource_changes, or configuration)"
        )
    if (
        "resource_changes" not in root
        and "planned_values" not in root
        and "values" in root
    ):
        raise PlanLoadError(
            f"plan file '{path}' looks like Terraform state, not a Terraform plan; "
            "run 'terraform show -json <plan-file>'"
        )

    warnings: list[PlanWarning] = []
    raw_changes = root.get("resource_changes")
    if raw_changes is None:
        warnings.append(
            PlanWarning(
                code="missing_resource_changes",
                message="plan has no resource_changes array; no resource changes were audited",
            )
        )
        raw_change_items: list[object] = []
    elif not isinstance(raw_changes, list):
        raise PlanLoadError(f"plan file '{path}' has a non-array resource_changes field")
    else:
        raw_change_items = raw_changes

    changes: list[ResourceChange] = []
    for index, raw_item in enumerate(raw_change_items):
        location = f"resource_changes[{index}]"
        if not isinstance(raw_item, dict):
            warnings.append(
                PlanWarning(
                    code="invalid_resource_change",
                    message="resource change entry is not an object; skipped",
                    location=location,
                )
            )
            continue

        item = cast("dict[str, object]", raw_item)
        raw_address = item.get("address")
        if not isinstance(raw_address, str) or not raw_address.strip():
            warnings.append(
                PlanWarning(
                    code="missing_address",
                    message="resource change has no non-empty string address; skipped",
                    location=location,
                )
            )
            continue
        address = raw_address.strip()

        raw_mode = item.get("mode", "managed")
        mode = raw_mode if isinstance(raw_mode, str) else "managed"
        if mode == "data":
            continue

        raw_type = item.get("type")
        if isinstance(raw_type, str) and raw_type.strip():
            resource_type = raw_type.strip()
        else:
            resource_type = "unknown"
            warnings.append(
                PlanWarning(
                    code="missing_resource_type",
                    message=(
                        "resource change has no resource type; "
                        "type-specific checks were skipped"
                    ),
                    location=address,
                )
            )

        raw_change = item.get("change")
        if not isinstance(raw_change, dict):
            warnings.append(
                PlanWarning(
                    code="missing_change",
                    message="resource change has no change object; skipped",
                    location=address,
                )
            )
            continue
        change = cast("dict[str, object]", raw_change)

        raw_actions = change.get("actions")
        if not isinstance(raw_actions, list):
            warnings.append(
                PlanWarning(
                    code="invalid_actions",
                    message="change.actions is not an array; resource skipped",
                    location=address,
                )
            )
            continue
        action_values: list[str] = []
        invalid_actions = False
        for action in raw_actions:
            if isinstance(action, str) and action:
                action_values.append(action)
            else:
                invalid_actions = True
        if invalid_actions or not action_values:
            warnings.append(
                PlanWarning(
                    code="invalid_actions",
                    message="change.actions contains invalid or empty values; resource skipped",
                    location=address,
                )
            )
            continue

        changes.append(
            ResourceChange(
                address=address,
                resource_type=resource_type,
                actions=tuple(action_values),
                before=_read_state(change, "before", address, warnings),
                after=_read_state(change, "after", address, warnings),
                mode=mode,
            )
        )

    return PlanDocument(
        source_path=str(path),
        terraform_version=_optional_string(root.get("terraform_version")),
        format_version=_optional_string(root.get("format_version")),
        resource_changes=tuple(changes),
        warnings=tuple(warnings),
    )


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _read_state(
    change: dict[str, object],
    key: str,
    address: str,
    warnings: list[PlanWarning],
) -> JsonObject | None:
    if key not in change:
        return None
    value = change[key]
    if value is None:
        return None
    if isinstance(value, dict):
        return cast("dict[str, object]", value)
    warnings.append(
        PlanWarning(
            code=f"invalid_{key}",
            message=f"change.{key} is not an object or null; resulting-state checks were skipped",
            location=address,
        )
    )
    return None
