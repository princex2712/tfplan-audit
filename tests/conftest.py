from __future__ import annotations

import json
from collections.abc import Callable
from itertools import count
from pathlib import Path
from typing import Any

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixture_dir() -> Path:
    return FIXTURES


@pytest.fixture
def write_plan(tmp_path: Path) -> Callable[..., Path]:
    sequence = count()

    def _write(resource_changes: list[object], **root_fields: Any) -> Path:
        payload: dict[str, object] = {
            "format_version": "1.2",
            "terraform_version": "1.9.8",
            "resource_changes": resource_changes,
        }
        payload.update(root_fields)
        path = tmp_path / f"plan-{next(sequence)}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    return _write
