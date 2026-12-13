from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.helpers import make_change
from tfplan_audit.cli import main


def test_cli_returns_one_for_policy_failure(
    fixture_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = main(
        [str(fixture_dir / "mixed_plan.json"), "--format", "json"]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)

    assert exit_code == 1
    assert payload["policy"]["failed"] is True
    assert captured.err == ""


def test_cli_returns_zero_for_clean_plan(
    fixture_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = main([str(fixture_dir / "clean_plan.json")])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Result: PASS" in captured.out


def test_cli_fail_on_override(
    write_plan, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_plan(
        [
            make_change(
                "aws_s3_bucket.public",
                "aws_s3_bucket",
                ["create"],
                after={"acl": "public-read"},
            )
        ]
    )

    assert main([str(path)]) == 1
    capsys.readouterr()
    assert main([str(path), "--fail-on", "critical"]) == 0
    capsys.readouterr()


def test_cli_writes_sarif_to_file(
    fixture_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "report.sarif"

    exit_code = main(
        [
            str(fixture_dir / "mixed_plan.json"),
            "--format",
            "sarif",
            "--output",
            str(output),
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(output.read_text(encoding="utf-8"))

    assert exit_code == 1
    assert captured.out == ""
    assert payload["version"] == "2.1.0"


def test_cli_returns_two_for_malformed_plan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plan = tmp_path / "bad.json"
    plan.write_text("{not-json", encoding="utf-8")

    exit_code = main([str(plan)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert "error: invalid JSON" in captured.err


def test_cli_returns_two_for_invalid_policy(
    fixture_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = tmp_path / "bad.toml"
    policy.write_text("unknown = true\n", encoding="utf-8")

    exit_code = main(
        [str(fixture_dir / "clean_plan.json"), "--config", str(policy)]
    )
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "unknown top-level policy key" in captured.err


def test_cli_refuses_to_overwrite_plan(
    fixture_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plan = tmp_path / "plan.json"
    plan.write_text(
        (fixture_dir / "clean_plan.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    exit_code = main([str(plan), "--output", str(plan)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "refusing to overwrite" in captured.err
    assert json.loads(plan.read_text(encoding="utf-8"))["format_version"] == "1.2"


def test_cli_writes_config_driven_json(
    fixture_dir: Path, tmp_path: Path
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(
        """
[policy]
fail_on = "critical"
""",
        encoding="utf-8",
    )
    output = tmp_path / "report.json"

    exit_code = main(
        [
            str(fixture_dir / "mixed_plan.json"),
            "--config",
            str(policy),
            "--format",
            "json",
            "--output",
            str(output),
        ]
    )
    payload = json.loads(output.read_text(encoding="utf-8"))

    assert exit_code == 1
    assert payload["policy"]["fail_on"] == "critical"


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as error:
        main(["--version"])

    assert error.value.code == 0
    assert "tfplan-audit 0.1.0" in capsys.readouterr().out


def test_cli_missing_plan_returns_two(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = main([str(tmp_path / "missing.json")])

    assert exit_code == 2
    assert "cannot read plan file" in capsys.readouterr().err
