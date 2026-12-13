"""Command-line interface for tfplan-audit."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path

from tfplan_audit import __version__
from tfplan_audit.model import AuditResult, Severity
from tfplan_audit.output import render_json, render_sarif, render_text
from tfplan_audit.plan import PlanDocument, PlanLoadError, load_plan
from tfplan_audit.policy import (
    PolicyConfigError,
    apply_policy,
    load_policy,
)
from tfplan_audit.rules import audit_changes

Renderer = Callable[[PlanDocument, AuditResult, str | None], str]
RENDERERS: dict[str, Renderer] = {
    "text": render_text,
    "json": render_json,
    "sarif": render_sarif,
}


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""

    parser = argparse.ArgumentParser(
        prog="tfplan-audit",
        description=(
            "Audit an existing Terraform plan JSON file for high-risk changes. "
            "This tool never invokes Terraform or a cloud API."
        ),
    )
    parser.add_argument(
        "plan_json",
        type=Path,
        metavar="PLAN_JSON",
        help="JSON file produced by 'terraform show -json <plan-file>'",
    )
    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        help="TOML policy file; built-in defaults are used when omitted",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=sorted(RENDERERS),
        default="text",
        help="report format (default: text)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="write the report to this file instead of stdout",
    )
    parser.add_argument(
        "--fail-on",
        choices=[severity.label for severity in Severity],
        help="override the policy failure threshold",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a documented process exit code."""

    args = build_parser().parse_args(argv)
    plan_path: Path = args.plan_json
    output_path: Path | None = args.output

    if output_path is not None:
        try:
            if plan_path.resolve() == output_path.resolve():
                _error("refusing to overwrite the input plan file")
                return 2
        except OSError as exc:
            _error(f"cannot resolve input/output paths: {exc}")
            return 2

    try:
        plan = load_plan(plan_path)
        policy = load_policy(args.config)
    except (PlanLoadError, PolicyConfigError) as exc:
        _error(str(exc))
        return 2

    if args.fail_on is not None:
        policy = replace(policy, fail_on=Severity[args.fail_on.upper()])

    result = apply_policy(audit_changes(plan.resource_changes), policy)
    content = RENDERERS[args.format](plan, result, policy.source)

    if output_path is None:
        try:
            sys.stdout.write(content)
        except BrokenPipeError:
            return 1
    else:
        try:
            output_path.write_text(content, encoding="utf-8", newline="\n")
        except OSError as exc:
            _error(f"cannot write report to '{output_path}': {exc}")
            return 2

    return 1 if result.failed else 0


def _error(message: str) -> None:
    sys.stderr.write(f"tfplan-audit: error: {message}\n")
