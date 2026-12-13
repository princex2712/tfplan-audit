from __future__ import annotations

from pathlib import Path

import pytest

from tfplan_audit.model import Finding, Severity
from tfplan_audit.policy import (
    PolicyConfig,
    PolicyConfigError,
    PolicySelector,
    apply_policy,
    load_policy,
    pattern_matches,
)


def make_finding(
    address: str,
    rule_id: str = "TFPLAN004",
    severity: Severity = Severity.HIGH,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title="Test finding",
        severity=severity,
        address=address,
        resource_type="aws_s3_bucket",
        actions=("update",),
        message="Synthetic finding.",
        remediation="Synthetic remediation.",
    )


def test_pattern_matching_is_exact_and_supports_explicit_globs() -> None:
    assert pattern_matches("module.app.*", "module.app.aws_s3_bucket.logs")
    assert not pattern_matches("module.app.*", "module.application.aws_s3_bucket.logs")
    assert not pattern_matches("aws_s3_bucket.logs", "aws_s3_bucket.logs_archive")
    assert pattern_matches("aws_instance.web[0]", "aws_instance.web[0]")
    assert not pattern_matches("aws_instance.web[0]", "aws_instance.web0")
    assert pattern_matches("aws_instance.web[?]", "aws_instance.web[2]")


def test_allow_suppresses_only_exact_address_by_default() -> None:
    findings = (
        make_finding("aws_s3_bucket.logs"),
        make_finding("aws_s3_bucket.logs_archive"),
    )
    config = PolicyConfig(
        allow=(PolicySelector(address="aws_s3_bucket.logs", reason="approved"),)
    )

    result = apply_policy(findings, config)

    assert [finding.address for finding in result.findings] == [
        "aws_s3_bucket.logs_archive"
    ]
    assert [finding.address for finding in result.suppressed] == [
        "aws_s3_bucket.logs"
    ]
    assert result.suppressed[0].policy_reason == "approved"


def test_allow_glob_can_cover_module_members() -> None:
    findings = (make_finding("module.app.aws_s3_bucket.logs"),)
    config = PolicyConfig(
        allow=(PolicySelector(address="module.app.*", reason="sandbox"),)
    )

    result = apply_policy(findings, config)

    assert result.findings == ()
    assert len(result.suppressed) == 1
    assert not result.failed


def test_deny_overrides_allow_and_forces_failure() -> None:
    findings = (make_finding("module.production.aws_s3_bucket.logs"),)
    config = PolicyConfig(
        fail_on=Severity.CRITICAL,
        allow=(
            PolicySelector(address="module.production.*", reason="temporary allow"),
        ),
        deny=(
            PolicySelector(
                address="module.production.*",
                rule_id="TFPLAN004",
                reason="production storage is protected",
            ),
        ),
    )

    result = apply_policy(findings, config)

    assert len(result.findings) == 1
    assert result.suppressed == ()
    assert result.findings[0].policy_denied
    assert result.findings[0].severity is Severity.CRITICAL
    assert result.findings[0].policy_reason == "production storage is protected"
    assert result.failed


def test_severity_override_controls_threshold_result() -> None:
    findings = (make_finding("aws_s3_bucket.logs"),)
    config = PolicyConfig(
        fail_on=Severity.HIGH,
        severity_overrides={"TFPLAN004": Severity.LOW},
    )

    result = apply_policy(findings, config)

    assert result.findings[0].severity is Severity.LOW
    assert not result.failed
    assert result.failing_count == 0


def test_medium_threshold_fails_medium_finding() -> None:
    result = apply_policy(
        (make_finding("aws_ebs_volume.data", "TFPLAN002", Severity.MEDIUM),),
        PolicyConfig(fail_on=Severity.MEDIUM),
    )

    assert result.failed
    assert result.failing_count == 1


def test_loads_valid_toml_policy(tmp_path: Path) -> None:
    path = tmp_path / "policy.toml"
    path.write_text(
        """
[policy]
fail_on = "medium"

[severity]
TFPLAN002 = "low"

[[allow]]
address = "module.sandbox.*"
rule_id = "TFPLAN004"
reason = "sandbox storage is public by design"

[[deny]]
address = "module.production.*"
reason = "production changes require a human exception"
""",
        encoding="utf-8",
    )

    config = load_policy(path)

    assert config.fail_on is Severity.MEDIUM
    assert config.severity_overrides == {"TFPLAN002": Severity.LOW}
    assert config.allow[0].address == "module.sandbox.*"
    assert config.allow[0].rule_id == "TFPLAN004"
    assert config.deny[0].reason == "production changes require a human exception"
    assert config.source == str(path)


def test_default_policy_uses_high_threshold() -> None:
    config = load_policy(None)

    assert config.fail_on is Severity.HIGH
    assert config.allow == ()
    assert config.deny == ()
    assert config.source is None


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("unknown = true\n", "unknown top-level"),
        ("[policy]\nfail_on = 'severe'\n", "must be one of"),
        ("[policy]\nother = true\n", "unknown \\[policy\\]"),
        ("[severity]\nTFPLAN999 = 'high'\n", "unknown rule ID"),
        ("[[allow]]\nreason = 'missing selectors'\n", "must set address"),
        ("[[deny]]\nrule_id = 'TFPLAN999'\n", "unknown rule_id"),
        ("[[allow]]\naddress = 'x'\nother = true\n", "unknown key"),
    ],
)
def test_invalid_policy_has_actionable_error(
    tmp_path: Path, content: str, message: str
) -> None:
    path = tmp_path / "bad-policy.toml"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(PolicyConfigError, match=message):
        load_policy(path)


def test_invalid_toml_and_missing_policy_file(tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.toml"
    invalid.write_text("[[[", encoding="utf-8")

    with pytest.raises(PolicyConfigError, match="invalid TOML"):
        load_policy(invalid)
    with pytest.raises(PolicyConfigError, match="cannot read policy file"):
        load_policy(tmp_path / "missing.toml")


def test_empty_selector_never_matches() -> None:
    assert not PolicySelector().matches(make_finding("aws_s3_bucket.logs"))
