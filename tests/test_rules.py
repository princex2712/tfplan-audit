from __future__ import annotations

import json
from pathlib import Path

from tests.helpers import make_change
from tfplan_audit.model import Finding, Severity
from tfplan_audit.plan import load_plan
from tfplan_audit.rules import audit_changes


def _by_rule(findings: tuple[Finding, ...], rule_id: str) -> list[Finding]:
    return [finding for finding in findings if finding.rule_id == rule_id]


def test_mixed_plan_detects_each_required_risk_class(fixture_dir: Path) -> None:
    findings = audit_changes(load_plan(fixture_dir / "mixed_plan.json").resource_changes)

    assert {finding.address for finding in _by_rule(findings, "TFPLAN001")} == {
        "aws_db_instance.primary"
    }
    assert {finding.address for finding in _by_rule(findings, "TFPLAN002")} == {
        "module.app.aws_instance.web"
    }
    assert {finding.address for finding in _by_rule(findings, "TFPLAN003")} == {
        "aws_db_instance.primary"
    }
    assert {finding.address for finding in _by_rule(findings, "TFPLAN004")} == {
        "aws_s3_bucket.public_logs",
        "aws_s3_bucket_policy.public_read",
        "google_storage_bucket_iam_member.public",
        "azurerm_storage_container.assets",
    }
    assert {finding.address for finding in _by_rule(findings, "TFPLAN005")} == {
        "aws_iam_policy.admin"
    }
    assert {finding.address for finding in _by_rule(findings, "TFPLAN006")} == {
        "aws_ebs_volume.data"
    }
    assert {finding.address for finding in _by_rule(findings, "TFPLAN007")} == {
        "aws_security_group.web",
        "aws_security_group.ssh",
    }


def test_clean_plan_has_no_findings(fixture_dir: Path) -> None:
    findings = audit_changes(load_plan(fixture_dir / "clean_plan.json").resource_changes)

    assert findings == ()


def test_world_open_ssh_is_critical_but_https_is_high(fixture_dir: Path) -> None:
    findings = audit_changes(load_plan(fixture_dir / "mixed_plan.json").resource_changes)
    by_address = {
        finding.address: finding for finding in _by_rule(findings, "TFPLAN007")
    }

    assert by_address["aws_security_group.ssh"].severity is Severity.CRITICAL
    assert by_address["aws_security_group.web"].severity is Severity.HIGH


def test_public_access_block_is_detected_only_when_disabled(write_plan) -> None:
    path = write_plan(
        [
            make_change(
                "aws_s3_bucket_public_access_block.disabled",
                "aws_s3_bucket_public_access_block",
                ["create"],
                after={"block_public_acls": False, "block_public_policy": True},
            ),
            make_change(
                "aws_s3_bucket_public_access_block.enabled",
                "aws_s3_bucket_public_access_block",
                ["create"],
                after={"block_public_acls": True, "block_public_policy": True},
            ),
        ]
    )

    findings = _by_rule(
        audit_changes(load_plan(path).resource_changes), "TFPLAN004"
    )

    assert [finding.address for finding in findings] == [
        "aws_s3_bucket_public_access_block.disabled"
    ]


def test_conditional_wildcard_bucket_policy_is_high_not_critical(write_plan) -> None:
    policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": ["s3:GetObject"],
                "Resource": "arn:aws:s3:::assets/*",
                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
            }
        ]
    }
    path = write_plan(
        [
            make_change(
                "aws_s3_bucket_policy.conditional",
                "aws_s3_bucket_policy",
                ["create"],
                after={"policy": json.dumps(policy)},
            )
        ]
    )

    findings = _by_rule(
        audit_changes(load_plan(path).resource_changes), "TFPLAN004"
    )

    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert "under conditions" in findings[0].message


def test_malformed_policy_and_unrelated_wildcard_tags_do_not_crash(write_plan) -> None:
    path = write_plan(
        [
            make_change(
                "aws_iam_policy.malformed",
                "aws_iam_policy",
                ["create"],
                after={"policy": "{not-json", "tags": {"Action": "*"}},
            ),
            make_change(
                "aws_s3_bucket.tagged",
                "aws_s3_bucket",
                ["create"],
                after={"acl": "private", "tags": {"Action": "*"}},
            ),
        ]
    )

    findings = audit_changes(load_plan(path).resource_changes)

    assert findings == ()


def test_resource_only_iam_wildcard_is_medium(write_plan) -> None:
    policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*",
            }
        ]
    }
    path = write_plan(
        [
            make_change(
                "aws_iam_policy.resource_wildcard",
                "aws_iam_policy",
                ["create"],
                after={"policy": json.dumps(policy)},
            )
        ]
    )

    finding = _by_rule(
        audit_changes(load_plan(path).resource_changes), "TFPLAN005"
    )[0]

    assert finding.severity is Severity.MEDIUM


def test_unencrypted_flags_only_explicit_false(write_plan) -> None:
    path = write_plan(
        [
            make_change(
                "aws_ebs_volume.explicit",
                "aws_ebs_volume",
                ["update"],
                after={"encrypted": False},
            ),
            make_change(
                "aws_ebs_volume.unknown",
                "aws_ebs_volume",
                ["update"],
                after={"encrypted": None},
            ),
            make_change(
                "aws_ebs_volume.absent",
                "aws_ebs_volume",
                ["update"],
                after={},
            ),
            make_change(
                "aws_db_instance.encrypted",
                "aws_db_instance",
                ["update"],
                after={"storage_encrypted": True},
            ),
        ]
    )

    findings = _by_rule(
        audit_changes(load_plan(path).resource_changes), "TFPLAN006"
    )

    assert [finding.address for finding in findings] == ["aws_ebs_volume.explicit"]


def test_stateful_detection_does_not_match_policy_suffix(write_plan) -> None:
    path = write_plan(
        [
            make_change(
                "aws_s3_bucket_policy.managed",
                "aws_s3_bucket_policy",
                ["delete", "create"],
                before={"policy": "{}"},
                after={"policy": "{}"},
            ),
            make_change(
                "aws_instance.web",
                "aws_instance",
                ["delete", "create"],
                before={},
                after={},
            ),
        ]
    )

    findings = audit_changes(load_plan(path).resource_changes)

    assert _by_rule(findings, "TFPLAN003") == []
    assert len(_by_rule(findings, "TFPLAN002")) == 2


def test_vpc_rule_open_all_protocols_is_critical(write_plan) -> None:
    path = write_plan(
        [
            make_change(
                "aws_vpc_security_group_ingress_rule.all",
                "aws_vpc_security_group_ingress_rule",
                ["create"],
                after={"cidr_ipv4": "0.0.0.0/0", "ip_protocol": "-1"},
            )
        ]
    )

    finding = _by_rule(
        audit_changes(load_plan(path).resource_changes), "TFPLAN007"
    )[0]

    assert finding.severity is Severity.CRITICAL
    assert "all ports" in finding.message


def test_azure_outbound_and_gcp_private_ranges_are_ignored(write_plan) -> None:
    path = write_plan(
        [
            make_change(
                "azurerm_network_security_rule.outbound",
                "azurerm_network_security_rule",
                ["create"],
                after={
                    "direction": "Outbound",
                    "access": "Allow",
                    "source_address_prefix": "*",
                    "destination_port_range": "*",
                },
            ),
            make_change(
                "google_compute_firewall.private",
                "google_compute_firewall",
                ["create"],
                after={
                    "direction": "INGRESS",
                    "source_ranges": ["10.0.0.0/8"],
                    "allow": [{"protocol": "tcp", "ports": ["22"]}],
                },
            ),
        ]
    )

    assert audit_changes(load_plan(path).resource_changes) == ()


def test_azure_inbound_admin_port_is_critical(write_plan) -> None:
    path = write_plan(
        [
            make_change(
                "azurerm_network_security_rule.rdp",
                "azurerm_network_security_rule",
                ["create"],
                after={
                    "direction": "Inbound",
                    "access": "Allow",
                    "source_address_prefix": "Internet",
                    "destination_port_range": "3389",
                },
            )
        ]
    )

    finding = _by_rule(
        audit_changes(load_plan(path).resource_changes), "TFPLAN007"
    )[0]

    assert finding.severity is Severity.CRITICAL
