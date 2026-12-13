"""Built-in heuristic detections for high-risk plan changes."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass

from tfplan_audit.model import Finding, Severity
from tfplan_audit.plan import ResourceChange


@dataclass(frozen=True, slots=True)
class RuleDefinition:
    """Static metadata used by reports and SARIF."""

    rule_id: str
    name: str
    title: str
    description: str
    default_severity: Severity
    remediation: str


RULES: dict[str, RuleDefinition] = {
    "TFPLAN001": RuleDefinition(
        rule_id="TFPLAN001",
        name="resource-delete",
        title="Resource deletion",
        description="Terraform plans to delete a managed resource.",
        default_severity=Severity.HIGH,
        remediation="Confirm the deletion is intentional and that required data is backed up.",
    ),
    "TFPLAN002": RuleDefinition(
        rule_id="TFPLAN002",
        name="resource-replace",
        title="Resource replacement",
        description="Terraform plans to delete and re-create a managed resource.",
        default_severity=Severity.MEDIUM,
        remediation=(
            "Review the replacement reason and use a lifecycle policy if disruption is unsafe."
        ),
    ),
    "TFPLAN003": RuleDefinition(
        rule_id="TFPLAN003",
        name="stateful-destruction",
        title="Destructive change to a stateful resource",
        description="A resource classified as stateful will be deleted or replaced.",
        default_severity=Severity.CRITICAL,
        remediation=(
            "Back up data and use a migration or create-before-destroy strategy where possible."
        ),
    ),
    "TFPLAN004": RuleDefinition(
        rule_id="TFPLAN004",
        name="public-storage",
        title="Public object-storage exposure",
        description="The planned state contains a recognizable public storage access pattern.",
        default_severity=Severity.HIGH,
        remediation="Remove public grants and enable provider-level public-access protections.",
    ),
    "TFPLAN005": RuleDefinition(
        rule_id="TFPLAN005",
        name="iam-wildcard",
        title="Wildcard policy permission",
        description=(
            "The planned state contains wildcard IAM, resource-policy, or RBAC permissions."
        ),
        default_severity=Severity.HIGH,
        remediation="Replace wildcard actions and resources with least-privilege permissions.",
    ),
    "TFPLAN006": RuleDefinition(
        rule_id="TFPLAN006",
        name="unencrypted-storage",
        title="Explicitly unencrypted storage",
        description="A storage or volume resource explicitly disables encryption.",
        default_severity=Severity.HIGH,
        remediation="Enable encryption at rest and, where required, customer-managed keys.",
    ),
    "TFPLAN007": RuleDefinition(
        rule_id="TFPLAN007",
        name="world-open-ingress",
        title="Ingress open to the world",
        description="A firewall or security-group ingress rule permits traffic from a world CIDR.",
        default_severity=Severity.HIGH,
        remediation=(
            "Restrict source ranges to trusted networks or place the service behind a proxy."
        ),
    ),
}


STATEFUL_RESOURCE_TYPES = frozenset(
    {
        "aws_backup_vault",
        "aws_db_instance",
        "aws_docdb_cluster",
        "aws_dynamodb_table",
        "aws_ebs_snapshot",
        "aws_ebs_volume",
        "aws_ecr_repository",
        "aws_efs_file_system",
        "aws_elasticache_cluster",
        "aws_elasticache_replication_group",
        "aws_elasticsearch_domain",
        "aws_glacier_vault",
        "aws_kinesis_stream",
        "aws_memorydb_cluster",
        "aws_msk_cluster",
        "aws_neptune_cluster",
        "aws_opensearch_domain",
        "aws_rds_cluster",
        "aws_redshift_cluster",
        "aws_s3_bucket",
        "aws_sqs_queue",
        "azurerm_backup_vault",
        "azurerm_container_registry",
        "azurerm_cosmosdb_account",
        "azurerm_key_vault",
        "azurerm_managed_disk",
        "azurerm_mariadb_server",
        "azurerm_mssql_database",
        "azurerm_mssql_server",
        "azurerm_mysql_server",
        "azurerm_postgresql_server",
        "azurerm_redis_cache",
        "azurerm_storage_account",
        "google_artifact_registry_repository",
        "google_bigtable_instance",
        "google_compute_disk",
        "google_firestore_database",
        "google_redis_instance",
        "google_spanner_instance",
        "google_sql_database_instance",
        "google_storage_bucket",
        "kubernetes_persistent_volume",
        "kubernetes_persistent_volume_claim",
    }
)

_STATEFUL_PREFIXES = (
    "aws_fsx_",
    "azurerm_mysql_flexible_server",
    "azurerm_postgresql_flexible_server",
    "google_sql_database_",
)


def audit_changes(changes: Sequence[ResourceChange]) -> tuple[Finding, ...]:
    """Run all built-in heuristic detectors."""

    findings: list[Finding] = []
    for change in changes:
        findings.extend(_destructive_findings(change))
        if change.has_resulting_state:
            findings.extend(_public_storage_findings(change))
            findings.extend(_iam_wildcard_findings(change))
            findings.extend(_unencrypted_storage_findings(change))
            findings.extend(_world_open_ingress_findings(change))
    return tuple(findings)


def is_stateful_resource(resource_type: str) -> bool:
    """Return whether a resource type is in the curated stateful set."""

    return resource_type in STATEFUL_RESOURCE_TYPES or resource_type.startswith(
        _STATEFUL_PREFIXES
    )


def _destructive_findings(change: ResourceChange) -> list[Finding]:
    findings: list[Finding] = []
    if change.is_delete:
        findings.append(
            _new_finding(
                "TFPLAN001",
                change,
                f"Terraform plans to delete {change.resource_type} '{change.address}'.",
            )
        )
    elif change.is_replace:
        findings.append(
            _new_finding(
                "TFPLAN002",
                change,
                f"Terraform plans to replace {change.resource_type} '{change.address}'.",
            )
        )

    if (change.is_delete or change.is_replace) and is_stateful_resource(
        change.resource_type
    ):
        verb = "delete" if change.is_delete else "replace"
        findings.append(
            _new_finding(
                "TFPLAN003",
                change,
                f"Terraform plans to {verb} stateful resource type "
                f"{change.resource_type} at '{change.address}'.",
            )
        )
    return findings


def _new_finding(
    rule_id: str,
    change: ResourceChange,
    message: str,
    severity: Severity | None = None,
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        title=rule.title,
        severity=severity or rule.default_severity,
        address=change.address,
        resource_type=change.resource_type,
        actions=change.actions,
        message=message,
        remediation=rule.remediation,
    )


def _as_mapping(value: object) -> Mapping[str, object] | None:
    if isinstance(value, Mapping):
        return value
    return None


def _as_strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _iter_mappings(value: object) -> Iterator[Mapping[str, object]]:
    if not isinstance(value, list):
        return
    for item in value:
        mapping = _as_mapping(item)
        if mapping is not None:
            yield mapping


_PUBLIC_ACL_VALUES = frozenset({"public-read", "public-read-write"})
_S3_ACL_TYPES = frozenset(
    {"aws_s3_bucket", "aws_s3_bucket_acl", "aws_s3_object", "aws_s3_object_copy"}
)
_PUBLIC_ACCESS_BLOCK_FIELDS = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)


def _public_storage_findings(change: ResourceChange) -> list[Finding]:
    after = change.after
    if after is None:
        return []

    issues: list[tuple[Severity, str]] = []
    resource_type = change.resource_type

    if resource_type in _S3_ACL_TYPES:
        acl = after.get("acl")
        if isinstance(acl, str) and acl.lower() in _PUBLIC_ACL_VALUES:
            issues.append((Severity.HIGH, f"S3 ACL is explicitly set to '{acl}'."))
        if _contains_public_grant(after.get("grant")):
            issues.append((Severity.HIGH, "S3 ACL grants access to the AllUsers group."))

    if resource_type in {
        "aws_s3_bucket_public_access_block",
        "aws_s3_account_public_access_block",
    }:
        disabled = [
            field
            for field in _PUBLIC_ACCESS_BLOCK_FIELDS
            if after.get(field) is False
        ]
        if disabled:
            issues.append(
                (
                    Severity.HIGH,
                    "S3 public-access-block controls are explicitly disabled: "
                    + ", ".join(disabled)
                    + ".",
                )
            )

    if resource_type == "aws_s3_bucket_policy":
        issues.extend(_public_bucket_policy_issues(after.get("policy")))

    if resource_type in {
        "google_storage_bucket_iam_binding",
        "google_storage_bucket_iam_member",
        "google_storage_bucket_iam_policy",
        "google_storage_bucket_acl",
        "google_storage_default_object_acl",
    }:
        principals = [
            after.get("member"),
            after.get("members"),
            after.get("entity"),
            after.get("role_entity"),
            after.get("policy_data"),
            after.get("predefined_acl"),
        ]
        if any(_contains_public_principal(value) for value in principals):
            issues.append(
                (
                    Severity.CRITICAL,
                    "Cloud Storage access is granted to allUsers or allAuthenticatedUsers.",
                )
            )

    if resource_type == "azurerm_storage_container":
        access_type = after.get("container_access_type")
        if isinstance(access_type, str) and access_type.lower() in {"blob", "container"}:
            issues.append(
                (
                    Severity.CRITICAL,
                    f"Storage container access type '{access_type}' permits anonymous access.",
                )
            )

    if resource_type == "azurerm_storage_account":
        for field in ("allow_nested_items_to_be_public", "allow_blob_public_access"):
            if after.get(field) is True:
                issues.append(
                    (
                        Severity.MEDIUM,
                        f"Storage account enables public object access through {field}.",
                    )
                )

    if not issues:
        return []
    severity = max(item[0] for item in issues)
    message = " ".join(item[1] for item in issues)
    return [_new_finding("TFPLAN004", change, message, severity)]


def _parse_json_object(value: object) -> Mapping[str, object] | None:
    if isinstance(value, Mapping):
        return value
    if not isinstance(value, str):
        return None
    try:
        decoded: object = json.loads(value)
    except json.JSONDecodeError:
        return None
    if isinstance(decoded, dict):
        return decoded
    return None


def _get_ci(mapping: Mapping[str, object], name: str) -> object:
    wanted = name.casefold()
    for key, value in mapping.items():
        if isinstance(key, str) and key.casefold() == wanted:
            return value
    return None


def _is_world_principal(value: object) -> bool:
    if isinstance(value, str):
        return value.strip() == "*"
    if isinstance(value, list):
        return any(_is_world_principal(item) for item in value)
    mapping = _as_mapping(value)
    if mapping is None:
        return False
    for key, item in mapping.items():
        if (
            isinstance(key, str)
            and key.casefold() in {"aws", "canonicaluser"}
            and _is_world_principal(item)
        ):
            return True
    return False


def _public_bucket_policy_issues(policy: object) -> list[tuple[Severity, str]]:
    document = _parse_json_object(policy)
    if document is None:
        return []
    raw_statements = _get_ci(document, "Statement")
    if isinstance(raw_statements, Mapping):
        statements: list[object] = [raw_statements]
    elif isinstance(raw_statements, list):
        statements = raw_statements
    else:
        return []

    issues: list[tuple[Severity, str]] = []
    for raw_statement in statements:
        statement = _as_mapping(raw_statement)
        if statement is None:
            continue
        effect = _get_ci(statement, "Effect")
        if not isinstance(effect, str) or effect.casefold() != "allow":
            continue
        if not _is_world_principal(_get_ci(statement, "Principal")):
            continue
        actions = _as_strings(_get_ci(statement, "Action"))
        if not actions:
            continue
        condition = _get_ci(statement, "Condition")
        conditional = bool(condition)
        severity = Severity.HIGH if conditional else Severity.CRITICAL
        qualifier = "under conditions" if conditional else "without conditions"
        issues.append(
            (
                severity,
                "Bucket policy allows wildcard principal "
                f"{qualifier} for action(s): {', '.join(actions[:4])}.",
            )
        )
    return issues


def _contains_public_principal(value: object) -> bool:
    if isinstance(value, str):
        lowered = value.casefold()
        return "allusers" in lowered or "allauthenticatedusers" in lowered
    if isinstance(value, list):
        return any(_contains_public_principal(item) for item in value)
    mapping = _as_mapping(value)
    if mapping is None:
        return False
    return any(_contains_public_principal(item) for item in mapping.values())


def _contains_public_grant(value: object) -> bool:
    if isinstance(value, str):
        return "allusers" in value.casefold()
    if isinstance(value, list):
        return any(_contains_public_grant(item) for item in value)
    mapping = _as_mapping(value)
    if mapping is None:
        return False
    return any(_contains_public_grant(item) for item in mapping.values())


_POLICY_FIELD_NAMES = frozenset(
    {"assume_role_policy", "policy", "policy_data", "policy_document"}
)
_AWS_POLICY_TYPES = frozenset(
    {
        "aws_ecr_repository_policy",
        "aws_kms_key",
        "aws_s3_access_point",
        "aws_s3_bucket_policy",
        "aws_secretsmanager_secret_policy",
        "aws_sns_topic_policy",
        "aws_sqs_queue_policy",
    }
)


def _iam_wildcard_findings(change: ResourceChange) -> list[Finding]:
    after = change.after
    if after is None:
        return []

    evidence: list[str] = []
    severities: list[Severity] = []
    resource_type = change.resource_type

    if resource_type.startswith("aws_iam_") or resource_type in _AWS_POLICY_TYPES:
        for path, raw_policy in _find_policy_documents(after):
            document = _parse_json_object(raw_policy)
            if document is None:
                continue
            for statement_path, statement in _iter_statements(document, path):
                actions = _as_strings(_get_ci(statement, "Action"))
                wildcard_actions = [
                    action for action in actions if "*" in action or "?" in action
                ]
                resources = _as_strings(_get_ci(statement, "Resource"))
                wildcard_resources = [item for item in resources if item == "*"]

                if wildcard_actions:
                    evidence.append(
                        f"{statement_path}.Action contains {', '.join(wildcard_actions[:5])}"
                    )
                    severities.append(
                        Severity.CRITICAL
                        if "*" in wildcard_actions
                        else Severity.HIGH
                    )
                if wildcard_resources:
                    evidence.append(f"{statement_path}.Resource is '*'")
                    severities.append(Severity.MEDIUM if not wildcard_actions else Severity.HIGH)

    if resource_type == "azurerm_role_definition":
        for index, permission in enumerate(_iter_mappings(after.get("permissions"))):
            actions = _as_strings(permission.get("actions"))
            wildcard_actions = [
                action for action in actions if "*" in action or "?" in action
            ]
            if wildcard_actions:
                evidence.append(
                    f"permissions[{index}].actions contains "
                    f"{', '.join(wildcard_actions[:5])}"
                )
                severities.append(Severity.HIGH)

    if resource_type.startswith("kubernetes_") and (
        resource_type.endswith("_role") or resource_type.endswith("_cluster_role")
    ):
        raw_rules = after.get("rule", after.get("rules"))
        for index, rule in enumerate(_iter_mappings(raw_rules)):
            verbs = _as_strings(rule.get("verbs"))
            if "*" in verbs:
                evidence.append(f"rule[{index}].verbs contains '*'")
                severities.append(Severity.HIGH)
            resources = _as_strings(rule.get("resources"))
            if "*" in resources:
                evidence.append(f"rule[{index}].resources contains '*'")
                severities.append(Severity.MEDIUM)

    if not evidence:
        return []
    severity = max(severities)
    return [
        _new_finding(
            "TFPLAN005",
            change,
            "Policy includes wildcard permission(s): " + "; ".join(evidence) + ".",
            severity,
        )
    ]


def _find_policy_documents(
    value: object, path: str = ""
) -> Iterator[tuple[str, object]]:
    mapping = _as_mapping(value)
    if mapping is not None:
        for raw_key, child in mapping.items():
            if not isinstance(raw_key, str):
                continue
            child_path = f"{path}.{raw_key}" if path else raw_key
            if raw_key.casefold() in _POLICY_FIELD_NAMES:
                yield child_path, child
            yield from _find_policy_documents(child, child_path)
        return
    if isinstance(value, list):
        for index, child in enumerate(value):
            yield from _find_policy_documents(child, f"{path}[{index}]")


def _iter_statements(
    document: Mapping[str, object], path: str
) -> Iterator[tuple[str, Mapping[str, object]]]:
    raw_statements = _get_ci(document, "Statement")
    if isinstance(raw_statements, Mapping):
        statement = _as_mapping(raw_statements)
        if statement is not None:
            yield f"{path}.Statement", statement
        return
    if not isinstance(raw_statements, list):
        return
    for index, raw_statement in enumerate(raw_statements):
        statement = _as_mapping(raw_statement)
        if statement is not None:
            yield f"{path}.Statement[{index}]", statement


_UNENCRYPTED_FIELDS: dict[str, tuple[str, ...]] = {
    "aws_db_instance": ("storage_encrypted",),
    "aws_docdb_cluster": ("storage_encrypted",),
    "aws_ebs_snapshot": ("encrypted",),
    "aws_ebs_volume": ("encrypted",),
    "aws_efs_file_system": ("encrypted",),
    "aws_elasticache_replication_group": ("at_rest_encryption_enabled",),
    "aws_neptune_cluster": ("storage_encrypted",),
    "aws_rds_cluster": ("storage_encrypted",),
    "aws_redshift_cluster": ("encrypted",),
}


def _unencrypted_storage_findings(change: ResourceChange) -> list[Finding]:
    after = change.after
    if after is None:
        return []
    fields = _UNENCRYPTED_FIELDS.get(change.resource_type)
    if not fields:
        return []
    disabled = [field for field in fields if after.get(field) is False]
    if not disabled:
        return []
    return [
        _new_finding(
            "TFPLAN006",
            change,
            "Encryption is explicitly disabled through: " + ", ".join(disabled) + ".",
        )
    ]


_WORLD_CIDRS = frozenset({"0.0.0.0/0", "::/0"})
_AZURE_WORLD_PREFIXES = frozenset(
    {"*", "0.0.0.0/0", "::/0", "any", "internet"}
)
_SENSITIVE_PORTS = frozenset(
    {21, 22, 23, 25, 445, 1433, 1521, 2375, 2376, 3306, 3389, 5432, 5900,
     6379, 9200, 11211, 27017}
)


def _world_open_ingress_findings(change: ResourceChange) -> list[Finding]:
    after = change.after
    if after is None:
        return []

    issues: list[tuple[Severity, str]] = []
    resource_type = change.resource_type
    if resource_type in {"aws_security_group", "aws_default_security_group"}:
        for index, rule in enumerate(_iter_mappings(after.get("ingress"))):
            issue = _aws_ingress_issue(rule, f"ingress[{index}]")
            if issue is not None:
                issues.append(issue)
    elif resource_type == "aws_security_group_rule":
        rule_type = after.get("type")
        if isinstance(rule_type, str) and rule_type.casefold() == "ingress":
            issue = _aws_ingress_issue(after, "security group rule")
            if issue is not None:
                issues.append(issue)
    elif resource_type == "aws_vpc_security_group_ingress_rule":
        issue = _aws_vpc_ingress_issue(after)
        if issue is not None:
            issues.append(issue)
    elif resource_type in {
        "azurerm_network_security_group",
        "azurerm_network_security_rule",
    }:
        raw_rules = (
            after.get("security_rule")
            if resource_type == "azurerm_network_security_group"
            else [after]
        )
        for index, rule in enumerate(_iter_mappings(raw_rules)):
            issue = _azure_ingress_issue(rule, f"security rule {index}")
            if issue is not None:
                issues.append(issue)
    elif resource_type == "google_compute_firewall":
        issue = _gcp_ingress_issue(after)
        if issue is not None:
            issues.append(issue)

    if not issues:
        return []
    severity = max(item[0] for item in issues)
    message = " ".join(item[1] for item in issues)
    return [_new_finding("TFPLAN007", change, message, severity)]


def _world_cidrs(value: object) -> list[str]:
    return [item for item in _as_strings(value) if item.strip().lower() in _WORLD_CIDRS]


def _azure_world_prefixes(value: object) -> list[str]:
    return [
        item
        for item in _as_strings(value)
        if item.strip().casefold() in _AZURE_WORLD_PREFIXES
    ]


def _to_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _ports_are_all(from_port: object, to_port: object, protocol: object) -> bool:
    protocol_text = protocol.casefold() if isinstance(protocol, str) else ""
    if protocol_text in {"-1", "*", "all", "any"}:
        return True
    start = _to_int(from_port)
    end = _to_int(to_port)
    return start == 0 and end == 65535


def _has_sensitive_port(
    from_port: object, to_port: object, protocol: object
) -> bool:
    protocol_text = protocol.casefold() if isinstance(protocol, str) else ""
    if protocol_text in {"icmp", "icmpv6", "1", "58"}:
        return False
    start = _to_int(from_port)
    end = _to_int(to_port)
    if start is None or end is None:
        return False
    low, high = sorted((start, end))
    return any(low <= port <= high for port in _SENSITIVE_PORTS)


def _port_description(from_port: object, to_port: object, protocol: object) -> str:
    protocol_text = protocol if isinstance(protocol, str) and protocol else "any"
    if _ports_are_all(from_port, to_port, protocol):
        return "all ports"
    start = _to_int(from_port)
    end = _to_int(to_port)
    if start is not None and end is not None:
        if start == end:
            return f"{protocol_text} port {start}"
        return f"{protocol_text} ports {low_high(start, end)}"
    return f"{protocol_text} traffic"


def low_high(first: int, second: int) -> str:
    """Format a port span in ascending order."""

    low, high = sorted((first, second))
    return f"{low}-{high}"


def _aws_ingress_issue(
    rule: Mapping[str, object], location: str
) -> tuple[Severity, str] | None:
    cidrs = _world_cidrs(rule.get("cidr_blocks")) + _world_cidrs(
        rule.get("ipv6_cidr_blocks")
    )
    if not cidrs:
        return None
    from_port = rule.get("from_port")
    to_port = rule.get("to_port")
    protocol = rule.get("protocol")
    severity = (
        Severity.CRITICAL
        if _ports_are_all(from_port, to_port, protocol)
        or _has_sensitive_port(from_port, to_port, protocol)
        else Severity.HIGH
    )
    return (
        severity,
        f"{location} permits {', '.join(cidrs)} on "
        f"{_port_description(from_port, to_port, protocol)}.",
    )


def _aws_vpc_ingress_issue(after: Mapping[str, object]) -> tuple[Severity, str] | None:
    cidrs = _world_cidrs(after.get("cidr_ipv4")) + _world_cidrs(
        after.get("cidr_ipv6")
    )
    if not cidrs:
        return None
    protocol = after.get("ip_protocol")
    from_port = after.get("from_port")
    to_port = after.get("to_port")
    severity = (
        Severity.CRITICAL
        if _ports_are_all(from_port, to_port, protocol)
        or _has_sensitive_port(from_port, to_port, protocol)
        else Severity.HIGH
    )
    return (
        severity,
        f"VPC ingress rule permits {', '.join(cidrs)} on "
        f"{_port_description(from_port, to_port, protocol)}.",
    )


def _azure_ingress_issue(
    rule: Mapping[str, object], location: str
) -> tuple[Severity, str] | None:
    direction = rule.get("direction")
    access = rule.get("access")
    if not isinstance(direction, str) or direction.casefold() != "inbound":
        return None
    if not isinstance(access, str) or access.casefold() != "allow":
        return None

    source_prefixes = _azure_world_prefixes(
        rule.get("source_address_prefix")
    ) + _azure_world_prefixes(rule.get("source_address_prefixes"))
    if not source_prefixes:
        return None

    raw_ports = _as_strings(rule.get("destination_port_range")) + _as_strings(
        rule.get("destination_port_ranges")
    )
    all_ports = False
    sensitive = False
    descriptions: list[str] = []
    for raw_port in raw_ports:
        specification = raw_port.strip()
        descriptions.append(specification)
        if specification == "*":
            all_ports = True
            continue
        if "-" in specification:
            start_text, end_text = specification.split("-", 1)
            start = _to_int(start_text)
            end = _to_int(end_text)
        else:
            start = _to_int(specification)
            end = start
        if start is None or end is None:
            continue
        if _ports_are_all(start, end, ""):
            all_ports = True
        if any(start <= port <= end for port in _SENSITIVE_PORTS):
            sensitive = True

    port_text = ", ".join(descriptions) if descriptions else "unspecified ports"
    severity = Severity.CRITICAL if all_ports or sensitive else Severity.HIGH
    return (
        severity,
        f"{location} permits {', '.join(source_prefixes)} on Azure inbound "
        f"destination port scope {port_text}.",
    )


def _gcp_ingress_issue(after: Mapping[str, object]) -> tuple[Severity, str] | None:
    direction = after.get("direction")
    if isinstance(direction, str) and direction.casefold() != "ingress":
        return None
    if after.get("disabled") is True:
        return None
    cidrs = _world_cidrs(after.get("source_ranges"))
    if not cidrs:
        return None

    allow_blocks = list(_iter_mappings(after.get("allow")))
    if not allow_blocks:
        return None

    all_ports = False
    sensitive = False
    descriptions: list[str] = []
    for block in allow_blocks:
        protocol = block.get("protocol")
        protocol_text = protocol if isinstance(protocol, str) else "any"
        ports = _as_strings(block.get("ports"))
        if protocol_text.casefold() in {"all", "*"}:
            all_ports = True
            descriptions.append("all protocols")
            continue
        if not ports:
            all_ports = True
            descriptions.append(f"all {protocol_text} ports")
            continue
        for raw_port in ports:
            descriptions.append(f"{protocol_text}/{raw_port}")
            specification = raw_port.strip()
            if "-" in specification:
                start_text, end_text = specification.split("-", 1)
                start = _to_int(start_text)
                end = _to_int(end_text)
            else:
                start = _to_int(specification)
                end = start
            if start is None or end is None:
                continue
            if _ports_are_all(start, end, protocol):
                all_ports = True
            if any(start <= port <= end for port in _SENSITIVE_PORTS):
                sensitive = True

    severity = Severity.CRITICAL if all_ports or sensitive else Severity.HIGH
    return (
        severity,
        f"GCP ingress firewall permits {', '.join(cidrs)} on "
        f"{', '.join(descriptions)}.",
    )
