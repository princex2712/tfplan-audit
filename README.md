# tfplan-audit

`tfplan-audit` is a CI-friendly, offline risk auditor for Terraform plan JSON. It reads a
file produced by `terraform show -json <plan-file>` and flags changes that deserve human
review before `terraform apply`.

The tool never invokes Terraform, a cloud API, or a network service. It has no runtime
dependencies beyond Python 3.11 and its standard library.

## What it checks

| Rule | Default severity | Detection |
| --- | --- | --- |
| `TFPLAN001` | high | Delete-only resource action |
| `TFPLAN002` | medium | Replace action (`delete` plus `create`) |
| `TFPLAN003` | critical | Delete or replace of a curated stateful resource type |
| `TFPLAN004` | high | Recognizable public S3/GCS/Azure storage exposure |
| `TFPLAN005` | high | IAM, resource-policy, Azure role, or Kubernetes RBAC wildcards |
| `TFPLAN006` | high | Storage or volume encryption explicitly set to false |
| `TFPLAN007` | high | Security-group, NSG, or GCP firewall ingress open to the world |

Findings are evaluated against the planned resulting state. A delete-only resource has no
resulting state, so configuration checks such as public ACLs or encryption are not run for it.
Terraform data-source changes are ignored.

## Safety and scope

- Input is an existing Terraform plan JSON file. No Terraform binary is called.
- No cloud credentials, APIs, or live resources are needed.
- Malformed JSON and non-plan documents produce exit code `2` with an error on stderr.
- Partial plans are handled defensively. Invalid resource entries are skipped and reported as
  warnings instead of producing a traceback.
- Plan files can contain sensitive values. Keep them out of source control and protect CI
  artifacts. The auditor emits resource addresses and short heuristic messages, not a copy of
  the plan.

## Install

Python 3.11 or newer is required. The project is not published to PyPI here, so install it from
the checkout:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\tfplan-audit.exe --version
```

For development:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy src
.\.venv\Scripts\python.exe -m build
```

On Linux or macOS, the equivalent commands use `.venv/bin/python` and `.venv/bin/tfplan-audit`.

## Local usage

Generate the JSON in a trusted environment, then audit it separately:

```powershell
terraform init
terraform plan -out=tfplan
terraform show -json tfplan > plan.json

tfplan-audit plan.json
tfplan-audit plan.json --config tfplan-audit.toml --format json
tfplan-audit plan.json --format sarif --output tfplan-audit.sarif
```

The console entry point is also available as a module:

```powershell
python -m tfplan_audit plan.json --format text
```

Exit codes:

- `0`: no active finding met the failure threshold and no finding was denied.
- `1`: policy failure, including a denied finding or a finding at/above `fail_on`.
- `2`: unreadable input, invalid JSON, invalid policy, or output error.

Warnings about skipped partial-plan entries do not fail the policy by themselves. Review them
in the text, JSON, or SARIF report.

## Policy configuration

Policy files are TOML and are validated strictly so typos do not silently weaken the gate.
Without `--config`, the built-in defaults are used with `fail_on = "high"`.

```toml
[policy]
# low, medium, high, or critical. The default is high.
fail_on = "high"

[severity]
# Optional per-rule overrides.
TFPLAN002 = "medium"
TFPLAN004 = "critical"

[[allow]]
# Suppress matching findings. An entry must include address, rule_id, or both.
address = "module.sandbox.*"
rule_id = "TFPLAN004"
reason = "Sandbox bucket is intentionally public for a disposable demo"

[[deny]]
# A matching deny wins over allow and forces the finding to critical/failure.
address = "module.production.*"
rule_id = "TFPLAN003"
reason = "Production stateful replacement requires an approved change record"
```

Matching rules:

- Both selectors in an entry must match. `rule_id` accepts an exact rule ID or a pattern.
- `address` matches Terraform addresses. `*` matches any sequence and `?` matches one
  character. Brackets are literal, so `aws_instance.web[0]` matches that indexed address and
  does not accidentally use shell-style character classes.
- Matching is anchored to the full address. `aws_s3_bucket.logs` does not match
  `aws_s3_bucket.logs_archive`.
- Deny has precedence over allow. A denied finding is escalated to `critical`, remains visible,
  and fails regardless of its original severity.
- An allow entry suppresses the finding from active results and records it in JSON output as a
  suppressed finding with the optional reason.
- `--fail-on` overrides the policy threshold for one invocation.

The complete sample configuration is in `examples/tfplan-audit.toml`.

## GitHub Actions

`.github/workflows/ci.yml` runs pytest, Ruff, mypy, and a package build on pushes and pull
requests without cloud credentials. A plan-audit job can install the package and consume a
JSON artifact produced by a separate trusted plan job:

```yaml
      - uses: actions/download-artifact@v4
        with:
          name: terraform-plan-json
          path: artifacts
      - run: python -m pip install .
      - run: tfplan-audit artifacts/plan.json --format sarif --output tfplan-audit.sarif
```

Keep Terraform credentials in the plan-producing job and never run untrusted pull-request code
with production credentials.
