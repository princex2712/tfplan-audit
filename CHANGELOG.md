# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-13

### Added

- Offline Terraform plan JSON parser with tolerance for partial plan entries.
- Detectors for destructive deletes/replacements, stateful destruction, public
  object-storage exposure, IAM wildcards, explicitly unencrypted storage, and
  world-open ingress rules.
- TOML policy configuration with severity overrides, allow/deny selectors, and
  configurable failure threshold.
- Text, JSON, and SARIF 2.1.0 output plus documented exit codes.
- Synthetic test fixtures, examples, GitHub Actions CI, and a composite action
  example for auditing an existing plan artifact without cloud credentials.
