# Zero-Exposure IaC Secret Scanning andTruncated Fingerprinting

Status: accepted (generated, pending human review)

## Context

Teams using coding agents to review Terraform, Helm, and Kustomize files risk leaking hardcoded credentials into the agent's context window, stdout, or logs if the scanner emits matched lines or values.

## Decision

Implement a deterministic, zero-dependency Go library and CLI (iacsec / iac-secrets-review) plus a standalone POSIX sh/awk Lite scanner that detects SK050-R01 through SK050-R08 and emits only file path, line number, rule ID, key name, and a 12-character hex SHA-256 prefix fingerprint, paired with placeholder-only migration plans for SOPS, Vault, and external-secrets.

## Consequences

Secret values never appear in stdout, stderr, JSON, Markdown, or migration skeletons. Users can correlate and allowlist findings deterministically by fingerprint while keeping the repository free of external runtime dependencies.
