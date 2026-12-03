# Usage Guide

`iacsec` (also available as `iac-secrets-review`) is a deterministic, offline CLI tool that detects hardcoded credentials in Terraform, Helm, and Kustomize files and generates migration skeletons for SOPS, HashiCorp Vault, and Kubernetes External Secrets Operator (`external-secrets`).

It never prints, logs, or copies any secret value.

## Commands

### `scan`

```bash
iacsec scan <path> [--format json|md] [--allowlist .iacsec.yaml]
```

Scans a file or directory recursively for rules `SK050-R01` through `SK050-R08`.

Flags:
- `--format json|md`: Output format (default: `json`).
- `--allowlist <file>`: Path to an allowlist YAML file. If omitted and `<path>/.iacsec.yaml` exists, it is loaded automatically.

### `plan`

```bash
iacsec plan <path> --target sops|vault|eso [--format md|json] [--allowlist .iacsec.yaml]
```

Produces a step-by-step migration plan mapping each finding to a redacted placeholder for the chosen backend (`sops`, `vault`, or `eso`).

### `migrate`

```bash
iacsec migrate <file> --target sops|vault|eso --dry-run
```

Generates a configuration skeleton (SOPS config + redacted placeholders, Terraform Vault data source, or Kubernetes `ExternalSecret` manifest) containing only safe markers (`<REPLACE_WITH_...>`).

## Exit Codes

- `0`: Clean scan (no findings) or successful `plan` / `migrate` execution.
- `1`: One or more findings of severity `error` were detected.
- `2`: Invalid CLI usage, unsupported format/target, file size limit exceeded, or I/O error.
