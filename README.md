# iac-secrets-review

Find secrets in Terraform, Helm and Kustomize files and plan migration to SOPS, Vault or external-secrets. Reports locations and rule IDs only; never prints, copies or logs a secret value.

## Install

```bash
go install ./cmd/iacsec
```

## Use it in an agent

The skill is the folder `skill/iac-secrets-review/`. Copy it to where your agent looks for skills; for Claude Code:

```sh
git clone --depth 1 https://github.com/Trysac/sk050-iac-secrets-review.git
mkdir -p ~/.claude/skills
cp -r sk050-iac-secrets-review/skill/iac-secrets-review ~/.claude/skills/
```

Start a new session and ask for the task ("Are there secrets in my Terraform or Helm files?") or call it by name: `/iac-secrets-review`.

## Usage

```go
report, err := iacsecretsreview.Scan("./infra", nil)
if err != nil {
    panic(err)
}
out, _ := iacsecretsreview.FormatReport(report, "json")
fmt.Println(out)
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings detected |
| 1 | Error-severity findings detected |
| 2 | Usage error or unreadable input |

## Why not grep?

Grep and standard shell tools expose plaintext secrets in logs, terminal buffers, and CI artifacts. This utility uses deterministic cryptographic fingerprints (12-char SHA-256) to correlate secrets without ever loading the raw value into memory or output, and it executes without network or environment variable access.

[Security Model](docs/SECURITY.md)
