---
name: iac-secrets-review
description: "Find secrets in Terraform, Helm and Kustomize files and plan migration to SOPS, Vault or external-secrets. Reports locations and rule IDs only; never prints, copies or logs a secret value."
metadata:
  version: "1.0.0"
---

# IaC Secrets Review (Lite)

## When to Use

Activate this skill when the user asks:
- "Are there secrets in my Terraform or Helm files?"
- "Migrate this secret to external-secrets."
- "Encrypt values.yaml with SOPS."
- "How do I use Vault with this Terraform module?"
- Or when reviewing `values.yaml`, `*.tfvars`, `*.tf`, or `kustomization.yaml`.

## When NOT to use

- Secrets in application code, git history or CI variables: use a general secret scanner such as gitleaks.
- A secret in an approved agent command: use agent-config-audit, which includes a rotation plan.
- Rotating or revoking the found secret: the skill reports locations and plans migration; rotation happens in the provider.
- Reviewing the infrastructure change itself: use terraform-plan-review or helm-chart-review.
- IaC formats other than Terraform, Helm and Kustomize: the rules do not cover them.

## Safety Invariant

Never read, print, copy, or log the literal secret value. Always run the scanner script or `iacsec` CLI first so only file paths, line numbers, and rule IDs enter the conversation context.

## Agent Workflow

1. **Scan without exposing values**:
   Run the standalone POSIX script (works without building the Go CLI):
   ```sh
   sh skill/iac-secrets-review/scripts/scan.sh <path>
   ```
   Or, if the `iacsec` CLI is installed:
   ```sh
   iacsec scan <path> --format md
   ```
2. **Classify each finding**:
   Determine from the key name and file path whether the finding is a real secret, a sample placeholder, or an already-safe reference (`var.`, `existingSecret`, `ExternalSecret`).
3. **Select a migration target**:
   Choose **SOPS** (GitOps encrypted files), **Vault** (dynamic or KV secrets in Terraform/Kubernetes), or **external-secrets** (Kubernetes `ExternalSecret` CRD).
4. **Generate the migration plan and redacted skeleton**:
   Replace literal assignments with placeholders (`<REPLACE_WITH_...>`) or external references. Never copy the secret value.
5. **User moves the secret value**:
   Instruct the user to store the secret value directly in SOPS, Vault, or their cloud secret manager outside the agent session.
6. **Verify clean state**:
   Re-run `sh skill/iac-secrets-review/scripts/scan.sh <path>` and confirm exit code `0`.
7. **Post-remediation reminder**:
   Remind the user to rotate any exposed credential and purge it from Git history.

## References

- See `references/rules-checklist.md` for the rule table (`SK050-R01` through `SK050-R08`) and remediation checklist.
