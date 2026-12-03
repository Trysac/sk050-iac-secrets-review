# Rules Reference

Every rule emits only the file path, 1-based line number, rule ID, kind, attribute key, and a 12-character truncated SHA-256 fingerprint. Secret values are never included.

## SK050-R01

- **What**: Terraform `variable` block with a literal sensitive `default` value.
- **Why**: Default values in `.tf` files are committed to version control and baked into module consumers.
- **Fix**: Remove the `default` attribute, set `sensitive = true`, and inject the value via secret store data sources or runtime variables.
- **Heuristic caveat**: Triggers when the variable name matches sensitive keywords (`password`, `secret`, `token`, `api_key`, etc.) and `default` is a non-empty literal string.

## SK050-R02

- **What**: Hardcoded `password`, `token`, `secret`, or `api_key` literal inside a Terraform `resource`, `module`, or `locals` block.
- **Why**: Literal credentials in resources expose secrets both in Git and in Terraform plan/state outputs.
- **Fix**: Replace the literal with `var.<name>` or a `data.vault_kv_secret_v2` / cloud secret manager reference.
- **Heuristic caveat**: Expressions referencing `var.`, `local.`, `data.`, `module.`, or `ephemeral.` are treated as safe references.

## SK050-R03

- **What**: Literal credential in Helm `values.yaml` (or `values-*.yaml`).
- **Why**: Helm values files are typically committed in plain text in GitOps repositories.
- **Fix**: Encrypt the values file with SOPS (`sops --encrypt`) or reference an existing Kubernetes Secret (`existingSecret`) managed by `external-secrets`.
- **Heuristic caveat**: Keys containing `existingSecret`, `secretName`, or `secretRef`, as well as files containing a `sops:` metadata block, are ignored.

## SK050-R04

- **What**: Kustomize `secretGenerator` block containing inline `literals`.
- **Why**: Inline literals in `kustomization.yaml` store plaintext credentials directly in version control.
- **Fix**: Migrate to a SOPS-encrypted generator plugin or replace with an `ExternalSecret` manifest.
- **Heuristic caveat**: Inspects `literals:` entries under `secretGenerator:` in Kustomize manifests.

## SK050-R05

- **What**: Versioned `.tfvars` file containing literal sensitive key-value assignments.
- **Why**: `.tfvars` files committed to the repository expose environment credentials to anyone with read access.
- **Fix**: Encrypt `.tfvars` with SOPS or retrieve secrets dynamically via Terraform data sources.
- **Heuristic caveat**: Matches sensitive attribute names assigned to non-placeholder string literals in `*.tfvars`.

## SK050-R06

- **What**: Inline PEM private key (`-----BEGIN ... PRIVATE KEY-----`).
- **Why**: Committed private keys allow immediate impersonation or decryption of traffic and state.
- **Fix**: Revoke and rotate the key immediately, store the new key in Vault or a cloud secret manager, and purge Git history.
- **Heuristic caveat**: Matches standard PKCS#1, PKCS#8, EC, DSA, and OpenSSH private key PEM headers; public keys and certificates are not flagged.

## SK050-R07

- **What**: Kubernetes `Secret` manifest with committed `data` (base64) or `stringData` entries.
- **Why**: Base64 encoding in Kubernetes `Secret` manifests is encoding, not encryption; anyone can decode the secret.
- **Fix**: Replace the `Secret` manifest with an `ExternalSecret` (`external-secrets.io/v1beta1`) or encrypt the manifest with SOPS.
- **Heuristic caveat**: Manifests containing a top-level `sops:` metadata block or empty/templated values (`{{ ... }}`) are not flagged.

## SK050-R08

- **What**: Versioned Terraform state file (`*.tfstate` or `*.tfstate.backup`).
- **Why**: Terraform state stores every resource attribute in plaintext, even variables marked `sensitive = true`.
- **Fix**: Move state to an encrypted remote backend (S3, GCS, Azure Blob, or Terraform Cloud), remove `.tfstate` from Git history, and rotate all credentials managed by the state.
- **Heuristic caveat**: Empty state stubs (`"resources": []`) used in unit tests are ignored.
