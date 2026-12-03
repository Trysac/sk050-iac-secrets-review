# IaC Secrets Review Rules & Remediation Checklist

## Rules Table

| Rule ID | Target | Description | Safe Alternative |
|---|---|---|---|
| `SK050-R01` | Terraform (`.tf`) | `variable` block with a sensitive literal `default` | Remove `default`, set `sensitive = true`, pass at runtime |
| `SK050-R02` | Terraform (`.tf`) | Literal `password`, `token`, `secret`, or `api_key` in resource/module | Reference `var.<name>` or `data.vault_kv_secret_v2` |
| `SK050-R03` | Helm (`values.yaml`) | Literal credential in Helm values file | Use `existingSecret` or encrypt with SOPS |
| `SK050-R04` | Kustomize (`kustomization.yaml`) | `secretGenerator` with inline `literals` | Use `ExternalSecret` or SOPS secret generator |
| `SK050-R05` | Terraform (`.tfvars`) | Versioned `.tfvars` file with literal secrets | Encrypt `.tfvars` with SOPS or inject via CI secret store |
| `SK050-R06` | All IaC files | Inline PEM private key (`-----BEGIN ... PRIVATE KEY-----`) | Store private key in Vault or cloud secret manager |
| `SK050-R07` | Kubernetes (`Secret`) | Committed `Secret` manifest with `data` or `stringData` | Migrate to `ExternalSecret` or encrypt with SOPS |
| `SK050-R08` | Terraform (`.tfstate`) | Versioned Terraform state file committed to repository | Configure remote encrypted state backend and git-ignore `.tfstate` |

## Post-Migration Checklist

- [ ] Scanner exits with code `0` on the repository.
- [ ] No literal secrets exist in `.tf`, `.tfvars`, `values.yaml`, or `kustomization.yaml`.
- [ ] Previously exposed credentials have been rotated in the upstream provider.
- [ ] Git history has been cleaned if the secret was pushed to a shared remote.
