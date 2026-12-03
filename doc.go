// Package iacsecretsreview is a small, dependency-free Go library: Find secrets in Terraform, Helm and Kustomize files and plan migration to SOPS, Vault or external-secrets. Reports locations and rule IDs only; never prints, copies or logs a secret value
//
// The public API is every exported identifier of this root package. Functions are pure: they do
// no I/O, keep no global mutable state and report invalid input through returned errors.
package iacsecretsreview
