package iacsecretsreview

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// MaxFileSize is the default maximum size in bytes for any single analyzed file (4 MiB).
const MaxFileSize = 4 * 1024 * 1024

// MaxDirectoryDepth is the maximum directory recursion depth when walking trees.
const MaxDirectoryDepth = 32

// ErrorCode identifies a stable machine-readable error category.
type ErrorCode string

const (
	// ErrCodeInvalidInput indicates missing or invalid CLI arguments or paths.
	ErrCodeInvalidInput ErrorCode = "INVALID_INPUT"
	// ErrCodeFileTooLarge indicates an input file exceeds MaxFileSize.
	ErrCodeFileTooLarge ErrorCode = "FILE_TOO_LARGE"
	// ErrCodeMaxDepthExceeded indicates directory recursion exceeded MaxDirectoryDepth.
	ErrCodeMaxDepthExceeded ErrorCode = "MAX_DEPTH_EXCEEDED"
	// ErrCodeIO indicates a filesystem read error.
	ErrCodeIO ErrorCode = "IO_ERROR"
	// ErrCodeUnsupportedTarget indicates an invalid migration target.
	ErrCodeUnsupportedTarget ErrorCode = "UNSUPPORTED_TARGET"
	// ErrCodeInvalidFormat indicates an unsupported output format.
	ErrCodeInvalidFormat ErrorCode = "INVALID_FORMAT"
)

// Error is the single base error type for iacsecretsreview.
// Its message is guaranteed never to contain secret values or more than 200 characters of input.
type Error struct {
	Code    ErrorCode
	Message string
}

// Error returns the formatted error string.
func (e *Error) Error() string {
	msg := e.Message
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return fmt.Sprintf("iacsecretsreview [%s]: %s", e.Code, msg)
}

// NewError constructs a typed Error with safe message truncation.
func NewError(code ErrorCode, msg string) *Error {
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return &Error{Code: code, Message: msg}
}

// RuleID identifies one of the SK050 rules.
type RuleID string

const (
	// RuleR01 detects a Terraform variable block with a sensitive default value.
	RuleR01 RuleID = "SK050-R01"
	// RuleR02 detects a literal password, token, secret, or api_key in a Terraform resource or module.
	RuleR02 RuleID = "SK050-R02"
	// RuleR03 detects a literal credential in Helm values.yaml.
	RuleR03 RuleID = "SK050-R03"
	// RuleR04 detects a Kustomize secretGenerator with inline literals.
	RuleR04 RuleID = "SK050-R04"
	// RuleR05 detects a versioned .tfvars file containing literal secrets.
	RuleR05 RuleID = "SK050-R05"
	// RuleR06 detects an inline PEM private key header.
	RuleR06 RuleID = "SK050-R06"
	// RuleR07 detects a Kubernetes Secret manifest with base64 data or stringData in the repository.
	RuleR07 RuleID = "SK050-R07"
	// RuleR08 detects a versioned Terraform state file (.tfstate).
	RuleR08 RuleID = "SK050-R08"
)

// RuleMeta describes a rule's metadata without exposing sensitive values.
type RuleMeta struct {
	ID          RuleID `json:"id"`
	Kind        string `json:"kind"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

// Rules returns the canonical list of all supported rules in stable order.
func Rules() []RuleMeta {
	return []RuleMeta{
		{ID: RuleR01, Kind: "terraform-variable-default", Severity: "error", Description: "Terraform variable with sensitive default value"},
		{ID: RuleR02, Kind: "terraform-resource-literal", Severity: "error", Description: "Literal password, token, or key in Terraform resource or module"},
		{ID: RuleR03, Kind: "helm-values-credential", Severity: "error", Description: "Literal credential in Helm values file"},
		{ID: RuleR04, Kind: "kustomize-secret-generator-literal", Severity: "error", Description: "Kustomize secretGenerator with inline literal secret"},
		{ID: RuleR05, Kind: "terraform-tfvars-secret", Severity: "error", Description: "Versioned Terraform .tfvars file with literal secret"},
		{ID: RuleR06, Kind: "pem-private-key", Severity: "error", Description: "Inline PEM private key block"},
		{ID: RuleR07, Kind: "k8s-secret-data", Severity: "error", Description: "Kubernetes Secret manifest with committed data or stringData"},
		{ID: RuleR08, Kind: "terraform-state-file", Severity: "error", Description: "Versioned Terraform state file (.tfstate)"},
	}
}

// Finding represents a detected secret location without the secret value.
type Finding struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Rule        RuleID `json:"rule"`
	Kind        string `json:"kind"`
	Severity    string `json:"severity"`
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
	Message     string `json:"message"`
}

// ScanReport holds the deterministic list of findings.
type ScanReport struct {
	Findings []Finding `json:"findings"`
}

// Allowlist holds rules, files, fingerprints, or placeholder values to ignore during scanning.
type Allowlist struct {
	Fingerprints map[string]bool
	Rules        map[RuleID]bool
	Paths        []string
	Values       map[string]bool
}

// NewAllowlist returns an initialized empty Allowlist.
func NewAllowlist() *Allowlist {
	return &Allowlist{
		Fingerprints: make(map[string]bool),
		Rules:        make(map[RuleID]bool),
		Values:       make(map[string]bool),
	}
}

// LoadAllowlist parses a simple YAML allowlist file (.iacsec.yaml).
func LoadAllowlist(path string) (*Allowlist, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, NewError(ErrCodeIO, fmt.Sprintf("cannot stat allowlist: %s", filepath.Base(path)))
	}
	if info.Size() > MaxFileSize {
		return nil, NewError(ErrCodeFileTooLarge, "allowlist file exceeds maximum size limit")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, NewError(ErrCodeIO, fmt.Sprintf("cannot read allowlist: %s", filepath.Base(path)))
	}
	return ParseAllowlist(string(data)), nil
}

// ParseAllowlist parses allowlist YAML content.
// Supported sections:
//
//	fingerprints:
//	  - "a1b2c3d4e5f6"
//	rules:
//	  - "SK050-R01"
//	paths:
//	  - "examples/"
//	values:
//	  - "changeme-example"
func ParseAllowlist(content string) *Allowlist {
	al := NewAllowlist()
	var section string
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasSuffix(trimmed, ":") && !strings.HasPrefix(trimmed, "-") {
			section = strings.TrimSuffix(trimmed, ":")
			continue
		}
		if strings.HasPrefix(trimmed, "-") {
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			item = unquoteValue(item)
			if item == "" {
				continue
			}
			switch section {
			case "fingerprints":
				al.Fingerprints[item] = true
			case "rules":
				al.Rules[RuleID(item)] = true
			case "paths":
				al.Paths = append(al.Paths, item)
			case "values":
				al.Values[item] = true
				al.Fingerprints[FingerprintSecret(item)] = true
			}
		}
	}
	return al
}

// IsAllowed returns true if a finding or raw secret value is covered by the allowlist.
func (a *Allowlist) IsAllowed(relPath string, rule RuleID, rawSecret string, fp string) bool {
	if a == nil {
		return false
	}
	if a.Rules[rule] {
		return true
	}
	if a.Fingerprints[fp] {
		return true
	}
	if rawSecret != "" && a.Values[rawSecret] {
		return true
	}
	for _, p := range a.Paths {
		if p != "" && (relPath == p || strings.HasPrefix(relPath, p) || strings.Contains(relPath, p)) {
			return true
		}
	}
	return false
}

// FingerprintSecret computes a 12-character hex SHA-256 prefix of the secret value.
// This provides a deterministic identifier without exposing any part of the secret.
func FingerprintSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:6])
}

// ScanOptions configures a Scan operation.
type ScanOptions struct {
	Allowlist   *Allowlist
	MaxFileSize int64
}

// Scan analyzes a file or directory tree for IaC secrets.
func Scan(rootPath string, opts *ScanOptions) (*ScanReport, error) {
	if strings.TrimSpace(rootPath) == "" {
		return nil, NewError(ErrCodeInvalidInput, "scan path must not be empty")
	}
	maxSize := int64(MaxFileSize)
	var al *Allowlist
	if opts != nil {
		if opts.MaxFileSize > 0 {
			maxSize = opts.MaxFileSize
		}
		al = opts.Allowlist
	}

	info, err := os.Stat(rootPath)
	if err != nil {
		return nil, NewError(ErrCodeIO, fmt.Sprintf("path not found: %s", filepath.Base(rootPath)))
	}

	var findings []Finding
	if !info.IsDir() {
		if info.Size() > maxSize {
			return nil, NewError(ErrCodeFileTooLarge, fmt.Sprintf("file exceeds size limit: %s", filepath.Base(rootPath)))
		}
		rel := filepath.ToSlash(rootPath)
		f, err := scanSingleFile(rootPath, rel, al)
		if err != nil {
			return nil, err
		}
		findings = append(findings, f...)
	} else {
		cleanRoot := filepath.Clean(rootPath)
		err = filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return NewError(ErrCodeIO, fmt.Sprintf("walk error on %s", filepath.Base(p)))
			}
			rel, relErr := filepath.Rel(cleanRoot, p)
			if relErr != nil {
				rel = p
			}
			relSlash := filepath.ToSlash(rel)
			if relSlash != "." {
				depth := strings.Count(relSlash, "/") + 1
				if depth > MaxDirectoryDepth {
					return NewError(ErrCodeMaxDepthExceeded, "maximum directory depth exceeded")
				}
			}
			if d.IsDir() {
				base := d.Name()
				if base == ".git" || base == ".terraform" || base == "node_modules" || base == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			fInfo, infoErr := d.Info()
			if infoErr != nil {
				return NewError(ErrCodeIO, fmt.Sprintf("stat error on %s", filepath.Base(p)))
			}
			if fInfo.Size() > maxSize {
				return NewError(ErrCodeFileTooLarge, fmt.Sprintf("file exceeds size limit: %s", filepath.Base(p)))
			}
			displayPath := filepath.ToSlash(filepath.Join(rootPath, rel))
			if rootPath == "." {
				displayPath = relSlash
			}
			f, scanErr := scanSingleFile(p, displayPath, al)
			if scanErr != nil {
				return scanErr
			}
			findings = append(findings, f...)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	sortFindings(findings)
	if findings == nil {
		findings = []Finding{}
	}
	return &ScanReport{Findings: findings}, nil
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].Rule != findings[j].Rule {
			return findings[i].Rule < findings[j].Rule
		}
		return findings[i].Key < findings[j].Key
	})
}

var (
	rePEMHeader     = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`)
	reTFVariable    = regexp.MustCompile(`^\s*variable\s+"([^"]+)"\s*\{`)
	reTFDefault     = regexp.MustCompile(`^\s*default\s*=\s*(.+)$`)
	reTFAssign      = regexp.MustCompile(`^\s*([A-Za-z0-9_.-]+)\s*=\s*(.+)$`)
	reYAMLKeyVal    = regexp.MustCompile(`^(\s*)([A-Za-z0-9_.-]+)\s*:\s*(.*)$`)
	reYAMLListKV    = regexp.MustCompile(`^\s*-\s*([A-Za-z0-9_.-]+)=(.+)$`)
	reSensitiveName = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|api_key|apikey|access_key|private_key|client_secret|auth_token|db_pass|master_password)`)
)

func scanSingleFile(diskPath, displayPath string, al *Allowlist) ([]Finding, error) {
	base := filepath.Base(diskPath)
	lowerBase := strings.ToLower(base)

	// Rule SK050-R08: Versioned Terraform state file (.tfstate or .tfstate.backup)
	if strings.HasSuffix(lowerBase, ".tfstate") || strings.HasSuffix(lowerBase, ".tfstate.backup") {
		raw, err := os.ReadFile(diskPath)
		if err != nil {
			return nil, NewError(ErrCodeIO, fmt.Sprintf("cannot read file: %s", base))
		}
		// Check if the state file is non-empty and not an empty stub
		trimmed := strings.TrimSpace(string(raw))
		if trimmed != "" && !strings.Contains(trimmed, `"resources": []`) {
			fp := FingerprintSecret(displayPath + ":tfstate")
			if !al.IsAllowed(displayPath, RuleR08, "", fp) {
				return []Finding{{
					File:        displayPath,
					Line:        1,
					Rule:        RuleR08,
					Kind:        "terraform-state-file",
					Severity:    "error",
					Key:         "tfstate",
					Fingerprint: fp,
					Message:     "Versioned Terraform state file (.tfstate) committed to repository",
				}}, nil
			}
		}
		return nil, nil
	}

	if !isSupportedIaCFile(lowerBase) {
		return nil, nil
	}

	raw, err := os.ReadFile(diskPath)
	if err != nil {
		return nil, NewError(ErrCodeIO, fmt.Sprintf("cannot read file: %s", base))
	}
	content := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(content, "\n")

	var findings []Finding

	// Rule SK050-R06: Inline PEM private key check across all supported IaC files.
	for idx, line := range lines {
		if rePEMHeader.MatchString(line) {
			// Extract the line after header if available to fingerprint uniquely without exposing it
			secretMat := line
			if idx+1 < len(lines) {
				secretMat = lines[idx+1]
			}
			fp := FingerprintSecret(secretMat)
			if !al.IsAllowed(displayPath, RuleR06, strings.TrimSpace(secretMat), fp) {
				findings = append(findings, Finding{
					File:        displayPath,
					Line:        idx + 1,
					Rule:        RuleR06,
					Kind:        "pem-private-key",
					Severity:    "error",
					Key:         "private_key_pem",
					Fingerprint: fp,
					Message:     "Inline PEM private key detected",
				})
			}
		}
	}

	switch {
	case strings.HasSuffix(lowerBase, ".tf"):
		findings = append(findings, scanTerraformFile(displayPath, lines, al)...)
	case strings.HasSuffix(lowerBase, ".tfvars"):
		findings = append(findings, scanTFVarsFile(displayPath, lines, al)...)
	case isYAMLFile(lowerBase):
		findings = append(findings, scanYAMLFile(displayPath, lowerBase, lines, al)...)
	}

	return findings, nil
}

func isSupportedIaCFile(lowerBase string) bool {
	if strings.HasSuffix(lowerBase, ".tf") ||
		strings.HasSuffix(lowerBase, ".tfvars") ||
		strings.HasSuffix(lowerBase, ".yaml") ||
		strings.HasSuffix(lowerBase, ".yml") ||
		strings.HasSuffix(lowerBase, ".pem") ||
		strings.HasSuffix(lowerBase, ".key") {
		return true
	}
	return false
}

func isYAMLFile(lowerBase string) bool {
	return strings.HasSuffix(lowerBase, ".yaml") || strings.HasSuffix(lowerBase, ".yml")
}

func scanTerraformFile(displayPath string, lines []string, al *Allowlist) []Finding {
	var findings []Finding
	inVarBlock := false
	currentVarName := ""
	braceDepth := 0

	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}

		if !inVarBlock {
			if m := reTFVariable.FindStringSubmatch(line); m != nil {
				inVarBlock = true
				currentVarName = m[1]
				braceDepth = countBraces(line)
				continue
			}
		} else {
			braceDepth += countBraces(line)
			if m := reTFDefault.FindStringSubmatch(line); m != nil {
				rawVal := strings.TrimSpace(m[1])
				if reSensitiveName.MatchString(currentVarName) && isLiteralSecretValue(rawVal) {
					unq := unquoteValue(rawVal)
					fp := FingerprintSecret(unq)
					if !al.IsAllowed(displayPath, RuleR01, unq, fp) {
						findings = append(findings, Finding{
							File:        displayPath,
							Line:        idx + 1,
							Rule:        RuleR01,
							Kind:        "terraform-variable-default",
							Severity:    "error",
							Key:         currentVarName,
							Fingerprint: fp,
							Message:     fmt.Sprintf("Terraform variable %q defines a sensitive default value", currentVarName),
						})
					}
				}
			}
			if braceDepth <= 0 {
				inVarBlock = false
				currentVarName = ""
				braceDepth = 0
			}
			continue
		}

		// Outside variable block: check resource/module/locals assignments (Rule SK050-R02)
		if m := reTFAssign.FindStringSubmatch(line); m != nil {
			key := m[1]
			rawVal := strings.TrimSpace(m[2])
			if key != "default" && reSensitiveName.MatchString(key) && isLiteralSecretValue(rawVal) {
				unq := unquoteValue(rawVal)
				fp := FingerprintSecret(unq)
				if !al.IsAllowed(displayPath, RuleR02, unq, fp) {
					findings = append(findings, Finding{
						File:        displayPath,
						Line:        idx + 1,
						Rule:        RuleR02,
						Kind:        "terraform-resource-literal",
						Severity:    "error",
						Key:         key,
						Fingerprint: fp,
						Message:     fmt.Sprintf("Hardcoded sensitive attribute %q in Terraform configuration", key),
					})
				}
			}
		}
	}
	return findings
}

func scanTFVarsFile(displayPath string, lines []string, al *Allowlist) []Finding {
	var findings []Finding
	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if m := reTFAssign.FindStringSubmatch(line); m != nil {
			key := m[1]
			rawVal := strings.TrimSpace(m[2])
			if reSensitiveName.MatchString(key) && isLiteralSecretValue(rawVal) {
				unq := unquoteValue(rawVal)
				fp := FingerprintSecret(unq)
				if !al.IsAllowed(displayPath, RuleR05, unq, fp) {
					findings = append(findings, Finding{
						File:        displayPath,
						Line:        idx + 1,
						Rule:        RuleR05,
						Kind:        "terraform-tfvars-secret",
						Severity:    "error",
						Key:         key,
						Fingerprint: fp,
						Message:     fmt.Sprintf("Versioned .tfvars file defines sensitive key %q", key),
					})
				}
			}
		}
	}
	return findings
}

func scanYAMLFile(displayPath, lowerBase string, lines []string, al *Allowlist) []Finding {
	var findings []Finding

	isKustomize := strings.HasPrefix(lowerBase, "kustomization.") || hasYAMLContent(lines, "secretGenerator:")
	isK8sSecret := isKubernetesSecretManifest(lines)
	isValues := strings.Contains(lowerBase, "values")

	if isKustomize {
		findings = append(findings, scanKustomizeSecretGenerator(displayPath, lines, al)...)
	}
	if isK8sSecret {
		findings = append(findings, scanKubernetesSecretManifest(displayPath, lines, al)...)
	}
	if isValues || (!isKustomize && !isK8sSecret && !isExternalSecretManifest(lines)) {
		findings = append(findings, scanHelmValues(displayPath, lines, al)...)
	}
	return findings
}

func hasYAMLContent(lines []string, needle string) bool {
	for _, l := range lines {
		if strings.Contains(l, needle) {
			return true
		}
	}
	return false
}

func isExternalSecretManifest(lines []string) bool {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "kind:") {
			k := strings.TrimSpace(strings.TrimPrefix(t, "kind:"))
			if k == "ExternalSecret" || k == "ClusterExternalSecret" || k == "SecretStore" || k == "ClusterSecretStore" {
				return true
			}
		}
	}
	return false
}

func isKubernetesSecretManifest(lines []string) bool {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "kind:") {
			k := strings.TrimSpace(strings.TrimPrefix(t, "kind:"))
			k = unquoteValue(k)
			if k == "Secret" {
				return true
			}
		}
	}
	return false
}

func scanKustomizeSecretGenerator(displayPath string, lines []string, al *Allowlist) []Finding {
	var findings []Finding
	inSecretGenerator := false
	inLiterals := false
	literalsIndent := -1

	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if strings.HasPrefix(trimmed, "secretGenerator:") {
			inSecretGenerator = true
			inLiterals = false
			continue
		}
		if inSecretGenerator && indent == 0 && !strings.HasPrefix(trimmed, "-") {
			inSecretGenerator = false
			inLiterals = false
		}
		if !inSecretGenerator {
			continue
		}
		if strings.HasPrefix(trimmed, "literals:") {
			inLiterals = true
			literalsIndent = indent
			continue
		}
		if inLiterals {
			if indent <= literalsIndent && !strings.HasPrefix(trimmed, "-") {
				inLiterals = false
				continue
			}
			if m := reYAMLListKV.FindStringSubmatch(line); m != nil {
				key := strings.TrimSpace(m[1])
				rawVal := strings.TrimSpace(m[2])
				if isLiteralSecretValue(rawVal) {
					unq := unquoteValue(rawVal)
					fp := FingerprintSecret(unq)
					if !al.IsAllowed(displayPath, RuleR04, unq, fp) {
						findings = append(findings, Finding{
							File:        displayPath,
							Line:        idx + 1,
							Rule:        RuleR04,
							Kind:        "kustomize-secret-generator-literal",
							Severity:    "error",
							Key:         key,
							Fingerprint: fp,
							Message:     fmt.Sprintf("Kustomize secretGenerator defines inline literal for %q", key),
						})
					}
				}
			}
		}
	}
	return findings
}

func scanKubernetesSecretManifest(displayPath string, lines []string, al *Allowlist) []Finding {
	var findings []Finding
	// Ignore SOPS-encrypted Secret manifests
	for _, l := range lines {
		if strings.TrimSpace(l) == "sops:" {
			return nil
		}
	}

	inDataSection := false
	dataIndent := -1

	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "---" {
			inDataSection = false
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if trimmed == "data:" || trimmed == "stringData:" {
			inDataSection = true
			dataIndent = indent
			continue
		}
		if inDataSection {
			if indent <= dataIndent {
				inDataSection = false
				continue
			}
			if m := reYAMLKeyVal.FindStringSubmatch(line); m != nil {
				key := m[2]
				rawVal := strings.TrimSpace(m[3])
				if isLiteralSecretValue(rawVal) {
					unq := unquoteValue(rawVal)
					fp := FingerprintSecret(unq)
					if !al.IsAllowed(displayPath, RuleR07, unq, fp) {
						findings = append(findings, Finding{
							File:        displayPath,
							Line:        idx + 1,
							Rule:        RuleR07,
							Kind:        "k8s-secret-data",
							Severity:    "error",
							Key:         key,
							Fingerprint: fp,
							Message:     fmt.Sprintf("Kubernetes Secret manifest contains committed secret key %q", key),
						})
					}
				}
			}
		}
	}
	return findings
}

func scanHelmValues(displayPath string, lines []string, al *Allowlist) []Finding {
	var findings []Finding
	// Ignore SOPS-encrypted files
	for _, l := range lines {
		if strings.TrimSpace(l) == "sops:" {
			return nil
		}
	}
	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := reYAMLKeyVal.FindStringSubmatch(line); m != nil {
			key := m[2]
			rawVal := strings.TrimSpace(m[3])
			// Ignore existingSecret / secretName / secretKeyRef references
			lowerKey := strings.ToLower(key)
			if strings.Contains(lowerKey, "existingsecret") ||
				strings.Contains(lowerKey, "secretname") ||
				strings.Contains(lowerKey, "secretkey") ||
				strings.Contains(lowerKey, "secretref") {
				continue
			}
			if reSensitiveName.MatchString(key) && isLiteralSecretValue(rawVal) {
				unq := unquoteValue(rawVal)
				fp := FingerprintSecret(unq)
				if !al.IsAllowed(displayPath, RuleR03, unq, fp) {
					findings = append(findings, Finding{
						File:        displayPath,
						Line:        idx + 1,
						Rule:        RuleR03,
						Kind:        "helm-values-credential",
						Severity:    "error",
						Key:         key,
						Fingerprint: fp,
						Message:     fmt.Sprintf("Helm values file contains literal credential for %q", key),
					})
				}
			}
		}
	}
	return findings
}

func countBraces(s string) int {
	// Strip comments and quoted strings for simple brace counting
	count := 0
	inQuotes := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' && (i == 0 || s[i-1] != '\\') {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes {
			if c == '#' {
				break
			}
			if c == '{' {
				count++
			} else if c == '}' {
				count--
			}
		}
	}
	return count
}

func unquoteValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	// Strip trailing inline comments if unquoted or after quote
	if len(trimmed) >= 2 {
		if (trimmed[0] == '"' && strings.HasSuffix(trimmed, "\"")) ||
			(trimmed[0] == '\'' && strings.HasSuffix(trimmed, "'")) {
			return trimmed[1 : len(trimmed)-1]
		}
	}
	if idx := strings.Index(trimmed, " #"); idx != -1 {
		trimmed = strings.TrimSpace(trimmed[:idx])
		return unquoteValue(trimmed)
	}
	return trimmed
}

func isLiteralSecretValue(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" || trimmed == "~" || trimmed == `""` || trimmed == "''" || trimmed == "{}" || trimmed == "[]" {
		return false
	}
	unq := unquoteValue(trimmed)
	if unq == "" || unq == "null" || unq == "true" || unq == "false" {
		return false
	}
	// Check safe references and expressions
	lower := strings.ToLower(unq)
	if strings.HasPrefix(trimmed, "var.") ||
		strings.HasPrefix(trimmed, "local.") ||
		strings.HasPrefix(trimmed, "data.") ||
		strings.HasPrefix(trimmed, "module.") ||
		strings.HasPrefix(trimmed, "ephemeral.") ||
		strings.HasPrefix(trimmed, "random_") ||
		strings.HasPrefix(trimmed, "vault_") ||
		strings.HasPrefix(trimmed, "aws_secretsmanager_") ||
		strings.HasPrefix(trimmed, "aws_ssm_") ||
		strings.HasPrefix(trimmed, "azurerm_key_vault_") ||
		strings.HasPrefix(trimmed, "google_secret_manager_") ||
		strings.HasPrefix(trimmed, "sops_") {
		return false
	}
	if strings.HasPrefix(unq, "${") ||
		strings.HasPrefix(unq, "{{") ||
		strings.HasPrefix(unq, "ENC[") ||
		strings.HasPrefix(unq, "vault:") ||
		strings.HasPrefix(unq, "ref+vault://") ||
		strings.HasPrefix(unq, "ref+sops://") ||
		strings.HasPrefix(unq, "<REPLACE_") ||
		strings.HasPrefix(unq, "REPLACE_WITH_") {
		return false
	}
	if lower == "changeme" || lower == "todo" || lower == "redacted" || lower == "example" {
		return false
	}
	return true
}

// FormatReport formats a ScanReport as "json" or "md".
func FormatReport(report *ScanReport, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json", "":
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return "", NewError(ErrCodeIO, "failed to encode JSON report")
		}
		return buf.String(), nil
	case "md", "markdown":
		var sb strings.Builder
		sb.WriteString("# IaC Secrets Review Report\n\n")
		if len(report.Findings) == 0 {
			sb.WriteString("No findings detected.\n")
			return sb.String(), nil
		}
		sb.WriteString("| File | Line | Rule | Kind | Key | Fingerprint | Message |\n")
		sb.WriteString("|---|---|---|---|---|---|---|\n")
		for _, f := range report.Findings {
			sb.WriteString(fmt.Sprintf("| `%s` | %d | `%s` | `%s` | `%s` | `%s` | %s |\n",
				f.File, f.Line, f.Rule, f.Kind, f.Key, f.Fingerprint, f.Message))
		}
		return sb.String(), nil
	default:
		return "", NewError(ErrCodeInvalidFormat, fmt.Sprintf("unsupported format: %s (expected json or md)", format))
	}
}

// Target identifies a secret migration backend.
type Target string

const (
	// TargetSOPS represents Mozilla SOPS (with age/KMS).
	TargetSOPS Target = "sops"
	// TargetVault represents HashiCorp Vault.
	TargetVault Target = "vault"
	// TargetESO represents Kubernetes External Secrets Operator (external-secrets).
	TargetESO Target = "eso"
)

// ParseTarget validates and normalizes a target backend name.
func ParseTarget(raw string) (Target, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "sops":
		return TargetSOPS, nil
	case "vault":
		return TargetVault, nil
	case "eso", "external-secrets":
		return TargetESO, nil
	default:
		return "", NewError(ErrCodeUnsupportedTarget, fmt.Sprintf("unsupported target %q: must be sops, vault, or eso", raw))
	}
}

// PlanItem describes a single migration action for a detected secret without exposing its value.
type PlanItem struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Rule        RuleID `json:"rule"`
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
	Target      Target `json:"target"`
	Placeholder string `json:"placeholder"`
	Action      string `json:"action"`
}

// MigrationPlan contains the full set of migration steps for a path and target.
type MigrationPlan struct {
	Target Target     `json:"target"`
	Items  []PlanItem `json:"items"`
	Steps  []string   `json:"steps"`
}

// BuildPlan scans rootPath and produces a deterministic MigrationPlan for the given target.
func BuildPlan(rootPath string, target Target, opts *ScanOptions) (*MigrationPlan, error) {
	if _, err := ParseTarget(string(target)); err != nil {
		return nil, err
	}
	report, err := Scan(rootPath, opts)
	if err != nil {
		return nil, err
	}
	plan := &MigrationPlan{
		Target: target,
		Items:  make([]PlanItem, 0, len(report.Findings)),
		Steps:  targetWorkflowSteps(target),
	}
	for _, f := range report.Findings {
		ph := placeholderForTarget(target, f.Key)
		act := actionForFinding(target, f)
		plan.Items = append(plan.Items, PlanItem{
			File:        f.File,
			Line:        f.Line,
			Rule:        f.Rule,
			Key:         f.Key,
			Fingerprint: f.Fingerprint,
			Target:      target,
			Placeholder: ph,
			Action:      act,
		})
	}
	return plan, nil
}

func placeholderForTarget(target Target, key string) string {
	safeKey := strings.ToUpper(regexp.MustCompile(`[^A-Za-z0-9_]`).ReplaceAllString(key, "_"))
	switch target {
	case TargetSOPS:
		return fmt.Sprintf("<REPLACE_WITH_SOPS_ENC_%s>", safeKey)
	case TargetVault:
		return fmt.Sprintf("<REPLACE_WITH_VAULT_REF_%s>", safeKey)
	case TargetESO:
		return fmt.Sprintf("<REPLACE_WITH_ESO_REMOTE_KEY_%s>", safeKey)
	default:
		return fmt.Sprintf("<REPLACE_SECRET_%s>", safeKey)
	}
}

func actionForFinding(target Target, f Finding) string {
	switch target {
	case TargetSOPS:
		return fmt.Sprintf("Move %q (line %d) to a SOPS-encrypted file and encrypt in-place with sops --encrypt", f.Key, f.Line)
	case TargetVault:
		return fmt.Sprintf("Write %q (line %d) to Vault KV and reference via data.vault_generic_secret or Vault Agent", f.Key, f.Line)
	case TargetESO:
		return fmt.Sprintf("Store %q (line %d) in external secret provider and generate an ExternalSecret manifest", f.Key, f.Line)
	default:
		return fmt.Sprintf("Remove literal value for %q at line %d", f.Key, f.Line)
	}
}

func targetWorkflowSteps(target Target) []string {
	switch target {
	case TargetSOPS:
		return []string{
			"1. Create .sops.yaml with your age or KMS recipient public key.",
			"2. Replace hardcoded values with SOPS placeholders generated by migrate --target sops --dry-run.",
			"3. Populate real values locally outside agent context and run 'sops --encrypt --in-place'.",
			"4. Re-run 'iacsec scan' to verify exit code 0 and rotate previously exposed credentials.",
		}
	case TargetVault:
		return []string{
			"1. Store the secret payload in HashiCorp Vault KV v2 using 'vault kv put' outside agent context.",
			"2. Replace literal attributes with Vault data source references generated by migrate --target vault --dry-run.",
			"3. Re-run 'iacsec scan' to verify exit code 0 and rotate previously exposed credentials.",
		}
	case TargetESO:
		return []string{
			"1. Store the secret in your cloud secret manager or Vault backend outside agent context.",
			"2. Apply the ExternalSecret skeleton generated by migrate --target eso --dry-run.",
			"3. Remove committed Secret manifests or literal values and re-run 'iacsec scan'.",
			"4. Rotate previously exposed credentials and purge git history if pushed.",
		}
	default:
		return nil
	}
}

// FormatPlan renders a MigrationPlan in "json" or "md" format.
func FormatPlan(plan *MigrationPlan, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(plan); err != nil {
			return "", NewError(ErrCodeIO, "failed to encode JSON plan")
		}
		return buf.String(), nil
	case "md", "markdown", "":
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("# Migration Plan (Target: `%s`)\n\n", plan.Target))
		if len(plan.Items) == 0 {
			sb.WriteString("No secrets found requiring migration.\n")
			return sb.String(), nil
		}
		sb.WriteString("## Findings to Migrate\n\n")
		sb.WriteString("| File | Line | Rule | Key | Fingerprint | Placeholder | Action |\n")
		sb.WriteString("|---|---|---|---|---|---|---|\n")
		for _, item := range plan.Items {
			sb.WriteString(fmt.Sprintf("| `%s` | %d | `%s` | `%s` | `%s` | `%s` | %s |\n",
				item.File, item.Line, item.Rule, item.Key, item.Fingerprint, item.Placeholder, item.Action))
		}
		sb.WriteString("\n## Workflow Steps\n\n")
		for _, step := range plan.Steps {
			sb.WriteString(step + "\n")
		}
		return sb.String(), nil
	default:
		return "", NewError(ErrCodeInvalidFormat, fmt.Sprintf("unsupported format: %s (expected json or md)", format))
	}
}

// MigrateSkeleton generates a redacted migration skeleton with safe placeholders and never includes secret values.
func MigrateSkeleton(filePath string, target Target, opts *ScanOptions) (string, error) {
	if _, err := ParseTarget(string(target)); err != nil {
		return "", err
	}
	report, err := Scan(filePath, opts)
	if err != nil {
		return "", err
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# Migration Skeleton for %s (target: %s, dry-run: true)\n", filepath.ToSlash(filePath), target))
	sb.WriteString("# NOTE: Secret values are omitted. Populate placeholders directly in your secret store.\n\n")

	switch target {
	case TargetSOPS:
		sb.WriteString("# --- .sops.yaml ---\n")
		sb.WriteString("creation_rules:\n")
		sb.WriteString("  - path_regex: .*\\.(yaml|yml|json|tfvars)$\n")
		sb.WriteString("    encrypted_regex: ^(data|stringData|password|token|secret|api_key)$\n")
		sb.WriteString("    age: <REPLACE_WITH_AGE_PUBLIC_KEY>\n\n")
		sb.WriteString("# --- Redacted Target File Placeholders ---\n")
		for _, f := range report.Findings {
			ph := placeholderForTarget(target, f.Key)
			sb.WriteString(fmt.Sprintf("%s: %q # rule=%s line=%d fp=%s\n", f.Key, ph, f.Rule, f.Line, f.Fingerprint))
		}
	case TargetVault:
		sb.WriteString("# --- Terraform / Vault Reference Skeleton ---\n")
		sb.WriteString("data \"vault_kv_secret_v2\" \"migrated\" {\n")
		sb.WriteString("  mount = \"secret\"\n")
		sb.WriteString("  name  = \"<REPLACE_WITH_VAULT_PATH>\"\n")
		sb.WriteString("}\n\n")
		for _, f := range report.Findings {
			ph := placeholderForTarget(target, f.Key)
			sb.WriteString(fmt.Sprintf("# Replace %s at line %d (fp=%s) with:\n", f.Key, f.Line, f.Fingerprint))
			sb.WriteString(fmt.Sprintf("%s = data.vault_kv_secret_v2.migrated.data[%q] # %s\n", f.Key, f.Key, ph))
		}
	case TargetESO:
		sb.WriteString("apiVersion: external-secrets.io/v1beta1\n")
		sb.WriteString("kind: ExternalSecret\n")
		sb.WriteString("metadata:\n")
		sb.WriteString("  name: migrated-secrets\n")
		sb.WriteString("spec:\n")
		sb.WriteString("  refreshInterval: 1h\n")
		sb.WriteString("  secretStoreRef:\n")
		sb.WriteString("    name: <REPLACE_WITH_SECRET_STORE_NAME>\n")
		sb.WriteString("    kind: ClusterSecretStore\n")
		sb.WriteString("  target:\n")
		sb.WriteString("    name: migrated-secrets\n")
		sb.WriteString("    creationPolicy: Owner\n")
		sb.WriteString("  data:\n")
		for _, f := range report.Findings {
			ph := placeholderForTarget(target, f.Key)
			sb.WriteString(fmt.Sprintf("    - secretKey: %s\n", f.Key))
			sb.WriteString("      remoteRef:\n")
			sb.WriteString(fmt.Sprintf("        key: %s\n", ph))
			sb.WriteString(fmt.Sprintf("        property: %s\n", f.Key))
		}
	}
	return sb.String(), nil
}

// RunCLI executes the command-line interface and returns the exit code:
// 0 = no findings (or plan/migrate succeeded), 1 = findings detected, 2 = usage or runtime error.
func RunCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	// Support both subcommand style (`iacsec scan <path>`) and direct path style (`iac-secrets-review <path> --format json`)
	sub := args[0]
	switch sub {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "scan":
		return runScanCmd(args[1:], stdout, stderr)
	case "plan":
		return runPlanCmd(args[1:], stdout, stderr)
	case "migrate":
		return runMigrateCmd(args[1:], stdout, stderr)
	default:
		// Treat as implicit `scan` if first argument is a path or flag
		return runScanCmd(args, stdout, stderr)
	}
}

func runScanCmd(args []string, stdout, stderr io.Writer) int {
	format := "json"
	allowlistPath := ""
	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--format" || arg == "-f":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, "missing value for --format"))
				return 2
			}
			i++
			format = args[i]
		case strings.HasPrefix(arg, "--format="):
			format = strings.TrimPrefix(arg, "--format=")
		case arg == "--allowlist":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, "missing value for --allowlist"))
				return 2
			}
			i++
			allowlistPath = args[i]
		case strings.HasPrefix(arg, "--allowlist="):
			allowlistPath = strings.TrimPrefix(arg, "--allowlist=")
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, fmt.Sprintf("unknown flag: %s", arg)))
			return 2
		default:
			positional = append(positional, arg)
		}
	}

	if len(positional) != 1 {
		fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, "scan requires exactly one <path> argument"))
		return 2
	}

	opts := &ScanOptions{}
	if allowlistPath != "" {
		al, err := LoadAllowlist(allowlistPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		opts.Allowlist = al
	} else {
		// Auto-load .iacsec.yaml in target directory if present
		candidate := filepath.Join(positional[0], ".iacsec.yaml")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			if al, loadErr := LoadAllowlist(candidate); loadErr == nil {
				opts.Allowlist = al
			}
		}
	}

	report, err := Scan(positional[0], opts)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	out, err := FormatReport(report, format)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	fmt.Fprint(stdout, out)
	if len(report.Findings) > 0 {
		return 1
	}
	return 0
}

func runPlanCmd(args []string, stdout, stderr io.Writer) int {
	format := "md"
	targetRaw := ""
	allowlistPath := ""
	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--target" || arg == "-t":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, "missing value for --target"))
				return 2
			}
			i++
			targetRaw = args[i]
		case strings.HasPrefix(arg, "--target="):
			targetRaw = strings.TrimPrefix(arg, "--target=")
		case arg == "--format" || arg == "-f":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, "missing value for --format"))
				return 2
			}
			i++
			format = args[i]
		case strings.HasPrefix(arg, "--format="):
			format = strings.TrimPrefix(arg, "--format=")
		case arg == "--allowlist":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, "missing value for --allowlist"))
				return 2
			}
			i++
			allowlistPath = args[i]
		case strings.HasPrefix(arg, "--allowlist="):
			allowlistPath = strings.TrimPrefix(arg, "--allowlist=")
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, fmt.Sprintf("unknown flag: %s", arg)))
			return 2
		default:
			positional = append(positional, arg)
		}
	}

	if len(positional) != 1 || targetRaw == "" {
		fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, "plan requires <path> and --target sops|vault|eso"))
		return 2
	}

	target, err := ParseTarget(targetRaw)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	opts := &ScanOptions{}
	if allowlistPath != "" {
		al, alErr := LoadAllowlist(allowlistPath)
		if alErr != nil {
			fmt.Fprintln(stderr, alErr)
			return 2
		}
		opts.Allowlist = al
	}

	plan, err := BuildPlan(positional[0], target, opts)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	out, err := FormatPlan(plan, format)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprint(stdout, out)
	return 0
}

func runMigrateCmd(args []string, stdout, stderr io.Writer) int {
	targetRaw := ""
	dryRun := false
	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--target" || arg == "-t":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, "missing value for --target"))
				return 2
			}
			i++
			targetRaw = args[i]
		case strings.HasPrefix(arg, "--target="):
			targetRaw = strings.TrimPrefix(arg, "--target=")
		case arg == "--dry-run":
			dryRun = true
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, fmt.Sprintf("unknown flag: %s", arg)))
			return 2
		default:
			positional = append(positional, arg)
		}
	}
	_ = dryRun // migrate always operates in safe non-destructive skeleton mode

	if len(positional) != 1 || targetRaw == "" {
		fmt.Fprintln(stderr, NewError(ErrCodeInvalidInput, "migrate requires <file> and --target sops|vault|eso"))
		return 2
	}

	target, err := ParseTarget(targetRaw)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	skeleton, err := MigrateSkeleton(positional[0], target, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprint(stdout, skeleton)
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  iacsec scan <path> [--format json|md] [--allowlist .iacsec.yaml]")
	fmt.Fprintln(w, "  iacsec plan <path> --target sops|vault|eso [--format md|json]")
	fmt.Fprintln(w, "  iacsec migrate <file> --target sops|vault|eso [--dry-run]")
}
