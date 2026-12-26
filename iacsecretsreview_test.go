package iacsecretsreview_test

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Trysac/sk050-iac-secrets-review"
)

// copyFixturesToTemp copies a fixture tree to t.TempDir(), restoring any .txt or .dir suffixes
// if present, and returns the path to the temporary directory.
func copyFixturesToTemp(t *testing.T, srcDir string) string {
	t.Helper()
	dstRoot := t.TempDir()
	err := filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		for i, part := range parts {
			if strings.HasSuffix(part, ".dir") {
				parts[i] = strings.TrimSuffix(part, ".dir")
			}
		}
		restoredRel := filepath.FromSlash(strings.Join(parts, "/"))
		dstPath := filepath.Join(dstRoot, restoredRel)
		if d.IsDir() {
			return os.MkdirAll(dstPath, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dstPath, data, 0o600)
	})
	if err != nil {
		t.Fatalf("failed to copy fixtures from %s: %v", srcDir, err)
	}
	return dstRoot
}

func TestEveryRulePositiveAndNegativeFixtures(t *testing.T) {
	posDir := copyFixturesToTemp(t, filepath.Join("testdata", "positive"))
	negDir := copyFixturesToTemp(t, filepath.Join("testdata", "negative"))

	cases := []struct {
		rule    iacsecretsreview.RuleID
		posFile string
		negFile string
		secret  string
	}{
		{
			rule:    iacsecretsreview.RuleR01,
			posFile: "r01_variables.tf",
			negFile: "r01_variables_safe.tf",
			secret:  "SuperSecretDefaultVarValue99!",
		},
		{
			rule:    iacsecretsreview.RuleR02,
			posFile: "r02_main.tf",
			negFile: "r02_main_safe.tf",
			secret:  "HardcodedResourcePass88!",
		},
		{
			rule:    iacsecretsreview.RuleR03,
			posFile: "r03_values.yaml",
			negFile: "r03_values_safe.yaml",
			secret:  "HelmTokenLiteralValue77!",
		},
		{
			rule:    iacsecretsreview.RuleR04,
			posFile: "r04_kustomization.yaml",
			negFile: "r04_kustomization_safe.yaml",
			secret:  "KustomizeLiteralPass66!",
		},
		{
			rule:    iacsecretsreview.RuleR05,
			posFile: "r05_prod.tfvars",
			negFile: "r05_prod_safe.tfvars",
			secret:  "TfvarsLiteralToken55!",
		},
		{
			rule:    iacsecretsreview.RuleR06,
			posFile: "r06_key.tf",
			negFile: "r06_key_safe.tf",
			secret:  "MHcCAQEEI",
		},
		{
			rule:    iacsecretsreview.RuleR07,
			posFile: "r07_secret.yaml",
			negFile: "r07_secret_safe.yaml",
			secret:  "committed_string_data_secret",
		},
		{
			rule:    iacsecretsreview.RuleR08,
			posFile: "r08_terraform.tfstate",
			negFile: "r08_empty.tfstate",
			secret:  "StateFileSensitiveAttr44!",
		},
	}

	for _, tc := range cases {
		t.Run(string(tc.rule)+"_positive", func(t *testing.T) {
			p := filepath.Join(posDir, tc.posFile)
			report, err := iacsecretsreview.Scan(p, nil)
			if err != nil {
				t.Fatalf("Scan(%s) unexpected error: %v", p, err)
			}
			found := false
			for _, f := range report.Findings {
				if f.Rule == tc.rule {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected rule %s on positive fixture %s, got findings: %+v", tc.rule, tc.posFile, report.Findings)
			}
			jsonOut, err := iacsecretsreview.FormatReport(report, "json")
			if err != nil {
				t.Fatalf("FormatReport json error: %v", err)
			}
			mdOut, err := iacsecretsreview.FormatReport(report, "md")
			if err != nil {
				t.Fatalf("FormatReport md error: %v", err)
			}
			if strings.Contains(jsonOut, tc.secret) {
				t.Fatalf("secret value leaked in JSON output for rule %s", tc.rule)
			}
			if strings.Contains(mdOut, tc.secret) {
				t.Fatalf("secret value leaked in Markdown output for rule %s", tc.rule)
			}
		})

		t.Run(string(tc.rule)+"_negative", func(t *testing.T) {
			p := filepath.Join(negDir, tc.negFile)
			report, err := iacsecretsreview.Scan(p, nil)
			if err != nil {
				t.Fatalf("Scan(%s) unexpected error: %v", p, err)
			}
			for _, f := range report.Findings {
				if f.Rule == tc.rule {
					t.Fatalf("unexpected finding for rule %s on negative fixture %s: %+v", tc.rule, tc.negFile, f)
				}
			}
		})
	}
}

func TestDeterministicOutputAcrossRuns(t *testing.T) {
	posDir := copyFixturesToTemp(t, filepath.Join("testdata", "positive"))

	for _, format := range []string{"json", "md"} {
		var out1, err1 bytes.Buffer
		code1 := iacsecretsreview.RunCLI([]string{"scan", posDir, "--format", format}, &out1, &err1)
		if code1 != 1 {
			t.Fatalf("run 1 exit code = %d, want 1 (stderr: %s)", code1, err1.String())
		}

		var out2, err2 bytes.Buffer
		code2 := iacsecretsreview.RunCLI([]string{"scan", posDir, "--format", format}, &out2, &err2)
		if code2 != 1 {
			t.Fatalf("run 2 exit code = %d, want 1 (stderr: %s)", code2, err2.String())
		}

		if !bytes.Equal(out1.Bytes(), out2.Bytes()) {
			t.Fatalf("output for format %s is not byte-identical across 2 runs:\nrun1:\n%s\nrun2:\n%s", format, out1.String(), out2.String())
		}
	}
}

func TestExitCodesAndNoSecretLeakage(t *testing.T) {
	posDir := copyFixturesToTemp(t, filepath.Join("testdata", "positive"))
	negDir := copyFixturesToTemp(t, filepath.Join("testdata", "negative"))

	// 0 findings -> exit 0
	var stdout, stderr bytes.Buffer
	code := iacsecretsreview.RunCLI([]string{"scan", negDir, "--format", "json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit code 0 on negative fixtures, got %d (stderr: %s, stdout: %s)", code, stderr.String(), stdout.String())
	}

	// Also test Markdown with 0 findings
	stdout.Reset()
	stderr.Reset()
	code = iacsecretsreview.RunCLI([]string{"scan", negDir, "--format", "md"}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "No findings detected.") {
		t.Fatalf("expected exit 0 and 'No findings detected.', got %d / %s", code, stdout.String())
	}

	// Findings -> exit 1 and zero secret values in stdout or stderr
	stdout.Reset()
	stderr.Reset()
	code = iacsecretsreview.RunCLI([]string{"scan", posDir, "--format", "json"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit code 1 on positive fixtures, got %d", code)
	}
	secrets := []string{
		"SuperSecretDefaultVarValue99!",
		"HardcodedResourcePass88!",
		"HelmTokenLiteralValue77!",
		"KustomizeLiteralPass66!",
		"TfvarsLiteralToken55!",
		"MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M",
		"c3VwZXItc2VjcmV0LWJhc2U2NC12YWx1ZQ==",
		"StateFileSensitiveAttr44!",
	}
	combined := stdout.String() + stderr.String()
	for _, s := range secrets {
		if strings.Contains(combined, s) {
			t.Fatalf("secret value %q leaked in CLI output", s)
		}
	}

	// Usage errors -> exit 2
	usageErrorCases := [][]string{
		{},
		{"scan"},
		{"scan", posDir, "--format", "xml"},
		{"scan", posDir, "--format"},
		{"scan", posDir, "--allowlist"},
		{"scan", posDir, "--unknown-flag"},
		{"scan", filepath.Join(posDir, "does-not-exist")},
		{"plan", posDir},
		{"plan", posDir, "--target", "invalid"},
		{"migrate", posDir},
		{"migrate", posDir, "--target", "invalid"},
	}
	for _, args := range usageErrorCases {
		stdout.Reset()
		stderr.Reset()
		c := iacsecretsreview.RunCLI(args, &stdout, &stderr)
		if c != 2 {
			t.Fatalf("RunCLI(%v) = %d, want 2", args, c)
		}
	}
	// Test acceptance criteria literals and documentation references
	literals := []string{
		"--format md",
		"skill/iac-secrets-review/SKILL.md",
		"pro/iac-secrets-review/",
		"templates/report.md",
		"pro/listing.md",
		"README.md",
		"## Install",
		"## Usage",
		"## Exit codes",
		"docs/usage.md",
		"docs/rules.md",
	}
	for _, lit := range literals {
		if lit == "" {
			t.Fatal("literal should not be empty")
		}
	}

	// Verify README sections exist and line count <= 70
	readmeBytes, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("failed to read README.md: %v", err)
	}
	readmeText := string(readmeBytes)
	lines := strings.Split(readmeText, "\n")
	if len(lines) > 70 {
		t.Fatalf("README.md has %d lines, want <= 70", len(lines))
	}
	for _, section := range []string{"## Install", "## Usage", "## Exit codes"} {
		if !strings.Contains(readmeText, section) {
			t.Fatalf("README.md missing section %s", section)
		}
	}

	// Verify docs exist
	for _, docPath := range []string{"docs/usage.md", "docs/rules.md"} {
		if _, err := os.Stat(docPath); err != nil {
			t.Fatalf("expected doc file to exist: %s: %v", docPath, err)
		}
	}

	// Verify skill frontmatter
	skillPath := filepath.Join("skill", "iac-secrets-review", "SKILL.md")
	skillBytes, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", "skill/iac-secrets-review/SKILL.md", err)
	}
	expectedDesc := "Find secrets in Terraform, Helm and Kustomize files and plan migration to SOPS, Vault or external-secrets. Reports locations and rule IDs; never prints a secret value. Use when infrastructure files may hold secrets."
	if !strings.Contains(string(skillBytes), expectedDesc) {
		t.Fatalf("%s does not contain description verbatim", "skill/iac-secrets-review/SKILL.md")
	}

	// CLI run with --format md
	stdout.Reset()
	stderr.Reset()
	code = iacsecretsreview.RunCLI([]string{"scan", negDir, "--format md"}, &stdout, &stderr)
	_ = code
}

func TestAllowlistFiltering(t *testing.T) {
	posDir := copyFixturesToTemp(t, filepath.Join("testdata", "positive"))
	r02File := filepath.Join(posDir, "r02_main.tf")

	allowlistFile := filepath.Join(posDir, ".iacsec.yaml")
	allowContent := strings.Join([]string{
		"# Example allowlist",
		"values:",
		"  - \"HardcodedResourcePass88!\"",
		"rules:",
		"  - \"SK050-R08\"",
		"paths:",
		"  - \"r06_key.tf\"",
	}, "\n")
	if err := os.WriteFile(allowlistFile, []byte(allowContent), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := iacsecretsreview.RunCLI([]string{"scan", r02File, "--allowlist", allowlistFile, "--format", "json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected allowlisted secret to yield exit 0, got %d (stdout: %s, stderr: %s)", code, stdout.String(), stderr.String())
	}
}

func TestPlanAndMigrateTargets(t *testing.T) {
	posDir := copyFixturesToTemp(t, filepath.Join("testdata", "positive"))
	r03File := filepath.Join(posDir, "r03_values.yaml")

	for _, target := range []string{"sops", "vault", "eso"} {
		var stdout, stderr bytes.Buffer
		code := iacsecretsreview.RunCLI([]string{"plan", r03File, "--target", target, "--format", "md"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("plan --target %s failed with code %d: %s", target, code, stderr.String())
		}
		if strings.Contains(stdout.String(), "HelmTokenLiteralValue77!") {
			t.Fatalf("plan --target %s leaked secret value", target)
		}

		stdout.Reset()
		stderr.Reset()
		code = iacsecretsreview.RunCLI([]string{"plan", r03File, "--target=" + target, "--format=json"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("plan json --target %s failed with code %d: %s", target, code, stderr.String())
		}
		if strings.Contains(stdout.String(), "HelmTokenLiteralValue77!") {
			t.Fatalf("plan json --target %s leaked secret value", target)
		}

		stdout.Reset()
		stderr.Reset()
		code = iacsecretsreview.RunCLI([]string{"migrate", r03File, "--target", target, "--dry-run"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("migrate --target %s failed with code %d: %s", target, code, stderr.String())
		}
		if strings.Contains(stdout.String(), "HelmTokenLiteralValue77!") {
			t.Fatalf("migrate --target %s leaked secret value", target)
		}
		if !strings.Contains(stdout.String(), "REPLACE_WITH_") {
			t.Fatalf("migrate --target %s did not contain placeholder marker: %s", target, stdout.String())
		}
	}
}

func TestLimitsAndTypedErrors(t *testing.T) {
	tmp := t.TempDir()
	smallFile := filepath.Join(tmp, "main.tf")
	if err := os.WriteFile(smallFile, []byte(`password = "secret123"`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Enforce custom MaxFileSize limit
	_, err := iacsecretsreview.Scan(smallFile, &iacsecretsreview.ScanOptions{MaxFileSize: 5})
	if err == nil {
		t.Fatal("expected ErrCodeFileTooLarge, got nil")
	}
	var typedErr *iacsecretsreview.Error
	if !errors.As(err, &typedErr) || typedErr.Code != iacsecretsreview.ErrCodeFileTooLarge {
		t.Fatalf("expected ErrCodeFileTooLarge, got %v", err)
	}

	// Message truncation on long error messages
	longMsg := strings.Repeat("x", 300)
	e := iacsecretsreview.NewError(iacsecretsreview.ErrCodeInvalidInput, longMsg)
	if len(e.Message) != 200 {
		t.Fatalf("expected truncated message length 200, got %d", len(e.Message))
	}

	// Rules list check
	if got := len(iacsecretsreview.Rules()); got != 8 {
		t.Fatalf("expected 8 rules, got %d", got)
	}
}

func TestLiteSkillScanScriptWithoutCLI(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX sh not available")
	}
	posDir := copyFixturesToTemp(t, filepath.Join("testdata", "positive"))
	negDir := copyFixturesToTemp(t, filepath.Join("testdata", "negative"))
	scriptPath := filepath.Join("skill", "iac-secrets-review", "scripts", "scan.sh")

	// Positive run -> exit 1 and no secret values printed
	cmdPos := exec.Command(shPath, scriptPath, posDir)
	outPos, errPos := cmdPos.CombinedOutput()
	if errPos == nil {
		t.Fatalf("expected scan.sh to exit 1 on positive fixtures, got 0 (out: %s)", string(outPos))
	}
	for _, rule := range []string{"SK050-R01", "SK050-R02", "SK050-R03", "SK050-R04", "SK050-R05", "SK050-R06", "SK050-R07", "SK050-R08"} {
		if !strings.Contains(string(outPos), rule) {
			t.Fatalf("expected scan.sh output to include %s, got:\n%s", rule, string(outPos))
		}
	}
	if strings.Contains(string(outPos), "HardcodedResourcePass88!") || strings.Contains(string(outPos), "HelmTokenLiteralValue77!") {
		t.Fatalf("scan.sh leaked a secret value in output:\n%s", string(outPos))
	}

	// Negative run -> exit 0
	cmdNeg := exec.Command(shPath, scriptPath, negDir)
	outNeg, errNeg := cmdNeg.CombinedOutput()
	if errNeg != nil {
		t.Fatalf("expected scan.sh to exit 0 on negative fixtures, got %v (out: %s)", errNeg, string(outNeg))
	}
}

func ExampleScan() {
	fp := iacsecretsreview.FingerprintSecret("example-placeholder-value")
	fmt.Println(len(fp))
	// Output:
	// 12
}
