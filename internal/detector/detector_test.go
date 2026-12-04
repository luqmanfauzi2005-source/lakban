package detector

import (
	"strings"
	"testing"

	"github.com/lakban-dev/lakban/internal/config"
)

func newTestDetector(t *testing.T, envSecrets []string, rawAllowlist []string, custom []config.CustomRule) *Detector {
	t.Helper()
	ignoreRules, _, err := config.CompileIgnorePatterns(rawAllowlist)
	if err != nil {
		t.Fatalf("CompileIgnorePatterns: %v", err)
	}
	cfg := config.Default().Detector
	cfg.CustomRules = custom
	d, err := New(cfg, envSecrets, ignoreRules)
	if err != nil {
		t.Fatalf("New detector: %v", err)
	}
	return d
}

func TestBuiltinRules(t *testing.T) {
	d := newTestDetector(t, nil, nil, nil)

	fullPEM := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0000000000000000\n-----END RSA PRIVATE KEY-----"
	truncPEM := "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI0000000000000000"

	tests := []struct {
		name         string
		input        string
		wantRuleID   string
		wantSeverity Severity
		wantTruncPEM bool
	}{
		{
			name:         "full PEM block",
			input:        "key:\n" + fullPEM + "\nend",
			wantRuleID:   "pem-private-key",
			wantSeverity: SeverityCritical,
		},
		{
			name:         "truncated PEM block",
			input:        "key:\n" + truncPEM,
			wantRuleID:   RuleIDTruncatedPEM,
			wantSeverity: SeverityCritical,
			wantTruncPEM: true,
		},
		{
			name:         "openai key",
			input:        "token=sk-proj-abcdefghijklmnopqrstuvwxyz123456",
			wantRuleID:   "openai-api-key",
			wantSeverity: SeverityCritical,
		},
		{
			name:         "anthropic key",
			input:        "x-api-key: sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456",
			wantRuleID:   "anthropic-api-key",
			wantSeverity: SeverityCritical,
		},
		{
			name:         "aws access key",
			input:        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
			wantRuleID:   "aws-access-key",
			wantSeverity: SeverityCritical,
		},
		{
			name:         "github token",
			input:        "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
			wantRuleID:   "github-token",
			wantSeverity: SeverityCritical,
		},
		{
			name:         "google api key",
			input:        "AIzaSyDummyKeyForTestingOnly12345678901",
			wantRuleID:   "google-api-key",
			wantSeverity: SeverityCritical,
		},
		{
			name:         "slack token",
			input:        "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
			wantRuleID:   "slack-token",
			wantSeverity: SeverityHigh,
		},
		{
			name:         "stripe key",
			input:        "sk_test_" + "000000000000000000000000",
			wantRuleID:   "stripe-key",
			wantSeverity: SeverityCritical,
		},
		{
			name:         "huggingface token",
			input:        "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz01234567",
			wantRuleID:   "huggingface-token",
			wantSeverity: SeverityHigh,
		},
		{
			name:         "npm token",
			input:        "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
			wantRuleID:   "npm-token",
			wantSeverity: SeverityHigh,
		},
		{
			name:         "jwt token",
			input:        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
			wantRuleID:   "jwt-token",
			wantSeverity: SeverityHigh,
		},
		{
			name:         "db url",
			input:        "postgres://appuser:supersecretpass@db.example.com:5432/prod",
			wantRuleID:   "db-url",
			wantSeverity: SeverityCritical,
		},
		{
			name:         "slack webhook url",
			input:        "hook=https://hooks.slack.com/" + "services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
			wantRuleID:   "webhook-url",
			wantSeverity: SeverityHigh,
		},
		{
			name:         "discord webhook url",
			input:        "hook=https://discord.com/api/" + "webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz",
			wantRuleID:   "webhook-url",
			wantSeverity: SeverityHigh,
		},
		{
			name:         "valid luhn credit card",
			input:        "card: 4532-0151-1283-0366",
			wantRuleID:   "pii-credit-card",
			wantSeverity: SeverityHigh,
		},
		{
			name:         "email pii",
			input:        "contact dev@example.com for details",
			wantRuleID:   "pii-email",
			wantSeverity: SeverityLow,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings := d.Scan(tc.input, ScanOptions{})
			if len(findings) == 0 {
				t.Fatalf("expected finding %q, got none", tc.wantRuleID)
			}
			var matched *Finding
			for i := range findings {
				if findings[i].RuleID == tc.wantRuleID {
					matched = &findings[i]
					break
				}
			}
			if matched == nil {
				t.Fatalf("expected rule %q in %+v", tc.wantRuleID, findings)
			}
			if matched.Severity != tc.wantSeverity {
				t.Errorf("severity = %v, want %v", matched.Severity, tc.wantSeverity)
			}
			if got := HasTruncatedPEM(findings); got != tc.wantTruncPEM {
				t.Errorf("HasTruncatedPEM = %v, want %v", got, tc.wantTruncPEM)
			}
		})
	}
}

func TestInvalidLuhnIgnored(t *testing.T) {
	d := newTestDetector(t, nil, nil, nil)
	findings := d.Scan("not a card: 4532-0151-1283-0367", ScanOptions{})
	for _, f := range findings {
		if f.RuleID == "pii-credit-card" {
			t.Fatalf("unexpected credit card finding for invalid Luhn: %+v", f)
		}
	}
}

func TestEnvMatchingAndAllowlist(t *testing.T) {
	d := newTestDetector(
		t,
		[]string{"my_super_secret_env_token_value", "allowlisted_env_secret_value"},
		[]string{"allowlisted_env_secret_value", "re:^sk-proj-safe"},
		nil,
	)

	input := "use my_super_secret_env_token_value and allowlisted_env_secret_value and sk-proj-safe12345678901234567890 and my_super_secret_env_token_value"
	findings := d.Scan(input, ScanOptions{})
	if len(findings) != 2 {
		t.Fatalf("expected 2 env findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != "env-secret" {
			t.Errorf("unexpected rule %q", f.RuleID)
		}
		if got := input[f.Start:f.End]; got != "my_super_secret_env_token_value" {
			t.Errorf("matched %q", got)
		}
	}
}

func TestPIIDisabled(t *testing.T) {
	cfg := config.Default().Detector
	cfg.PIIEnabled = false
	d, err := New(cfg, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	findings := d.Scan("email dev@example.com card 4532-0151-1283-0366", ScanOptions{})
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings with PII disabled, got %+v", findings)
	}
}

func TestCustomRules(t *testing.T) {
	d := newTestDetector(t, nil, nil, []config.CustomRule{
		{ID: "corp-token", Category: "internal", Severity: "high", Pattern: `CORP_[A-Z0-9]{12}`},
	})
	findings := d.Scan("token=CORP_ABC123DEF456", ScanOptions{})
	if len(findings) != 1 || findings[0].RuleID != "corp-token" || findings[0].Category != "internal" {
		t.Fatalf("unexpected custom rule findings: %+v", findings)
	}
}

func TestH1SkipEntropyOption(t *testing.T) {
	d := newTestDetector(t, nil, nil, nil)
	// High-entropy base64 payload + a named API key.
	input := "aGVsbG8gd29ybGQgdGhpcyBpcyBhIHZlcnkgbG9uZyBiYXNlNjQgc3RyaW5nMTIzNA== sk-proj-abcdefghijklmnopqrstuvwxyz123456"
	withoutSkip := d.Scan(input, ScanOptions{SkipEntropy: false})
	withSkip := d.Scan(input, ScanOptions{SkipEntropy: true})

	hasEntropy := func(fs []Finding) bool {
		for _, f := range fs {
			if f.RuleID == "high-entropy" {
				return true
			}
		}
		return false
	}
	if !hasEntropy(withoutSkip) {
		t.Fatalf("expected high-entropy finding when SkipEntropy=false")
	}
	if hasEntropy(withSkip) {
		t.Fatalf("expected no high-entropy finding when SkipEntropy=true")
	}
	if len(withSkip) != 1 || withSkip[0].RuleID != "openai-api-key" {
		t.Fatalf("expected named rule to still fire with SkipEntropy=true, got %+v", withSkip)
	}
}

func TestH4SeverityToActionMapping(t *testing.T) {
	tests := []struct {
		mode config.Mode
		sev  Severity
		want config.Mode
	}{
		{config.ModeRedact, SeverityLow, config.ModeAudit},
		{config.ModeBlock, SeverityLow, config.ModeAudit},
		{config.ModeAudit, SeverityCritical, config.ModeAudit},
		{config.ModeRedact, SeverityMedium, config.ModeRedact},
		{config.ModeRedact, SeverityHigh, config.ModeRedact},
		{config.ModeRedact, SeverityCritical, config.ModeRedact},
		{config.ModeBlock, SeverityHigh, config.ModeBlock},
		{config.ModeBlock, SeverityCritical, config.ModeBlock},
	}
	for _, tc := range tests {
		if got := ActionFor(tc.mode, tc.sev); got != tc.want {
			t.Errorf("ActionFor(%q, %v) = %q, want %q", tc.mode, tc.sev, got, tc.want)
		}
	}
}

func TestH5OverlapResolutionAndBackToFrontRedact(t *testing.T) {
	d := newTestDetector(t, nil, nil, []config.CustomRule{
		{ID: "admin-email", Category: "internal", Severity: "high", Pattern: `admin@corp\.example`},
	})

	fullPEM := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0000000000000000\n-----END RSA PRIVATE KEY-----"
	input := "from user@example.com key=" + fullPEM + " contact=admin@corp.example key2=AKIAIOSFODNN7EXAMPLE"

	findings := d.Scan(input, ScanOptions{})
	if len(findings) != 4 {
		t.Fatalf("expected 4 non-overlapping findings, got %d: %+v", len(findings), findings)
	}
	if findings[0].RuleID != "pii-email" ||
		findings[1].RuleID != "pem-private-key" ||
		findings[2].RuleID != "admin-email" ||
		findings[3].RuleID != "aws-access-key" {
		t.Fatalf("unexpected finding order/selection: %+v", findings)
	}

	redacted := Redact(input, findings, config.ModeRedact, nil)
	if !strings.Contains(redacted, "user@example.com") {
		t.Errorf("low-severity email should not be redacted: %q", redacted)
	}
	want := "from user@example.com key=[REDACTED:pem-private-key] contact=[REDACTED:admin-email] key2=[REDACTED:aws-access-key]"
	if redacted != want {
		t.Errorf("redacted =\n  %q\nwant:\n  %q", redacted, want)
	}
}
