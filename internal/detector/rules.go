package detector

import (
	"fmt"
	"regexp"
)

// Severity ranks finding impact and drives H4 severity-to-action mapping.
type Severity int

const (
	SeverityLow Severity = iota + 1
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

// String returns the lowercase severity name.
func (s Severity) String() string {
	switch s {
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// ParseSeverity converts a config severity string into a Severity.
func ParseSeverity(s string) (Severity, error) {
	switch s {
	case "low":
		return SeverityLow, nil
	case "medium":
		return SeverityMedium, nil
	case "high":
		return SeverityHigh, nil
	case "critical":
		return SeverityCritical, nil
	default:
		return 0, fmt.Errorf("unknown severity %q", s)
	}
}

// RuleIDTruncatedPEM identifies a PEM header without a matching END footer.
const RuleIDTruncatedPEM = "pem-private-key-truncated"

// Rule defines a regex-based secret or PII detection rule.
type Rule struct {
	ID       string
	Category string
	Severity Severity
	Pattern  *regexp.Regexp
	Validate func(match string) bool
	IsPII    bool
}

// builtinRules returns the compiled built-in detection rules.
// Full-block PEM and truncated PEM share SeverityCritical; H5 overlap resolution
// picks the longer full-block match whenever an END footer is present.
func builtinRules() []Rule {
	return []Rule{
		{
			ID:       "pem-private-key",
			Category: "private-key",
			Severity: SeverityCritical,
			Pattern:  regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`),
		},
		{
			ID:       RuleIDTruncatedPEM,
			Category: "private-key",
			Severity: SeverityCritical,
			Pattern:  regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`),
		},
		{
			ID:       "db-url",
			Category: "credential",
			Severity: SeverityCritical,
			Pattern:  regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^\s:@"'` + "`" + `]+:[^\s@"'` + "`" + `]+@[^\s"'` + "`" + `]+`),
		},
		{
			ID:       "webhook-url",
			Category: "webhook",
			Severity: SeverityHigh,
			Pattern:  regexp.MustCompile(`\bhttps://(?:hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+|(?:discord\.com|discordapp\.com)/api/webhooks/[0-9]+/[A-Za-z0-9_-]+)\b`),
		},
		{
			ID:       "openai-api-key",
			Category: "api-key",
			Severity: SeverityCritical,
			Pattern:  regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b`),
		},
		{
			ID:       "anthropic-api-key",
			Category: "api-key",
			Severity: SeverityCritical,
			Pattern:  regexp.MustCompile(`\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b`),
		},
		{
			ID:       "aws-access-key",
			Category: "api-key",
			Severity: SeverityCritical,
			Pattern:  regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		},
		{
			ID:       "github-token",
			Category: "api-key",
			Severity: SeverityCritical,
			Pattern:  regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`),
		},
		{
			ID:       "google-api-key",
			Category: "api-key",
			Severity: SeverityCritical,
			Pattern:  regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		},
		{
			ID:       "slack-token",
			Category: "api-key",
			Severity: SeverityHigh,
			Pattern:  regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
		},
		{
			ID:       "stripe-key",
			Category: "api-key",
			Severity: SeverityCritical,
			Pattern:  regexp.MustCompile(`\b(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}\b`),
		},
		{
			ID:       "huggingface-token",
			Category: "api-key",
			Severity: SeverityHigh,
			Pattern:  regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`),
		},
		{
			ID:       "npm-token",
			Category: "api-key",
			Severity: SeverityHigh,
			Pattern:  regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
		},
		{
			ID:       "jwt-token",
			Category: "token",
			Severity: SeverityHigh,
			Pattern:  regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		},
		{
			ID:       "pii-credit-card",
			Category: "pii",
			Severity: SeverityHigh,
			Pattern:  regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`),
			Validate: ValidLuhn,
			IsPII:    true,
		},
		{
			ID:       "pii-email",
			Category: "pii",
			Severity: SeverityLow,
			Pattern:  regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`),
			IsPII:    true,
		},
	}
}
