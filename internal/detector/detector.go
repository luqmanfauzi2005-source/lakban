package detector

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/lakban-dev/lakban/internal/config"
)

// Finding describes a single non-overlapping detection in scanned text.
// It stores byte offsets rather than the raw secret so it can be passed safely
// without duplicating sensitive values.
type Finding struct {
	Start    int
	End      int
	RuleID   string
	Category string
	Severity Severity
}

// ScanOptions configures per-call scanning behavior (e.g. H1 binary field skip).
type ScanOptions struct {
	SkipEntropy bool
}

// Detector runs regex rules, .env exact matching, Luhn/PII, and entropy scanning.
type Detector struct {
	rules            []Rule
	envSecrets       []string
	allowlist        []config.IgnoreRule
	entropyThreshold float64
	envMatching      bool
	piiEnabled       bool
}

// New builds a Detector from validated config, extracted .env secrets, and
// compiled allowlist rules.
func New(cfg config.DetectorConfig, envSecrets []string, allowlist []config.IgnoreRule) (*Detector, error) {
	rules := builtinRules()
	for _, cr := range cfg.CustomRules {
		re, err := regexp.Compile(cr.Pattern)
		if err != nil {
			return nil, fmt.Errorf("custom rule %q: %w", cr.ID, err)
		}
		sev, err := ParseSeverity(cr.Severity)
		if err != nil {
			return nil, fmt.Errorf("custom rule %q: %w", cr.ID, err)
		}
		cat := cr.Category
		if cat == "" {
			cat = "custom"
		}
		rules = append(rules, Rule{
			ID:       cr.ID,
			Category: cat,
			Severity: sev,
			Pattern:  re,
		})
	}

	threshold := cfg.EntropyThreshold
	if threshold <= 0 {
		threshold = DefaultEntropyThreshold
	}

	return &Detector{
		rules:            rules,
		envSecrets:       envSecrets,
		allowlist:        allowlist,
		entropyThreshold: threshold,
		envMatching:      cfg.EnvMatching,
		piiEnabled:       cfg.PIIEnabled,
	}, nil
}

// ActionFor maps a finding severity and proxy mode to the effective action (H4).
// Low-severity findings (e.g. pii-email, high-entropy) default to audit even in
// redact or block modes; high and critical findings trigger redact/block.
func ActionFor(mode config.Mode, sev Severity) config.Mode {
	if mode == config.ModeAudit || sev <= SeverityLow {
		return config.ModeAudit
	}
	return mode
}

// HasTruncatedPEM reports whether any finding is a truncated PEM private key.
func HasTruncatedPEM(findings []Finding) bool {
	for _, f := range findings {
		if f.RuleID == RuleIDTruncatedPEM {
			return true
		}
	}
	return false
}

// Scan finds all non-overlapping secrets in s, sorted by Start ascending.
func (d *Detector) Scan(s string, opts ScanOptions) []Finding {
	if s == "" {
		return nil
	}

	var candidates []Finding

	for _, r := range d.rules {
		if r.IsPII && !d.piiEnabled {
			continue
		}
		for _, loc := range r.Pattern.FindAllStringIndex(s, -1) {
			if loc[1] <= loc[0] {
				continue
			}
			if r.Validate != nil && !r.Validate(s[loc[0]:loc[1]]) {
				continue
			}
			candidates = append(candidates, Finding{
				Start:    loc[0],
				End:      loc[1],
				RuleID:   r.ID,
				Category: r.Category,
				Severity: r.Severity,
			})
		}
	}

	if d.envMatching {
		for _, secret := range d.envSecrets {
			if secret == "" {
				continue
			}
			offset := 0
			for {
				idx := strings.Index(s[offset:], secret)
				if idx < 0 {
					break
				}
				start := offset + idx
				end := start + len(secret)
				candidates = append(candidates, Finding{
					Start:    start,
					End:      end,
					RuleID:   "env-secret",
					Category: "env",
					Severity: SeverityCritical,
				})
				offset = end
			}
		}
	}

	if !opts.SkipEntropy {
		for _, ef := range FindHighEntropy(s, d.entropyThreshold) {
			candidates = append(candidates, Finding{
				Start:    ef.Start,
				End:      ef.End,
				RuleID:   "high-entropy",
				Category: "entropy",
				Severity: SeverityLow,
			})
		}
	}

	// Filter allowlisted matches before overlap resolution so an allowlisted
	// outer match does not suppress a non-allowlisted inner finding.
	filtered := candidates[:0]
	for _, c := range candidates {
		if !d.isAllowlisted(s[c.Start:c.End]) {
			filtered = append(filtered, c)
		}
	}
	return resolveOverlaps(filtered)
}

func (d *Detector) isAllowlisted(val string) bool {
	for _, rule := range d.allowlist {
		if rule.Match(val) {
			return true
		}
	}
	return false
}

// resolveOverlaps implements H5: highest severity -> longest span -> earliest
// offset, returning selected non-overlapping findings sorted by Start ascending.
func resolveOverlaps(candidates []Finding) []Finding {
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		lenA, lenB := a.End-a.Start, b.End-b.Start
		if lenA != lenB {
			return lenA > lenB
		}
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		return a.RuleID < b.RuleID
	})

	selected := make([]Finding, 0, len(candidates))
	for _, c := range candidates {
		if overlapsSelected(c, selected) {
			continue
		}
		selected = append(selected, c)
	}

	sort.Slice(selected, func(i, j int) bool {
		return selected[i].Start < selected[j].Start
	})
	return selected
}

func overlapsSelected(c Finding, selected []Finding) bool {
	for _, s := range selected {
		if c.Start < s.End && s.Start < c.End {
			return true
		}
	}
	return false
}

// Redact replaces findings whose effective action in mode is ModeRedact from
// back to front (H5) so earlier byte offsets remain valid.
func Redact(s string, findings []Finding, mode config.Mode, placeholder func(f Finding, match string) string) string {
	if len(findings) == 0 || mode != config.ModeRedact {
		return s
	}
	out := s
	for i := len(findings) - 1; i >= 0; i-- {
		f := findings[i]
		if ActionFor(mode, f.Severity) != config.ModeRedact {
			continue
		}
		rep := "[REDACTED:" + f.RuleID + "]"
		if placeholder != nil {
			rep = placeholder(f, out[f.Start:f.End])
		}
		out = out[:f.Start] + rep + out[f.End:]
	}
	return out
}
