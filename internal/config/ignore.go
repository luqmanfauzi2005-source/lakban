package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// IgnoreRule represents a compiled allowlist entry from .lakbanignore or config.
type IgnoreRule struct {
	Raw     string
	IsRegex bool
	Literal string
	Regex   *regexp.Regexp
}

// Match reports whether the candidate string is allowlisted by this rule.
// Regex rules are unanchored; use ^...$ to require a full match.
func (r IgnoreRule) Match(s string) bool {
	if r.IsRegex {
		return r.Regex != nil && r.Regex.MatchString(s)
	}
	return s == r.Literal
}

// ParseIgnorePattern parses a single allowlist entry (H6).
// Entries prefixed with "re:" are compiled as regex; all others are treated as exact literals.
// The returned warning is non-empty when the regex matches the empty string.
func ParseIgnorePattern(raw string) (IgnoreRule, string, error) {
	if pat, ok := strings.CutPrefix(raw, "re:"); ok {
		re, err := regexp.Compile(pat)
		if err != nil {
			return IgnoreRule{}, "", fmt.Errorf("invalid allowlist regex %q: %w", raw, err)
		}
		var warn string
		if re.MatchString("") {
			warn = fmt.Sprintf("allowlist regex %q matches empty string and may suppress detections", raw)
		}
		return IgnoreRule{Raw: raw, IsRegex: true, Regex: re}, warn, nil
	}
	return IgnoreRule{Raw: raw, IsRegex: false, Literal: raw}, "", nil
}

// CompileIgnorePatterns compiles raw allowlist entries, collecting warnings.
func CompileIgnorePatterns(raws []string) ([]IgnoreRule, []string, error) {
	rules := make([]IgnoreRule, 0, len(raws))
	var warnings []string
	for _, raw := range raws {
		r, warn, err := ParseIgnorePattern(raw)
		if err != nil {
			return nil, nil, err
		}
		if warn != "" {
			warnings = append(warnings, warn)
		}
		rules = append(rules, r)
	}
	return rules, warnings, nil
}

// LoadIgnorePatterns reads allowlist lines from .lakbanignore.
// Blank lines and lines starting with '#' are skipped; a missing file yields no patterns.
func LoadIgnorePatterns(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var patterns []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	first := true
	for scanner.Scan() {
		text := scanner.Text()
		if first {
			// Editors on Windows often prepend a BOM, which would otherwise turn
			// the first "re:" entry into a literal or a comment into a pattern.
			text = strings.TrimPrefix(text, utf8BOM)
			first = false
		}
		line := strings.TrimSpace(text)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		patterns = append(patterns, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return patterns, nil
}
