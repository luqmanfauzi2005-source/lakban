package config

import (
	"bufio"
	"errors"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
)

// maxEnvValueBytes bounds a single (possibly multi-line) .env value.
const maxEnvValueBytes = 1024 * 1024

const utf8BOM = "\ufeff"

var trivialEnvValues = map[string]struct{}{
	"true":        {},
	"false":       {},
	"localhost":   {},
	"127.0.0.1":   {},
	"0.0.0.0":     {},
	"development": {},
	"production":  {},
	"staging":     {},
}

// LoadEnvSecrets extracts non-trivial secret values from the given .env file paths.
// Short values (< 8 chars), booleans, localhost, numbers, and credential-free URLs are excluded.
// Double- and single-quoted values may span multiple lines (e.g. PEM keys).
func LoadEnvSecrets(paths []string) ([]string, error) {
	seen := make(map[string]struct{})
	for _, p := range paths {
		if p == "" {
			continue
		}
		if err := loadEnvFile(p, seen); err != nil {
			return nil, err
		}
	}

	secrets := make([]string, 0, len(seen))
	for s := range seen {
		secrets = append(secrets, s)
	}
	// Sort longest first so longer secrets match before shorter substrings.
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})
	return secrets, nil
}

func loadEnvFile(p string, seen map[string]struct{}) error {
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), maxEnvValueBytes)
	first := true
	for scanner.Scan() {
		text := scanner.Text()
		if first {
			text = strings.TrimPrefix(text, utf8BOM)
			first = false
		}
		line := strings.TrimSpace(text)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rest, ok := cutExport(line); ok {
			line = rest
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		if key == "" || strings.ContainsAny(key, " \t") {
			continue
		}

		rawVal := strings.TrimSpace(line[idx+1:])
		val, complete := parseEnvValue(rawVal)
		// An unterminated quote continues on following lines (multi-line value).
		for !complete && len(rawVal) <= maxEnvValueBytes && scanner.Scan() {
			rawVal += "\n" + scanner.Text()
			val, complete = parseEnvValue(rawVal)
		}
		if !complete || isTrivialEnvValue(val) {
			continue
		}
		seen[val] = struct{}{}
	}
	return scanner.Err()
}

func cutExport(line string) (string, bool) {
	rest, ok := strings.CutPrefix(line, "export")
	if !ok || rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return line, false
	}
	return strings.TrimSpace(rest), true
}

// parseEnvValue decodes a raw .env value. complete is false when a quoted
// value has no closing quote yet (the caller may append the next line).
func parseEnvValue(raw string) (val string, complete bool) {
	if raw == "" {
		return "", true
	}
	switch raw[0] {
	case '"':
		var b strings.Builder
		for i := 1; i < len(raw); i++ {
			c := raw[i]
			switch {
			case c == '"':
				return b.String(), true // text after the closing quote is a comment
			case c == '\\' && i+1 < len(raw):
				i++
				switch raw[i] {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"', '\\':
					b.WriteByte(raw[i])
				default:
					b.WriteByte('\\')
					b.WriteByte(raw[i])
				}
			default:
				b.WriteByte(c)
			}
		}
		return "", false
	case '\'':
		if end := strings.IndexByte(raw[1:], '\''); end >= 0 {
			return raw[1 : 1+end], true
		}
		return "", false
	}
	// Strip unquoted inline comment (e.g. VALUE=abc12345 # comment).
	for _, sep := range []string{" #", "\t#"} {
		if idx := strings.Index(raw, sep); idx >= 0 {
			raw = raw[:idx]
		}
	}
	return strings.TrimSpace(raw), true
}

func isTrivialEnvValue(v string) bool {
	if len(v) < 8 {
		return true
	}
	lower := strings.ToLower(v)
	if _, ok := trivialEnvValues[lower]; ok {
		return true
	}
	if _, err := strconv.ParseFloat(v, 64); err == nil {
		return true
	}
	// Skip HTTP/HTTPS URLs without embedded credentials. URLs carrying a query
	// string (e.g. ?key=..., ?token=...) are kept because they often hold secrets.
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if u, err := url.Parse(v); err == nil && u.User == nil && u.RawQuery == "" {
			return true
		}
	}
	return false
}
