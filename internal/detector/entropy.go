package detector

import (
	"math"
	"regexp"
	"strings"
)

// Charset classifies the alphabet of an entropy candidate token (H3).
type Charset int

const (
	CharsetHex    Charset = iota // only [0-9a-fA-F]
	CharsetBase64                // base64 / base64url / mixed alphanumerics
)

func (c Charset) String() string {
	if c == CharsetHex {
		return "hex"
	}
	return "base64"
}

const (
	// HexEntropyThreshold is the minimum entropy for hex-only tokens (max possible is 4.0).
	HexEntropyThreshold = 3.0
	// DefaultEntropyThreshold is the default minimum entropy for base64/mixed tokens.
	DefaultEntropyThreshold = 4.2
	// minEntropyTokenLen is the shortest token considered by the entropy scanner.
	minEntropyTokenLen = 20
)

var (
	// H2: '/' is deliberately excluded so filesystem paths split into short segments.
	// '=' is only allowed as trailing base64 padding so "key=VALUE" yields VALUE alone.
	entropyTokenRe = regexp.MustCompile(`[A-Za-z0-9+_-]{20,}={0,2}`)
	// H1: data URIs carrying base64 payloads (e.g. inline images).
	dataURIRe = regexp.MustCompile(`(?i)data:[a-z0-9.+-]*/?[a-z0-9.+-]*(?:;[a-z0-9.+_-]+(?:=[a-z0-9.+_-]+)?)*;base64,[A-Za-z0-9+/=_-]*`)
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// H3: SHA-1 / SHA-256 style hashes in either case.
	hexHashRe = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)
)

// EntropyFinding is a high-entropy span in the scanned string. It carries
// byte offsets only, never the matched text, so it is safe to log.
type EntropyFinding struct {
	Start, End int
	Entropy    float64
	Charset    Charset
}

// ShannonEntropy computes the Shannon entropy (bits per character) of s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	length := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// ClassifyCharset reports whether tok is hex-only or base64/mixed.
func ClassifyCharset(tok string) Charset {
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return CharsetBase64
		}
	}
	return CharsetHex
}

// FindHighEntropy returns high-entropy token spans in s using charset-aware
// thresholds (H3): hex tokens use HexEntropyThreshold, all others use
// base64Threshold (DefaultEntropyThreshold when <= 0). Base64 payloads of
// data URIs are skipped (H1) and tokens are split on '/' (H2).
func FindHighEntropy(s string, base64Threshold float64) []EntropyFinding {
	if len(s) < minEntropyTokenLen {
		return nil
	}
	if base64Threshold <= 0 {
		base64Threshold = DefaultEntropyThreshold
	}
	skip := dataURIRe.FindAllStringIndex(s, -1)

	var out []EntropyFinding
	for _, loc := range entropyTokenRe.FindAllStringIndex(s, -1) {
		if overlapsAny(loc[0], loc[1], skip) {
			continue
		}
		tok := s[loc[0]:loc[1]]
		if isLikelyNonSecretToken(tok) {
			continue
		}
		cs := ClassifyCharset(tok)
		threshold := base64Threshold
		if cs == CharsetHex {
			threshold = HexEntropyThreshold
		}
		if e := ShannonEntropy(tok); e >= threshold {
			out = append(out, EntropyFinding{Start: loc[0], End: loc[1], Entropy: e, Charset: cs})
		}
	}
	return out
}

func overlapsAny(start, end int, spans [][]int) bool {
	for _, sp := range spans {
		if start < sp[1] && sp[0] < end {
			return true
		}
	}
	return false
}

// binaryParentKeys are JSON object keys whose "data" child holds base64
// binary content (H1): Gemini inline_data/inlineData and Anthropic source.
var binaryParentKeys = map[string]struct{}{
	"inline_data": {},
	"inlineData":  {},
	"source":      {},
}

// IsBinaryField reports whether the JSON string at parentKey.key carries
// binary base64 data that the entropy scanner must skip (H1).
func IsBinaryField(parentKey, key string) bool {
	if key != "data" {
		return false
	}
	_, ok := binaryParentKeys[parentKey]
	return ok
}

func isLikelyNonSecretToken(tok string) bool {
	if uuidRe.MatchString(tok) || hexHashRe.MatchString(tok) {
		return true
	}
	hasDigitOrSymbol := false
	allDigits := true
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		isDigit := c >= '0' && c <= '9'
		if !isDigit {
			allDigits = false
		}
		if isDigit || c == '+' || c == '=' {
			hasDigitOrSymbol = true
		}
	}
	// Long decimal numbers (IDs, timestamps) are not entropy secrets; card
	// numbers are handled by the Luhn rule.
	if allDigits {
		return true
	}
	// Skip pure alphabetic camelCase identifiers without digits or symbols.
	if !hasDigitOrSymbol && !strings.ContainsAny(tok, "-_") {
		return true
	}
	// Common snake_case identifiers (e.g. some_very_long_variable_name).
	if !hasDigitOrSymbol && strings.Contains(tok, "_") {
		return true
	}
	return false
}
