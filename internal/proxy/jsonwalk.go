package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/lakban-dev/lakban/internal/config"
	"github.com/lakban-dev/lakban/internal/detector"
	"github.com/lakban-dev/lakban/internal/vault"
)

var errInvalidJSON = errors.New("malformed JSON body")

// InspectResult holds the outcome of walking and scanning a JSON request body.
type InspectResult struct {
	Body            []byte
	Findings        []detector.Finding
	HasTruncatedPEM bool
	Redacted        bool
	ShouldBlock     bool
}

// InspectAndRedactJSON walks a JSON body via UseNumber() (C3) to scan string
// values (skipping entropy on H1 binary fields) and redact actionable findings.
func InspectAndRedactJSON(raw []byte, det *detector.Detector, scope *vault.Scope, mode config.Mode) (InspectResult, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var root any
	if err := dec.Decode(&root); err != nil {
		return InspectResult{}, errInvalidJSON
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return InspectResult{}, errInvalidJSON
	}

	var res InspectResult
	mutated, changed := walkValue("", "", root, det, scope, mode, &res)
	if !changed {
		res.Body = raw
		return res, nil
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(mutated); err != nil {
		return InspectResult{}, err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	res.Body = out
	res.Redacted = true
	return res, nil
}

func walkValue(parentKey, key string, v any, det *detector.Detector, scope *vault.Scope, mode config.Mode, res *InspectResult) (any, bool) {
	switch val := v.(type) {
	case map[string]any:
		changed := false
		for k, child := range val {
			next, c := walkValue(key, k, child, det, scope, mode, res)
			if c {
				val[k] = next
				changed = true
			}
		}
		return val, changed

	case []any:
		changed := false
		for i, item := range val {
			next, c := walkValue(parentKey, key, item, det, scope, mode, res)
			if c {
				val[i] = next
				changed = true
			}
		}
		return val, changed

	case string:
		if val == "" || det == nil {
			return val, false
		}
		opts := detector.ScanOptions{
			SkipEntropy: detector.IsBinaryField(parentKey, key),
		}
		findings := det.Scan(val, opts)
		if len(findings) == 0 {
			return val, false
		}

		res.Findings = append(res.Findings, findings...)
		if detector.HasTruncatedPEM(findings) {
			res.HasTruncatedPEM = true
		}

		var needsRedact bool
		for _, f := range findings {
			act := detector.ActionFor(mode, f.Severity)
			if act == config.ModeBlock {
				res.ShouldBlock = true
			} else if act == config.ModeRedact {
				needsRedact = true
			}
		}

		if mode != config.ModeRedact || !needsRedact {
			return val, false
		}

		var placeholder func(detector.Finding, string) string
		if scope != nil {
			placeholder = func(_ detector.Finding, match string) string {
				return scope.Store(match)
			}
		}
		redacted := detector.Redact(val, findings, mode, placeholder)
		return redacted, redacted != val

	default:
		return v, false
	}
}
