package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Mode defines how lakban handles detected secrets in outgoing requests.
type Mode string

const (
	ModeRedact Mode = "redact"
	ModeBlock  Mode = "block"
	ModeAudit  Mode = "audit"
)

// IsValid reports whether the mode is one of redact, block, or audit.
func (m Mode) IsValid() bool {
	return m == ModeRedact || m == ModeBlock || m == ModeAudit
}

// ReservedPrefix is the path prefix owned by the dashboard and telemetry API.
const ReservedPrefix = "/_lakban"

// validSeverities lists the severities accepted for custom rules (H4).
var validSeverities = map[string]struct{}{
	"low":      {},
	"medium":   {},
	"high":     {},
	"critical": {},
}

// ProviderConfig maps a local URL path prefix to an upstream LLM API base URL.
type ProviderConfig struct {
	Name     string `yaml:"name"`
	Prefix   string `yaml:"prefix"`
	Upstream string `yaml:"upstream"`
}

// CustomRule defines a user-supplied regex detection rule in lakban.yaml.
type CustomRule struct {
	ID       string `yaml:"id"`
	Category string `yaml:"category"`
	Severity string `yaml:"severity"`
	Pattern  string `yaml:"pattern"`
}

// DetectorConfig controls the multi-layer local secret detection engine.
type DetectorConfig struct {
	EnvMatching      bool         `yaml:"env_matching"`
	EnvFiles         []string     `yaml:"env_files"`
	EntropyThreshold float64      `yaml:"entropy_threshold"`
	PIIEnabled       bool         `yaml:"pii_enabled"`
	CustomRules      []CustomRule `yaml:"custom_rules"`
	Allowlist        []string     `yaml:"allowlist"`
}

// Config holds all runtime settings for lakban.
type Config struct {
	Host             string           `yaml:"host"`
	Port             int              `yaml:"port"`
	Mode             Mode             `yaml:"mode"`
	Rehydrate        bool             `yaml:"rehydrate"`
	AllowRemote      bool             `yaml:"allow_remote"`
	AllowUnknownJSON bool             `yaml:"allow_unknown_json_endpoints"`
	MaxBodyBytes     int64            `yaml:"max_body_bytes"`
	Providers        []ProviderConfig `yaml:"providers"`
	Detector         DetectorConfig   `yaml:"detector"`
}

// Default returns a safe default configuration for localhost operation.
func Default() *Config {
	return &Config{
		Host:             "127.0.0.1",
		Port:             8080,
		Mode:             ModeRedact,
		Rehydrate:        false,
		AllowRemote:      false,
		AllowUnknownJSON: false,
		MaxBodyBytes:     10 * 1024 * 1024, // 10 MiB
		Providers: []ProviderConfig{
			{Name: "openai", Prefix: "/openai", Upstream: "https://api.openai.com"},
			{Name: "anthropic", Prefix: "/anthropic", Upstream: "https://api.anthropic.com"},
			{Name: "gemini", Prefix: "/gemini", Upstream: "https://generativelanguage.googleapis.com"},
		},
		Detector: DetectorConfig{
			EnvMatching:      true,
			EnvFiles:         []string{".env", ".env.local"},
			EntropyThreshold: 4.2,
			PIIEnabled:       true,
		},
	}
}

// Snapshot returns a deep copy of cfg. The proxy takes one snapshot per
// request so Mode and other settings stay fixed for that request's lifetime.
func (c *Config) Snapshot() *Config {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Providers = append([]ProviderConfig(nil), c.Providers...)
	cp.Detector.EnvFiles = append([]string(nil), c.Detector.EnvFiles...)
	cp.Detector.CustomRules = append([]CustomRule(nil), c.Detector.CustomRules...)
	cp.Detector.Allowlist = append([]string(nil), c.Detector.Allowlist...)
	return &cp
}

// Load reads a YAML configuration file and overlays it onto Default().
// If explicit is true, a missing file returns an error (C8); otherwise Default() is returned.
func Load(path string, explicit bool) (*Config, error) {
	cfg := Default()
	if path == "" {
		if explicit {
			return nil, errors.New("config path is empty")
		}
		return cfg, Validate(cfg)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return cfg, Validate(cfg)
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	if len(bytes.TrimSpace(data)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
		// Reject multi-document files: silently ignoring later documents
		// would hide settings the user believes are active.
		var extra yaml.Node
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse config %s: multiple YAML documents are not supported", path)
		}
	}

	normalize(cfg)
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// normalize canonicalises values that have several equivalent spellings.
func normalize(cfg *Config) {
	cfg.Host = strings.TrimSpace(cfg.Host)
	for i := range cfg.Providers {
		p := &cfg.Providers[i]
		p.Name = strings.TrimSpace(p.Name)
		p.Prefix = strings.TrimRight(strings.TrimSpace(p.Prefix), "/")
		p.Upstream = strings.TrimRight(strings.TrimSpace(p.Upstream), "/")
	}
}

// Validate checks all configuration invariants, including loopback host enforcement and rule compilation.
func Validate(cfg *Config) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	if !cfg.Mode.IsValid() {
		return fmt.Errorf("invalid mode %q: must be redact, block, or audit", cfg.Mode)
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return fmt.Errorf("invalid port %d: must be 1..65535", cfg.Port)
	}
	if cfg.MaxBodyBytes <= 0 {
		return fmt.Errorf("invalid max_body_bytes %d: must be > 0", cfg.MaxBodyBytes)
	}
	if !cfg.AllowRemote && !IsLoopbackHost(cfg.Host) {
		return fmt.Errorf("non-loopback host %q rejected (pass --allow-remote to override)", cfg.Host)
	}
	if cfg.Detector.EntropyThreshold <= 0 || cfg.Detector.EntropyThreshold > 8 {
		return fmt.Errorf("invalid entropy_threshold %v: must be > 0 and <= 8", cfg.Detector.EntropyThreshold)
	}

	if err := validateProviders(cfg.Providers); err != nil {
		return err
	}
	if err := validateCustomRules(cfg.Detector.CustomRules); err != nil {
		return err
	}
	for _, raw := range cfg.Detector.Allowlist {
		if _, _, err := ParseIgnorePattern(raw); err != nil {
			return err
		}
	}
	return nil
}

func validateProviders(providers []ProviderConfig) error {
	seenPrefix := make(map[string]struct{}, len(providers))
	seenName := make(map[string]struct{}, len(providers))
	for _, p := range providers {
		if p.Name == "" {
			return fmt.Errorf("provider with prefix %q is missing a name", p.Prefix)
		}
		if _, dup := seenName[p.Name]; dup {
			return fmt.Errorf("duplicate provider name %q", p.Name)
		}
		seenName[p.Name] = struct{}{}

		normPrefix := strings.TrimRight(p.Prefix, "/")
		if !strings.HasPrefix(normPrefix, "/") || len(normPrefix) < 2 ||
			path.Clean(normPrefix) != normPrefix ||
			strings.ContainsAny(normPrefix, "?#%\\ \t\r\n") {
			return fmt.Errorf("provider %q has invalid prefix %q", p.Name, p.Prefix)
		}
		lower := strings.ToLower(normPrefix)
		if lower == ReservedPrefix || strings.HasPrefix(lower, ReservedPrefix+"/") {
			return fmt.Errorf("provider %q prefix %q collides with reserved %s", p.Name, p.Prefix, ReservedPrefix)
		}
		if _, dup := seenPrefix[normPrefix]; dup {
			return fmt.Errorf("duplicate provider prefix %q", normPrefix)
		}
		seenPrefix[normPrefix] = struct{}{}

		// Never echo the upstream value in errors: it may carry credentials.
		u, err := url.Parse(p.Upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("provider %q has invalid upstream URL (must be http(s)://host[/path])", p.Name)
		}
		if u.User != nil {
			return fmt.Errorf("provider %q upstream URL must not embed credentials", p.Name)
		}
		if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return fmt.Errorf("provider %q upstream URL must not contain a query string or fragment", p.Name)
		}
	}
	return nil
}

func validateCustomRules(rules []CustomRule) error {
	seenID := make(map[string]struct{}, len(rules))
	for _, cr := range rules {
		if cr.ID == "" {
			return errors.New("custom rule missing id")
		}
		if _, dup := seenID[cr.ID]; dup {
			return fmt.Errorf("duplicate custom rule id %q", cr.ID)
		}
		seenID[cr.ID] = struct{}{}
		if _, ok := validSeverities[strings.ToLower(cr.Severity)]; !ok {
			return fmt.Errorf("custom rule %q has invalid severity %q: must be low, medium, high, or critical", cr.ID, cr.Severity)
		}
		if cr.Pattern == "" {
			return fmt.Errorf("custom rule %q has empty pattern", cr.ID)
		}
		re, err := regexp.Compile(cr.Pattern)
		if err != nil {
			return fmt.Errorf("custom rule %q invalid regex: %w", cr.ID, err)
		}
		if re.MatchString("") {
			return fmt.Errorf("custom rule %q pattern matches the empty string", cr.ID)
		}
	}
	return nil
}

// IsLoopbackHost reports whether host refers to a local loopback address.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}
