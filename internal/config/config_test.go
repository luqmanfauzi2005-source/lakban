package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultIsValid(t *testing.T) {
	if err := Validate(Default()); err != nil {
		t.Fatalf("Default() invalid: %v", err)
	}
	if Default().Rehydrate {
		t.Fatal("rehydrate must default to false")
	}
}

func TestLoadMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.yaml")

	// C8: explicit --config that does not exist must fail.
	if _, err := Load(missing, true); err == nil {
		t.Fatal("expected error for missing explicit config")
	}
	if _, err := Load("", true); err == nil {
		t.Fatal("expected error for empty explicit config path")
	}
	cfg, err := Load(missing, false)
	if err != nil || cfg == nil {
		t.Fatalf("implicit missing config should fall back to defaults: %v", err)
	}
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
		check   func(t *testing.T, c *Config)
	}{
		{name: "empty file", yaml: "   \n"},
		{
			name: "overlay keeps detector defaults",
			yaml: "mode: block\ndetector:\n  pii_enabled: false\n",
			check: func(t *testing.T, c *Config) {
				if c.Mode != ModeBlock || c.Detector.PIIEnabled || !c.Detector.EnvMatching {
					t.Fatalf("unexpected overlay: %+v", c)
				}
			},
		},
		{
			name: "provider prefix normalized",
			yaml: "providers:\n  - {name: x, prefix: /x/, upstream: 'https://up.example/'}\n",
			check: func(t *testing.T, c *Config) {
				if len(c.Providers) != 1 || c.Providers[0].Prefix != "/x" || c.Providers[0].Upstream != "https://up.example" {
					t.Fatalf("not normalized: %+v", c.Providers)
				}
			},
		},
		{name: "unknown field (C8 KnownFields)", yaml: "moode: block\n", wantErr: "parse config"},
		{name: "multiple documents", yaml: "mode: block\n---\nmode: audit\n", wantErr: "multiple YAML documents"},
		{name: "C6 non-loopback host", yaml: "host: 0.0.0.0\n", wantErr: "non-loopback"},
		{name: "C6 allow_remote", yaml: "host: 0.0.0.0\nallow_remote: true\n"},
		{name: "invalid mode", yaml: "mode: yolo\n", wantErr: "invalid mode"},
		{name: "zero entropy threshold", yaml: "detector:\n  entropy_threshold: 0\n", wantErr: "entropy_threshold"},
		{name: "reserved prefix", yaml: "providers:\n  - {name: x, prefix: /_lakban, upstream: 'https://a.example'}\n", wantErr: "reserved"},
		{name: "reserved prefix case", yaml: "providers:\n  - {name: x, prefix: /_LAKBAN/api, upstream: 'https://a.example'}\n", wantErr: "reserved"},
		{name: "double slash prefix", yaml: "providers:\n  - {name: x, prefix: //, upstream: 'https://a.example'}\n", wantErr: "invalid prefix"},
		{name: "dot-dot prefix", yaml: "providers:\n  - {name: x, prefix: /a/../b, upstream: 'https://a.example'}\n", wantErr: "invalid prefix"},
		{name: "duplicate prefix", yaml: "providers:\n  - {name: a, prefix: /x, upstream: 'https://a.example'}\n  - {name: b, prefix: /x/, upstream: 'https://b.example'}\n", wantErr: "duplicate provider prefix"},
		{name: "missing provider name", yaml: "providers:\n  - {prefix: /x, upstream: 'https://a.example'}\n", wantErr: "missing a name"},
		{name: "bad upstream scheme", yaml: "providers:\n  - {name: x, prefix: /x, upstream: 'ftp://a.example'}\n", wantErr: "invalid upstream"},
		{name: "upstream credentials", yaml: "providers:\n  - {name: x, prefix: /x, upstream: 'https://user:synthpass@a.example'}\n", wantErr: "credentials"},
		{name: "upstream query", yaml: "providers:\n  - {name: x, prefix: /x, upstream: 'https://a.example/?key=SYNTHETIC'}\n", wantErr: "query"},
		{name: "custom rule bad regex", yaml: "detector:\n  custom_rules:\n    - {id: r, severity: high, pattern: '('}\n", wantErr: "invalid regex"},
		{name: "custom rule empty match", yaml: "detector:\n  custom_rules:\n    - {id: r, severity: high, pattern: 'a*'}\n", wantErr: "empty string"},
		{name: "custom rule bad severity", yaml: "detector:\n  custom_rules:\n    - {id: r, severity: urgent, pattern: 'abc'}\n", wantErr: "severity"},
		{name: "custom rule duplicate id", yaml: "detector:\n  custom_rules:\n    - {id: r, severity: low, pattern: 'abc'}\n    - {id: r, severity: low, pattern: 'def'}\n", wantErr: "duplicate custom rule"},
		{name: "allowlist bad regex", yaml: "detector:\n  allowlist: ['re:[']\n", wantErr: "allowlist regex"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := writeFile(t, t.TempDir(), "lakban.yaml", tt.yaml)
			cfg, err := Load(p, true)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("want error containing %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.check != nil {
				tt.check(t, cfg)
			}
		})
	}
}

func TestUpstreamErrorDoesNotEchoSecret(t *testing.T) {
	const secret = "SYNTHETIC-upstream-secret-123"
	p := writeFile(t, t.TempDir(), "lakban.yaml",
		"providers:\n  - {name: x, prefix: /x, upstream: 'https://u:"+secret+"@a.example'}\n")
	_, err := Load(p, true)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("error must not contain upstream credentials: %v", err)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	tests := map[string]bool{
		"127.0.0.1":        true,
		"127.1.2.3":        true,
		"localhost":        true,
		"LOCALHOST":        true,
		"::1":              true,
		"[::1]":            true,
		"::ffff:127.0.0.1": true,
		"0.0.0.0":          false,
		"::":               false,
		"192.168.1.10":     false,
		"":                 false,
		"localhost.evil":   false,
		"[[::1]]":          false,
	}
	for host, want := range tests {
		if got := IsLoopbackHost(host); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestSnapshotIsDeepCopy(t *testing.T) {
	cfg := Default()
	snap := cfg.Snapshot()
	cfg.Mode = ModeAudit
	cfg.Providers[0].Prefix = "/changed"
	cfg.Detector.EnvFiles[0] = "changed"
	if snap.Mode != ModeRedact || snap.Providers[0].Prefix != "/openai" || snap.Detector.EnvFiles[0] != ".env" {
		t.Fatalf("snapshot shares state with original: %+v", snap)
	}
}
