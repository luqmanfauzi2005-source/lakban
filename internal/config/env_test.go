package config

import (
	"slices"
	"strings"
	"testing"
)

func TestParseEnvValue(t *testing.T) {
	tests := []struct {
		raw      string
		want     string
		complete bool
	}{
		{`plainvalue123`, "plainvalue123", true},
		{`plainvalue123 # comment`, "plainvalue123", true},
		{"plainvalue123\t# comment", "plainvalue123", true},
		{`abc#notacomment`, "abc#notacomment", true},
		{`"quoted value"`, "quoted value", true},
		{`"quoted12345" # trailing comment`, "quoted12345", true},
		{`"line1\nline2"`, "line1\nline2", true},
		{`"say \"hi\" \\ ok"`, `say "hi" \ ok`, true},
		{`'single $quoted\n'`, `single $quoted\n`, true},
		{`'single1234' # c`, "single1234", true},
		{`"unterminated`, "", false},
		{`'unterminated`, "", false},
		{``, "", true},
	}
	for _, tt := range tests {
		got, complete := parseEnvValue(tt.raw)
		if got != tt.want || complete != tt.complete {
			t.Errorf("parseEnvValue(%q) = %q,%v want %q,%v", tt.raw, got, complete, tt.want, tt.complete)
		}
	}
}

func TestIsTrivialEnvValue(t *testing.T) {
	tests := map[string]bool{
		"short":                                 true,
		"production":                            true,
		"3.14159265":                            true,
		"12345678":                              true,
		"https://api.example.com/v1":            true,
		"https://u:SYNTHpass1@db.example":       false,
		"https://hooks.example/x?token=SYNTH12": false,
		"postgres://u:SYNTHpass1@db/app":        false,
		"sk-SYNTHETIC0000000000000000":          false,
	}
	for v, want := range tests {
		if got := isTrivialEnvValue(v); got != want {
			t.Errorf("isTrivialEnvValue(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestLoadEnvSecrets(t *testing.T) {
	dir := t.TempDir()
	pem := "-----BEGIN PRIVATE KEY-----\nSYNTHETICKEYMATERIALAAAA\n-----END PRIVATE KEY-----"
	content := utf8BOM + strings.Join([]string{
		"# comment",
		"export API_KEY=sk-SYNTHETIC0000000000000001",
		"export\tTAB_KEY=sk-SYNTHETIC0000000000000002",
		`QUOTED="sk-SYNTHETIC0000000000000003" # inline comment`,
		`PRIVATE_KEY="-----BEGIN PRIVATE KEY-----`,
		"SYNTHETICKEYMATERIALAAAA",
		`-----END PRIVATE KEY-----"`,
		`ESCAPED="-----BEGIN PRIVATE KEY-----\nSYNTHETICKEYMATERIALAAAA\n-----END PRIVATE KEY-----"`,
		"DEBUG=true",
		"PORT=8080",
		"BASE_URL=https://api.example.com",
		"exportFOO=sk-SYNTHETIC0000000000000004",
		"BAD KEY=sk-SYNTHETIC0000000000000005",
		"",
	}, "\r\n")
	p := writeFile(t, dir, ".env", content)
	long := writeFile(t, dir, ".env.long", "LONG="+strings.Repeat("A1b2", 100_000)+"\n")

	secrets, err := LoadEnvSecrets([]string{p, long, "", writeFile(t, dir, "empty", "")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"sk-SYNTHETIC0000000000000001",
		"sk-SYNTHETIC0000000000000002",
		"sk-SYNTHETIC0000000000000003",
		"sk-SYNTHETIC0000000000000004", // key "exportFOO" is a valid name
		pem,
		strings.Repeat("A1b2", 100_000),
	} {
		if !slices.Contains(secrets, want) {
			t.Errorf("missing secret (len %d)", len(want))
		}
	}
	for _, s := range secrets {
		if strings.HasPrefix(s, `"`) || s == "true" || s == "8080" || strings.Contains(s, "0000000005") {
			t.Errorf("unexpected secret extracted (len %d)", len(s))
		}
	}
	for i := 1; i < len(secrets); i++ {
		if len(secrets[i]) > len(secrets[i-1]) {
			t.Fatal("secrets must be sorted longest first")
		}
	}
}

func TestLoadEnvSecretsMissingFile(t *testing.T) {
	secrets, err := LoadEnvSecrets([]string{"definitely-missing.env"})
	if err != nil || len(secrets) != 0 {
		t.Fatalf("missing env file should be ignored: %v %v", secrets, err)
	}
}

func TestLoadEnvSecretsUnterminatedQuote(t *testing.T) {
	p := writeFile(t, t.TempDir(), ".env", "BROKEN=\"sk-SYNTHETIC00000000\nNEXT=sk-SYNTHETIC11111111\n")
	secrets, err := LoadEnvSecrets([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 0 {
		t.Fatalf("unterminated quoted value must be skipped, got %d secrets", len(secrets))
	}
}
