package config

import (
	"slices"
	"testing"
)

func TestParseIgnorePattern(t *testing.T) {
	tests := []struct {
		raw      string
		isRegex  bool
		wantWarn bool
		wantErr  bool
		match    []string
		noMatch  []string
	}{
		{raw: "sk-test-literal", match: []string{"sk-test-literal"}, noMatch: []string{"sk-test-literal2", "sk-test-litera"}},
		{raw: "a.b", match: []string{"a.b"}, noMatch: []string{"axb"}}, // literal: '.' is not a wildcard
		{raw: "re:^sk-test-[0-9]+$", isRegex: true, match: []string{"sk-test-123"}, noMatch: []string{"sk-live-123", "xsk-test-1"}},
		{raw: "re:", isRegex: true, wantWarn: true},
		{raw: "re:.*", isRegex: true, wantWarn: true},
		{raw: "re:(", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			r, warn, err := ParseIgnorePattern(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if r.IsRegex != tt.isRegex || (warn != "") != tt.wantWarn {
				t.Fatalf("IsRegex=%v warn=%q", r.IsRegex, warn)
			}
			for _, s := range tt.match {
				if !r.Match(s) {
					t.Errorf("expected match %q", s)
				}
			}
			for _, s := range tt.noMatch {
				if r.Match(s) {
					t.Errorf("unexpected match %q", s)
				}
			}
		})
	}
}

func TestCompileIgnorePatterns(t *testing.T) {
	rules, warns, err := CompileIgnorePatterns([]string{"lit", "re:^x$", "re:a*"})
	if err != nil || len(rules) != 3 || len(warns) != 1 {
		t.Fatalf("rules=%d warns=%v err=%v", len(rules), warns, err)
	}
	if _, _, err := CompileIgnorePatterns([]string{"re:["}); err == nil {
		t.Fatal("expected error")
	}
}

func TestLoadIgnorePatterns(t *testing.T) {
	p := writeFile(t, t.TempDir(), ".lakbanignore",
		utf8BOM+"re:^EXAMPLE_[A-Z]+$\r\n# comment\r\n\r\n  literal-value  \r\n")
	got, err := LoadIgnorePatterns(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"re:^EXAMPLE_[A-Z]+$", "literal-value"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}

	got, err = LoadIgnorePatterns("definitely-missing.lakbanignore")
	if err != nil || got != nil {
		t.Fatalf("missing file: %v %v", got, err)
	}
}
