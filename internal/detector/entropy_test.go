package detector

import (
	"strings"
	"testing"
)

// Synthetic, randomly typed values only; none are real credentials.
const (
	synthBase64Secret = "Zx9Qm2Lp7Vt4Rk8Wn3Jh6Bc1Fd5Gs0Ya"
	synthHex32        = "9f86d081884c7d659a2feaa0c55ad015"
)

func TestShannonEntropy(t *testing.T) {
	if e := ShannonEntropy(""); e != 0 {
		t.Fatalf("empty = %v", e)
	}
	if e := ShannonEntropy("aaaa"); e != 0 {
		t.Fatalf("uniform = %v", e)
	}
	if e := ShannonEntropy("0123456789abcdef"); e != 4 {
		t.Fatalf("16 distinct = %v", e)
	}
}

func TestClassifyCharset(t *testing.T) {
	if ClassifyCharset(synthHex32) != CharsetHex || ClassifyCharset(strings.ToUpper(synthHex32)) != CharsetHex {
		t.Fatal("hex not detected")
	}
	if ClassifyCharset(synthBase64Secret) != CharsetBase64 {
		t.Fatal("base64 not detected")
	}
}

func TestFindHighEntropy(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string // expected matched substrings (test-only; production never logs them)
	}{
		{name: "base64 secret", in: "token=" + synthBase64Secret + " end", want: []string{synthBase64Secret}},
		{name: "H3 hex 32 caught at hex threshold", in: "key " + synthHex32, want: []string{synthHex32}},
		{name: "H3 upper hex 32 caught", in: strings.ToUpper(synthHex32), want: []string{strings.ToUpper(synthHex32)}},
		{name: "H3 sha1 lower skipped", in: "commit da39a3ee5e6b4b0d3255bfef95601890afd80709"},
		{name: "H3 sha1 upper skipped", in: "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"},
		{name: "H3 sha256 mixed case skipped", in: "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852b855"},
		{name: "uuid skipped", in: "id 123e4567-e89b-12d3-a456-426614174000"},
		{name: "H2 path skipped", in: "/usr/lib/python3.12/site-packages/numpy/core/_multiarray_umath.cpython-312-x86_64-linux-gnu.so"},
		{name: "H1 data uri skipped", in: `{"url":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="}`},
		{name: "H1 data uri with params skipped", in: "data:text/plain;charset=utf-8;base64," + synthBase64Secret},
		{name: "secret after data uri still caught", in: "data:image/png;base64,iVBORw0KGgo= key=" + synthBase64Secret, want: []string{synthBase64Secret}},
		{name: "camelCase identifier skipped", in: "someVeryLongCamelCaseIdentifierName"},
		{name: "snake_case identifier skipped", in: "some_very_long_variable_name_here"},
		{name: "long number skipped", in: "ts 17234567890123456789"},
		{name: "low entropy repeated skipped", in: "aaaaaaaaaaaaaaaaaaaaaaaaa1"},
		{name: "short string", in: "abc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FindHighEntropy(tt.in, DefaultEntropyThreshold)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d findings, want %d", len(got), len(tt.want))
			}
			for i, f := range got {
				if s := tt.in[f.Start:f.End]; s != tt.want[i] {
					t.Errorf("finding %d span mismatch (len %d vs %d)", i, len(s), len(tt.want[i]))
				}
			}
		})
	}
}

func TestFindHighEntropyThresholdDefault(t *testing.T) {
	if len(FindHighEntropy(synthBase64Secret, 0)) != 1 {
		t.Fatal("non-positive threshold should fall back to default")
	}
	if len(FindHighEntropy(synthBase64Secret, 7.9)) != 0 {
		t.Fatal("very high threshold should suppress base64 finding")
	}
}

func TestIsBinaryField(t *testing.T) {
	tests := []struct {
		parent, key string
		want        bool
	}{
		{"inline_data", "data", true},
		{"inlineData", "data", true},
		{"source", "data", true},
		{"source", "media_type", false},
		{"content", "data", false},
	}
	for _, tt := range tests {
		if got := IsBinaryField(tt.parent, tt.key); got != tt.want {
			t.Errorf("IsBinaryField(%q,%q) = %v", tt.parent, tt.key, got)
		}
	}
}
