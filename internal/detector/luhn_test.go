package detector

import (
	"strings"
	"testing"
)

func TestValidLuhn(t *testing.T) {
	tests := map[string]bool{
		"4111111111111111":     true, // synthetic test Visa
		"4111 1111 1111 1111":  true,
		"4111-1111-1111-1111":  true,
		"5500000000000004":     true,
		"4111111111111112":     false, // bad checksum
		"411111111111":         false, // 12 digits
		"41111111111111111111": false, // 20 digits
		"4111x111111111111":    false,
		"":                     false,
		"٤١١١١١١١١١١١١١١١":     false, // Arabic-Indic digits are not ASCII
		"４１１１１１１１１１１１１１１１": false, // full-width digits
	}
	for in, want := range tests {
		if got := ValidLuhn(in); got != want {
			t.Errorf("ValidLuhn(%q) = %v, want %v", in, got, want)
		}
	}
}

func FuzzLuhn(f *testing.F) {
	for _, s := range []string{"4111111111111111", "4111 1111 1111 1111", "", "٤١١", strings.Repeat("9", 100)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !ValidLuhn(s) {
			return
		}
		n := 0
		for i := 0; i < len(s); i++ {
			switch c := s[i]; {
			case c >= '0' && c <= '9':
				n++
			case c == ' ' || c == '-':
			default:
				t.Fatalf("accepted non-ASCII-digit byte %q in %q", c, s)
			}
		}
		if n < 13 || n > 19 {
			t.Fatalf("accepted %d digits in %q", n, s)
		}
	})
}
