package detector

// ValidLuhn reports whether s contains 13 to 19 ASCII digits (ignoring spaces and hyphens)
// that pass the Luhn checksum algorithm.
func ValidLuhn(s string) bool {
	var digits [19]int
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '-' {
			continue
		}
		// Pure ASCII check (H3): unicode.IsDigit accepts e.g. Arabic-Indic
		// digits, for which c-'0' is not a valid digit value.
		if c < '0' || c > '9' {
			return false
		}
		if n == len(digits) {
			return false // more than 19 digits
		}
		digits[n] = int(c - '0')
		n++
	}
	if n < 13 {
		return false
	}

	sum := 0
	double := false
	for i := n - 1; i >= 0; i-- {
		d := digits[i]
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}
