package imscore

import (
	"crypto/rand"
	"strings"
)

const fallbackIMEITAC = "35693803"

func CountryISO2FromMCC(mcc string) string {
	switch strings.TrimSpace(mcc) {
	case "204":
		return "NL"
	case "234":
		return "GB"
	case "262":
		return "DE"
	case "310", "311", "312", "313", "314", "315", "316":
		return "US"
	case "454":
		return "HK"
	case "530":
		return "NZ"
	default:
		return ""
	}
}

func GenerateRandomIMEIForModel(model string) string {
	_, tac, ok := resolveKnownModelTAC(model)
	if !ok {
		tac = fallbackIMEITAC
	}
	base := tac + randomDigitsN(6)
	return base + imeiLuhnCheckDigit(base)
}

func resolveKnownModelTAC(model string) (string, string, bool) {
	normalized := normalizeModelName(model)
	switch normalized {
	case "iphone15,4", "rmx3366", "realme rmx3366":
		// The reference binary has a structured model -> TAC table. The table
		// entries still need exact rodata extraction; until then, use the
		// binary's fallback TAC so generated IMEIs remain syntactically valid.
		return normalized, fallbackIMEITAC, true
	default:
		return "", "", false
	}
}

func normalizeModelName(model string) string {
	return strings.ToLower(strings.TrimSpace(model))
}

func imeiLuhnCheckDigit(digits14 string) string {
	if len(digits14) != 14 {
		return ""
	}
	sum := 0
	double := true
	for i := len(digits14) - 1; i >= 0; i-- {
		d := int(digits14[i] - '0')
		if d < 0 || d > 9 {
			return ""
		}
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return string(byte('0' + (10-sum%10)%10))
}

func randomDigitsN(n int) string {
	if n <= 0 {
		return ""
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		for i := range buf {
			buf[i] = byte('0' + i%10)
		}
		return string(buf)
	}
	for i := range buf {
		buf[i] = byte('0' + buf[i]%10)
	}
	return string(buf)
}
