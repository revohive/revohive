package imsheaders

import (
	"strings"
	"unicode"
)

func ExtractPhoneFromAssociatedMSISDN(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if start := strings.IndexByte(v, '<'); start >= 0 {
		if end := strings.IndexByte(v[start+1:], '>'); end >= 0 {
			v = strings.TrimSpace(v[start+1 : start+1+end])
		}
	}
	lower := strings.ToLower(v)
	if strings.HasPrefix(lower, "tel:") {
		return extractPlusNumber(v[4:])
	}
	for _, prefix := range []string{"sips:", "sip:"} {
		if strings.HasPrefix(lower, prefix) {
			v = strings.TrimSpace(v[len(prefix):])
			break
		}
	}
	if at := strings.IndexByte(v, '@'); at >= 0 {
		v = v[:at]
	}
	return extractPlusNumber(v)
}

func NormalizeSipInstance(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return v
	}
	if strings.HasPrefix(v, "urn:gsma:imei:") {
		return "<" + v + ">"
	}

	digits, ok := sipInstanceIMEIDigits(v)
	if ok && (len(digits) == 14 || len(digits) == 15) {
		if len(digits) == 14 {
			digits += imeiLuhnCheckDigit14(digits)
		}
		return "<urn:gsma:imei:" + digits[:8] + "-" + digits[8:14] + "-" + digits[14:] + ">"
	}
	return "<" + v + ">"
}

func extractPlusNumber(v string) string {
	v = strings.TrimSpace(v)
	if end := strings.IndexAny(v, ";?"); end >= 0 {
		v = v[:end]
	}
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "+") {
		return v
	}
	return ""
}

func sipInstanceIMEIDigits(v string) (string, bool) {
	var b strings.Builder
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-':
			continue
		case unicode.IsSpace(r):
			return "", false
		default:
			return "", false
		}
	}
	return b.String(), true
}

func imeiLuhnCheckDigit14(digits string) string {
	if len(digits) != 14 {
		return ""
	}
	sum := 0
	double := true
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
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
