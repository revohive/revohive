package imscore

import (
	"crypto/rand"
	"crypto/sha256"
	"strings"
)

const fallbackIMEITAC = "35693803"
const fallbackIMSUserAgent = "iOS/18.2.1 iPhone (iPhone15,4)"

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

func GenerateStableIMEI(seed, sourceIMEI, model string) string {
	tac := ""
	if digits := onlyDigits(sourceIMEI); len(digits) == 14 || len(digits) == 15 {
		tac = digits[:8]
	}
	canonical := normalizeModelName(model)
	if tac == "" {
		_, resolvedTAC, ok := resolveKnownModelTAC(model)
		if ok {
			tac = resolvedTAC
		}
	}
	if tac == "" {
		tac = fallbackIMEITAC
	}
	seed = strings.TrimSpace(seed)
	if seed == "" {
		seed = onlyDigits(sourceIMEI)
	}
	if seed == "" {
		seed = canonical
	}
	digest := sha256.Sum256([]byte(seed + "|" + canonical + "|" + tac))
	serial := make([]byte, 6)
	for i := range serial {
		serial[i] = '0' + digest[i]%10
	}
	base := tac + string(serial)
	return base + imeiLuhnCheckDigit(base)
}

func ResolveUserAgentForModel(model string) string {
	switch normalizeModelName(model) {
	case "pixel8":
		return "google_Pixel8_14.0.0"
	case "rmx3366", "realme rmx3366":
		return "realme_RMX3366_0.0.2100"
	case "vivo_x100", "vivo x100":
		return "vivo_X100_14.0.0"
	case "xiaomi_13", "xiaomi 13":
		return "xiaomi_13_14.0.0"
	case "xiaomi_14", "xiaomi 14":
		return "xiaomi_14_14.0.0"
	case "iphone14,2":
		return "iOS/18.2.1 iPhone (iPhone14,2)"
	case "iphone14,3":
		return "iOS/18.2.1 iPhone (iPhone14,3)"
	case "iphone15,2":
		return "iOS/18.2.1 iPhone (iPhone15,2)"
	case "iphone15,3":
		return "iOS/18.2.1 iPhone (iPhone15,3)"
	case "iphone15,4":
		return fallbackIMSUserAgent
	case "iphone16,1":
		return "iOS/18.2.1 iPhone (iPhone16,1)"
	case "iphone16,2":
		return "iOS/18.2.1 iPhone (iPhone16,2)"
	case "galaxy_s22", "galaxy s22":
		return "samsung_SM-S901B_13.0.0"
	case "galaxy_s23", "galaxy s23":
		return "samsung_SM-S911B_14.0.0"
	case "galaxy_s24", "galaxy s24":
		return "samsung_SM-S921B_14.0.0"
	case "oneplus_12", "oneplus 12":
		return "oneplus_12_14.0.0"
	case "pixel_7_pro", "pixel 7 pro":
		return "google_Pixel7Pro_14.0.0"
	case "pixel_8_pro", "pixel 8 pro":
		return "google_Pixel8Pro_14.0.0"
	case "oppo_findx7", "oppo findx7":
		return "oppo_FindX7_14.0.0"
	case "huawei_p60_pro", "huawei p60 pro":
		return "huawei_P60Pro_13.0.0"
	case "galaxy_s24_plus", "galaxy s24 plus":
		return "samsung_SM-S926B_14.0.0"
	case "galaxy_s23_ultra", "galaxy s23 ultra":
		return "samsung_SM-S918B_14.0.0"
	case "galaxy_s24_ultra", "galaxy s24 ultra":
		return "samsung_SM-S928B_14.0.0"
	case "redmi_note_13_pro", "redmi note 13 pro":
		return "redmi_Note13Pro_14.0.0"
	default:
		return fallbackIMSUserAgent
	}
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
