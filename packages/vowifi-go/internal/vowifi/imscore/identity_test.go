package imscore

import "testing"

func TestIMEILuhnCheckDigit(t *testing.T) {
	if got := imeiLuhnCheckDigit("35693803123456"); got != "1" {
		t.Fatalf("check digit=%q", got)
	}
	if got := imeiLuhnCheckDigit("3569380312345x"); got != "" {
		t.Fatalf("invalid check digit=%q", got)
	}
}

func TestCountryISO2FromMCC(t *testing.T) {
	for mcc, want := range map[string]string{
		"310": "US",
		"234": "GB",
		"454": "HK",
		"262": "DE",
		"204": "NL",
		"530": "NZ",
	} {
		if got := CountryISO2FromMCC(mcc); got != want {
			t.Fatalf("CountryISO2FromMCC(%q)=%q want %q", mcc, got, want)
		}
	}
}

func TestGenerateRandomIMEIForModelUsesValidLuhn(t *testing.T) {
	imei := GenerateRandomIMEIForModel("rmx3366")
	if len(imei) != 15 {
		t.Fatalf("imei=%q", imei)
	}
	if imeiLuhnCheckDigit(imei[:14]) != imei[14:] {
		t.Fatalf("invalid IMEI Luhn: %s", imei)
	}
}

func TestGenerateStableIMEIUsesSourceTAC(t *testing.T) {
	first := GenerateStableIMEI("262022617582708", "867435051081768", "")
	second := GenerateStableIMEI("262022617582708", "867435051081768", "")
	if first != second {
		t.Fatalf("stable IMEI changed: %q != %q", first, second)
	}
	if len(first) != 15 || first[:8] != "86743505" {
		t.Fatalf("stable IMEI did not preserve source TAC: %q", first)
	}
	if first == "867435051081768" {
		t.Fatalf("stable IMEI must be derived, got source IMEI unchanged: %q", first)
	}
	if imeiLuhnCheckDigit(first[:14]) != first[14:] {
		t.Fatalf("stable IMEI has invalid Luhn digit: %q", first)
	}
	if other := GenerateStableIMEI("262022617582709", "867435051081768", ""); other == first {
		t.Fatalf("different seeds produced the same IMEI: %q", first)
	}
}

func TestResolveUserAgentForModel(t *testing.T) {
	for model, want := range map[string]string{
		"iphone15,4":     "iOS/18.2.1 iPhone (iPhone15,4)",
		"rmx3366":        "realme_RMX3366_0.0.2100",
		"galaxy_s24":     "samsung_SM-S921B_14.0.0",
		"unknown-device": "iOS/18.2.1 iPhone (iPhone15,4)",
	} {
		if got := ResolveUserAgentForModel(model); got != want {
			t.Fatalf("ResolveUserAgentForModel(%q)=%q want %q", model, got, want)
		}
	}
}
