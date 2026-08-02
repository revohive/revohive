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
