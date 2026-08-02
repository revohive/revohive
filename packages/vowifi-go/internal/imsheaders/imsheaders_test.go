package imsheaders

import "testing"

func TestExtractPhoneFromAssociatedMSISDN(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{`<tel:+12345>;foo=bar`, "+12345"},
		{`<sip:+12345@ims.example>;user=phone`, "+12345"},
		{`sips:+447700900123@ims.example;user=phone`, "+447700900123"},
		{`<tel:12345>`, ""},
	}
	for _, tt := range tests {
		if got := ExtractPhoneFromAssociatedMSISDN(tt.in); got != tt.want {
			t.Fatalf("ExtractPhoneFromAssociatedMSISDN(%q)=%q want %q", tt.in, got, tt.want)
		}
	}
}

func TestNormalizeSipInstance(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"35693803123456", "<urn:gsma:imei:35693803-123456-1>"},
		{"35693803-123456-1", "<urn:gsma:imei:35693803-123456-1>"},
		{"urn:gsma:imei:35693803-123456-1", "<urn:gsma:imei:35693803-123456-1>"},
		{"<urn:gsma:imei:35693803-123456-1>", "<urn:gsma:imei:35693803-123456-1>"},
		{"custom-instance", "<custom-instance>"},
	}
	for _, tt := range tests {
		if got := NormalizeSipInstance(tt.in); got != tt.want {
			t.Fatalf("NormalizeSipInstance(%q)=%q want %q", tt.in, got, tt.want)
		}
	}
}
