package smscodec

import (
	"bytes"
	"strings"
	"testing"
)

func TestNormalizeSMSEncoding(t *testing.T) {
	for _, raw := range []string{"", "auto", " AUTO "} {
		got, err := NormalizeSMSEncoding(raw)
		if err != nil {
			t.Fatalf("NormalizeSMSEncoding(%q): %v", raw, err)
		}
		if got != SMSEncodingAuto {
			t.Fatalf("NormalizeSMSEncoding(%q)=%q want auto", raw, got)
		}
	}
	if got, err := NormalizeSMSEncoding("ucs2"); err != nil || got != SMSEncodingUCS2 {
		t.Fatalf("NormalizeSMSEncoding(ucs2)=%q err=%v", got, err)
	}
	if _, err := NormalizeSMSEncoding("latin1"); err == nil {
		t.Fatal("NormalizeSMSEncoding(latin1) err=nil")
	}
}

func TestEncodeAddressAndBuildRPData(t *testing.T) {
	addr, err := EncodeAddress("+12345")
	if err != nil {
		t.Fatalf("EncodeAddress: %v", err)
	}
	wantAddr := []byte{0x04, 0x91, 0x21, 0x43, 0xf5}
	if !bytes.Equal(addr, wantAddr) {
		t.Fatalf("addr=% x want % x", addr, wantAddr)
	}

	rpdu, err := BuildRPData(0x07, []byte{0x01, 0x02, 0x03}, "+12345")
	if err != nil {
		t.Fatalf("BuildRPData: %v", err)
	}
	want := []byte{0x00, 0x07, 0x00, 0x04, 0x91, 0x21, 0x43, 0xf5, 0x03, 0x01, 0x02, 0x03}
	if !bytes.Equal(rpdu, want) {
		t.Fatalf("rpdu=% x want % x", rpdu, want)
	}

	parsed, err := ParseRPDataWithAddresses(rpdu)
	if err != nil {
		t.Fatalf("ParseRPDataWithAddresses: %v", err)
	}
	if parsed.MessageType != RPMessageTypeDataMO || parsed.MessageRef != 0x07 || parsed.Destination != "+12345" {
		t.Fatalf("parsed header/address = %+v", parsed)
	}
	if !bytes.Equal(parsed.UserData, []byte{0x01, 0x02, 0x03}) {
		t.Fatalf("user data=% x", parsed.UserData)
	}
}

func TestClassifyRPDUAndErrorCause(t *testing.T) {
	tests := []struct {
		rpdu  []byte
		name  string
		cause byte
	}{
		{[]byte{0x00, 0x10}, "rp-data", 0},
		{[]byte{0x03, 0x10}, "rp-ack", 0},
		{[]byte{0x05, 0x10, 0x01, 0x95}, "rp-error", 0x15},
		{[]byte{0x7f, 0x10}, "unknown", 0},
	}
	for _, tt := range tests {
		got := ClassifyRPDU(tt.rpdu)
		if got.Name != tt.name || got.Cause != tt.cause {
			t.Fatalf("ClassifyRPDU(% x)=%+v want name=%s cause=%d", tt.rpdu, got, tt.name, tt.cause)
		}
	}
}

func TestBuildRPAck(t *testing.T) {
	got := BuildRPAck(0x2a)
	want := []byte{RPMessageTypeAckMO, 0x2a}
	if !bytes.Equal(got, want) {
		t.Fatalf("BuildRPAck=% x want % x", got, want)
	}
	class := ClassifyRPDU(got)
	if class.Name != "rp-ack" || class.MessageRef != 0x2a {
		t.Fatalf("class=%+v", class)
	}
}

func TestBuildSubmitTPDUsWithOptionsShortCodeUsesUnknownTON(t *testing.T) {
	tpdus, lengths, err := BuildSubmitTPDUsWithOptions("10086", "hi", SubmitOptions{})
	if err != nil {
		t.Fatalf("BuildSubmitTPDUsWithOptions: %v", err)
	}
	if len(tpdus) != 1 || len(lengths) != 1 || lengths[0] != len(tpdus[0]) {
		t.Fatalf("tpdus=%d lengths=%v", len(tpdus), lengths)
	}
	if len(tpdus[0]) < 4 {
		t.Fatalf("submit TPDU too short: % x", tpdus[0])
	}
	if got := tpdus[0][3]; got != 0x81 {
		t.Fatalf("destination TOA = 0x%02x want 0x81", got)
	}
}

func TestDecodeBodyMaybeHex(t *testing.T) {
	got, err := DecodeBodyMaybeHex([]byte(" 0001020a "))
	if err != nil {
		t.Fatalf("DecodeBodyMaybeHex hex: %v", err)
	}
	if !bytes.Equal(got, []byte{0x00, 0x01, 0x02, 0x0a}) {
		t.Fatalf("hex body=% x", got)
	}
	got, err = DecodeBodyMaybeHex([]byte{0x00, 0x01, 0x02})
	if err != nil {
		t.Fatalf("DecodeBodyMaybeHex binary: %v", err)
	}
	if !bytes.Equal(got, []byte{0x00, 0x01, 0x02}) {
		t.Fatalf("binary body=% x", got)
	}
	if _, err := DecodeBodyMaybeHex([]byte(" \n\t ")); err == nil {
		t.Fatal("DecodeBodyMaybeHex empty err=nil")
	}
}

func TestMapTPStatus(t *testing.T) {
	tests := []struct {
		status byte
		class  TPStatusClass
		state  string
		final  bool
		text   string
		err    string
	}{
		{0x00, TPStatusClassSuccess, "acked", true, "received by SME", ""},
		{0x12, TPStatusClassSuccess, "acked", true, "SC-specific successful", ""},
		{0x20, TPStatusClassTemporaryErrorStillTrying, "pending", false, "congestion", "still trying"},
		{0x2f, TPStatusClassTemporaryErrorStillTrying, "pending", false, "reserved temporary error", "still trying"},
		{0x31, TPStatusClassTemporaryErrorStillTrying, "pending", false, "SC-specific temporary error", "still trying"},
		{0x46, TPStatusClassPermanentError, "failed", true, "validity period expired", "0x46"},
		{0x62, TPStatusClassTemporaryError, "failed", true, "no response from SME", "not making any more transfer attempts"},
		{0x7f, TPStatusClassTemporaryError, "failed", true, "SC-specific temporary error", "0x7f"},
		{0x80, TPStatusClassReserved, "failed", true, "reserved TP-ST", "0x80"},
	}
	for _, tt := range tests {
		got := MapTPStatus(tt.status)
		if got.Code != tt.status || got.Class != tt.class || got.DeliveryState != tt.state || got.Final != tt.final {
			t.Fatalf("MapTPStatus(0x%02x)=%+v", tt.status, got)
		}
		if !strings.Contains(got.Text, tt.text) {
			t.Fatalf("MapTPStatus(0x%02x).Text=%q want contains %q", tt.status, got.Text, tt.text)
		}
		if tt.err == "" {
			if got.ReportText() != "" {
				t.Fatalf("MapTPStatus(0x%02x).ReportText=%q want empty", tt.status, got.ReportText())
			}
			continue
		}
		if report := got.ReportText(); !strings.Contains(report, tt.err) {
			t.Fatalf("MapTPStatus(0x%02x).ReportText=%q want contains %q", tt.status, report, tt.err)
		}
	}
}

func TestParseStatusReportTPDU(t *testing.T) {
	report, err := ParseStatusReportTPDU([]byte{
		0x02, 0x42, 0x04, 0x91, 0x36, 0x19, 0x51, 0x50, 0x71, 0x32, 0x20,
		0x05, 0x23, 0x51, 0x40, 0x81, 0x32, 0x20, 0x05, 0x42, 0x00,
	})
	if err != nil {
		t.Fatalf("ParseStatusReportTPDU: %v", err)
	}
	if report.MessageRef != 0x42 || report.Recipient != "+6391" || report.Status != 0 {
		t.Fatalf("report=%+v", report)
	}
	if report.StatusClass != TPStatusClassSuccess || report.StatusText == "" || report.DeliveryState != "acked" || !report.Final {
		t.Fatalf("status mapping=%+v", report)
	}
}
