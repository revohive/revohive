package siptransport

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSIPDiagnosticLoggerReassemblesTCPMessageInFullMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sip-diagnostics.log")
	logger, err := newSIPDiagnosticLogger(SIPDiagnosticConfig{Mode: SIPDiagnosticModeFull, Path: path}, nil)
	if err != nil {
		t.Fatalf("newSIPDiagnosticLogger: %v", err)
	}
	body := strings.Repeat("x", 1760)
	payload := []byte(fmt.Sprintf(
		"NOTIFY sip:user@example.test SIP/2.0\r\nContent-Type: application/reginfo+xml\r\nContent-Length: %d\r\n\r\n%s",
		len(body), body,
	))
	split := 1288
	observation := sipPacketObservation{
		Direction:   "INBOUND",
		Network:     "TCP",
		Source:      "192.0.2.20:6000",
		Destination: "192.0.2.10:52487",
		Timestamp:   time.Unix(100, 0),
	}
	observation.Payload = payload[:split]
	logger.observe(observation)
	if dump, readErr := os.ReadFile(path); readErr != nil {
		t.Fatalf("ReadFile partial: %v", readErr)
	} else if len(dump) != 0 {
		t.Fatalf("partial TCP frame was logged:\n%s", dump)
	}

	observation.Payload = payload[split:]
	observation.Timestamp = observation.Timestamp.Add(time.Millisecond)
	logger.observe(observation)
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	dump, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile complete: %v", err)
	}
	text := string(dump)
	if !strings.Contains(text, fmt.Sprintf("(%d wire bytes,", len(payload))) {
		t.Fatalf("dump does not contain complete frame length:\n%s", text)
	}
	if !strings.Contains(text, body) {
		t.Fatal("dump does not contain the complete NOTIFY body")
	}
	if strings.Count(text, "========== end SIP #") != 1 {
		t.Fatalf("dump contains unexpected frame count:\n%s", text)
	}
}

func TestSIPDiagnosticLoggerSplitsCoalescedTCPMessages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sip-diagnostics.log")
	logger, err := newSIPDiagnosticLogger(SIPDiagnosticConfig{Mode: SIPDiagnosticModeFull, Path: path}, nil)
	if err != nil {
		t.Fatalf("newSIPDiagnosticLogger: %v", err)
	}
	first := "SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"
	second := "OPTIONS sip:user@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n"
	logger.observe(sipPacketObservation{
		Direction:   "INBOUND",
		Network:     "TCP",
		Source:      "192.0.2.20:6000",
		Destination: "192.0.2.10:51615",
		Payload:     []byte("\r\n" + first + second),
		Timestamp:   time.Unix(200, 0),
	})
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	dump, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	text := string(dump)
	if strings.Count(text, "========== end SIP #") != 2 {
		t.Fatalf("dump contains unexpected frame count:\n%s", text)
	}
	if !strings.Contains(text, "SIP #1") || !strings.Contains(text, "SIP #2") {
		t.Fatalf("dump sequence missing:\n%s", text)
	}
}

func TestSIPDiagnosticLoggerRedactsIdentitiesCredentialsAddressesAndBody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sip-diagnostics.log")
	logger, err := newSIPDiagnosticLogger(SIPDiagnosticConfig{Mode: SIPDiagnosticModeRedacted, Path: path}, nil)
	if err != nil {
		t.Fatalf("newSIPDiagnosticLogger: %v", err)
	}
	body := "private message body"
	payload := fmt.Sprintf("MESSAGE sip:+15551234567@ims.example SIP/2.0\r\n"+
		"From: <sip:+15557654321@ims.example>;tag=secret-tag\r\n"+
		"Authorization: Digest username=secret-user,response=secret-response\r\n"+
		"Call-ID: secret-call-id\r\n"+
		"CSeq: 42 MESSAGE\r\n"+
		"Content-Type: application/vnd.3gpp.sms\r\n"+
		"Content-Length: %d\r\n\r\n%s", len(body), body)
	logger.observe(sipPacketObservation{
		Direction:   "OUTBOUND",
		Network:     "UDP",
		Source:      "192.0.2.10:5060",
		Destination: "192.0.2.20:5060",
		Payload:     []byte(payload),
		Timestamp:   time.Unix(300, 0),
	})
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	dump, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	text := string(dump)
	for _, secret := range []string{
		"+15551234567", "+15557654321", "secret-tag", "secret-user", "secret-response",
		"secret-call-id", body, "192.0.2.10", "192.0.2.20",
	} {
		if strings.Contains(text, secret) {
			t.Fatalf("redacted diagnostic contains %q:\n%s", secret, text)
		}
	}
	for _, safe := range []string{"CSeq: 42 MESSAGE", "Content-Type: application/vnd.3gpp.sms", "[redacted:"} {
		if !strings.Contains(text, safe) {
			t.Fatalf("redacted diagnostic missing %q:\n%s", safe, text)
		}
	}
	if strings.Contains(text, "SMOKE") {
		t.Fatalf("diagnostic retained smoke marker:\n%s", text)
	}
}

func TestSIPDiagnosticLoggerRotatesBySizeAndBoundsBackups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sip-diagnostics.log")
	logger, err := newSIPDiagnosticLogger(SIPDiagnosticConfig{
		Mode: SIPDiagnosticModeFull, Path: path, MaxFileBytes: 240, MaxBackups: 2,
	}, nil)
	if err != nil {
		t.Fatalf("newSIPDiagnosticLogger: %v", err)
	}
	for sequence := 0; sequence < 5; sequence++ {
		payload := fmt.Sprintf("OPTIONS sip:user@example.test SIP/2.0\r\nCall-ID: %d\r\nContent-Length: 0\r\n\r\n", sequence)
		logger.observe(sipPacketObservation{
			Direction: "OUTBOUND", Network: "UDP", Source: "192.0.2.10:5060", Destination: "192.0.2.20:5060",
			Payload: []byte(payload), Timestamp: time.Unix(int64(400+sequence), 0),
		})
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for _, existing := range []string{path, path + ".1", path + ".2"} {
		if _, err := os.Stat(existing); err != nil {
			t.Fatalf("expected rotated file %q: %v", existing, err)
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Fatalf("unexpected backup beyond configured bound: %v", err)
	}
}

func TestSIPDiagnosticLoggerWriteFailureDisablesAndReportsOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sip-diagnostics.log")
	reported := make([]error, 0, 1)
	logger, err := newSIPDiagnosticLogger(
		SIPDiagnosticConfig{Mode: SIPDiagnosticModeFull, Path: path},
		func(err error) { reported = append(reported, err) },
	)
	if err != nil {
		t.Fatalf("newSIPDiagnosticLogger: %v", err)
	}
	if err := logger.file.Close(); err != nil {
		t.Fatalf("force underlying close: %v", err)
	}
	observation := sipPacketObservation{
		Direction: "OUTBOUND", Network: "UDP", Source: "192.0.2.10:5060", Destination: "192.0.2.20:5060",
		Payload: []byte("OPTIONS sip:user@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n"),
	}
	logger.observe(observation)
	logger.observe(observation)
	if logger.file != nil {
		t.Fatal("failed diagnostic logger remained enabled")
	}
	if len(reported) != 1 || reported[0] == nil {
		t.Fatalf("reported errors = %#v, want one", reported)
	}
}

func TestSIPNetworkTransportDiagnosticOpenFailureIsNonFatal(t *testing.T) {
	blockingPath := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blockingPath, []byte("block"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	clientEndpoint, _ := newSIPMemoryEndpointPair()
	transport, err := NewSIPNetworkTransport(SIPNetworkTransportConfig{
		UserAgent: "diagnostic-test", LocalHost: "2001:db8::10", LocalPort: 53520,
		RemoteAddr: "[2001:db8::20]:5060", InnerPacketEndpoint: clientEndpoint,
		Diagnostics: SIPDiagnosticConfig{Mode: SIPDiagnosticModeRedacted, Path: filepath.Join(blockingPath, "sip.log")},
	})
	if err != nil {
		t.Fatalf("NewSIPNetworkTransport should continue without diagnostics: %v", err)
	}
	if transport.sipDump != nil {
		t.Fatal("transport retained unavailable diagnostic logger")
	}
	if err := transport.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
