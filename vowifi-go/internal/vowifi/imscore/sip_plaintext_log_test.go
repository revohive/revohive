package imscore

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSIPPlaintextLoggerReassemblesTCPMessage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sipdump.log")
	logger, err := newSIPPlaintextLogger(path)
	if err != nil {
		t.Fatalf("newSIPPlaintextLogger: %v", err)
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
	if !strings.Contains(text, fmt.Sprintf("(%d bytes,", len(payload))) {
		t.Fatalf("dump does not contain complete frame length:\n%s", text)
	}
	if !strings.Contains(text, body) {
		t.Fatal("dump does not contain the complete NOTIFY body")
	}
	if strings.Count(text, "========== end SIP #") != 1 {
		t.Fatalf("dump contains unexpected frame count:\n%s", text)
	}
}

func TestSIPPlaintextLoggerSplitsCoalescedTCPMessages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sipdump.log")
	logger, err := newSIPPlaintextLogger(path)
	if err != nil {
		t.Fatalf("newSIPPlaintextLogger: %v", err)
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
