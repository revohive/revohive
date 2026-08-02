package imscore

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type sipPacketObservation struct {
	Direction   string
	Network     string
	Source      string
	Destination string
	Payload     []byte
	Timestamp   time.Time
}

type sipPlaintextLogger struct {
	mu       sync.Mutex
	file     *os.File
	sequence uint64
}

func newSIPPlaintextLogger(path string) (*sipPlaintextLogger, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		path = filepath.Join("logs", "sipdump.log")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create SIP dump directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open SIP dump file %q: %w", path, err)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("secure SIP dump file %q: %w", path, err)
	}
	return &sipPlaintextLogger{file: file}, nil
}

func closeSIPPlaintextLogger(logger *sipPlaintextLogger) error {
	if logger == nil {
		return nil
	}
	return logger.Close()
}

func (l *sipPlaintextLogger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

func (l *sipPlaintextLogger) observe(observation sipPacketObservation) {
	if l == nil {
		return
	}
	payload, startLine, ok := sipPlaintextPayload(observation.Payload)
	if !ok {
		return
	}
	timestamp := observation.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}
	network := strings.ToUpper(strings.TrimSpace(observation.Network))
	if network == "" {
		network = "UDP"
	}
	direction := strings.ToUpper(strings.TrimSpace(observation.Direction))
	if direction == "" {
		direction = "UNKNOWN"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return
	}
	l.sequence++
	sequence := l.sequence
	var dump strings.Builder
	fmt.Fprintf(&dump,
		"\n========== SIP #%d %s %s SMOKE %s -> %s (%d bytes, %s) ==========\n",
		sequence,
		direction,
		network,
		observation.Source,
		observation.Destination,
		len(payload),
		timestamp.UTC().Format("2006-01-02T15:04:05.000Z"),
	)
	dump.WriteString(renderSIPBytes(payload))
	dump.WriteByte('\n')
	fmt.Fprintf(&dump, "========== end SIP #%d: %s ==========\n\n", sequence, startLine)
	_, _ = l.file.WriteString(dump.String())
}

func sipPlaintextPayload(raw []byte) ([]byte, string, bool) {
	payload := raw
	for len(payload) > 0 && (payload[0] == '\r' || payload[0] == '\n') {
		payload = payload[1:]
	}
	if len(payload) == 0 {
		return nil, "", false
	}
	lineEnd := len(payload)
	if i := bytes.IndexByte(payload, '\n'); i >= 0 {
		lineEnd = i
	}
	startLine := strings.TrimSpace(string(payload[:lineEnd]))
	if !isSIPStartLine(startLine) {
		return nil, "", false
	}
	return payload, startLine, true
}

func renderSIPBytes(payload []byte) string {
	var rendered strings.Builder
	for _, b := range payload {
		if b == '\t' || b == '\n' || b == '\r' || (b >= 32 && b <= 126) {
			rendered.WriteByte(b)
			continue
		}
		fmt.Fprintf(&rendered, "\\x%02x", b)
	}
	return rendered.String()
}

func isSIPStartLine(line string) bool {
	if strings.HasPrefix(line, "SIP/2.0 ") {
		return true
	}
	method, _, ok := strings.Cut(line, " ")
	if !ok || !strings.HasSuffix(line, " SIP/2.0") {
		return false
	}
	switch method {
	case "REGISTER", "SUBSCRIBE", "INVITE", "MESSAGE", "OPTIONS", "NOTIFY",
		"PUBLISH", "ACK", "BYE", "CANCEL", "UPDATE", "PRACK", "INFO", "REFER":
		return true
	default:
		return false
	}
}
