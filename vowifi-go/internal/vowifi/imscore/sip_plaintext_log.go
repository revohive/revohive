package imscore

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxSIPPlaintextBuffer = 4 << 20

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
	streams  map[sipPlaintextStreamKey]*sipPlaintextStream
}

type sipPlaintextStreamKey struct {
	direction   string
	network     string
	source      string
	destination string
}

type sipPlaintextStream struct {
	payload   []byte
	timestamp time.Time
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
	return &sipPlaintextLogger{
		file:    file,
		streams: make(map[sipPlaintextStreamKey]*sipPlaintextStream),
	}, nil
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
	l.streams = nil
	return err
}

func (l *sipPlaintextLogger) observe(observation sipPacketObservation) {
	if l == nil {
		return
	}
	observation = normalizeSIPPacketObservation(observation)
	if observation.Network != "TCP" {
		payload, startLine, ok := sipPlaintextPayload(observation.Payload)
		if !ok {
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.writeObservationLocked(observation, payload, startLine)
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return
	}
	key := sipPlaintextStreamKey{
		direction:   observation.Direction,
		network:     observation.Network,
		source:      observation.Source,
		destination: observation.Destination,
	}
	stream := l.streams[key]
	if stream == nil {
		stream = &sipPlaintextStream{timestamp: observation.Timestamp}
		l.streams[key] = stream
	}
	stream.payload = append(stream.payload, observation.Payload...)
	if len(stream.payload) > maxSIPPlaintextBuffer {
		delete(l.streams, key)
		return
	}
	for len(stream.payload) > 0 {
		payload, startLine, consumed, state := nextSIPPlaintextFrame(stream.payload)
		switch state {
		case sipPlaintextFrameComplete:
			frameObservation := observation
			frameObservation.Timestamp = stream.timestamp
			l.writeObservationLocked(frameObservation, payload, startLine)
			stream.payload = stream.payload[consumed:]
			stream.timestamp = observation.Timestamp
		case sipPlaintextFrameIncomplete:
			stream.payload = stream.payload[consumed:]
			if len(stream.payload) == 0 {
				delete(l.streams, key)
			}
			return
		default:
			delete(l.streams, key)
			return
		}
	}
	delete(l.streams, key)
}

func normalizeSIPPacketObservation(observation sipPacketObservation) sipPacketObservation {
	if observation.Timestamp.IsZero() {
		observation.Timestamp = time.Now().UTC()
	}
	observation.Network = strings.ToUpper(strings.TrimSpace(observation.Network))
	if observation.Network == "" {
		observation.Network = "UDP"
	}
	observation.Direction = strings.ToUpper(strings.TrimSpace(observation.Direction))
	if observation.Direction == "" {
		observation.Direction = "UNKNOWN"
	}
	return observation
}

func (l *sipPlaintextLogger) writeObservationLocked(
	observation sipPacketObservation,
	payload []byte,
	startLine string,
) {
	if l.file == nil {
		return
	}
	l.sequence++
	sequence := l.sequence
	var dump strings.Builder
	fmt.Fprintf(&dump,
		"\n========== SIP #%d %s %s SMOKE %s -> %s (%d bytes, %s) ==========\n",
		sequence,
		observation.Direction,
		observation.Network,
		observation.Source,
		observation.Destination,
		len(payload),
		observation.Timestamp.UTC().Format("2006-01-02T15:04:05.000Z"),
	)
	dump.WriteString(renderSIPBytes(payload))
	dump.WriteByte('\n')
	fmt.Fprintf(&dump, "========== end SIP #%d: %s ==========\n\n", sequence, startLine)
	_, _ = l.file.WriteString(dump.String())
}

type sipPlaintextFrameState uint8

const (
	sipPlaintextFrameIncomplete sipPlaintextFrameState = iota
	sipPlaintextFrameComplete
	sipPlaintextFrameInvalid
)

func nextSIPPlaintextFrame(raw []byte) ([]byte, string, int, sipPlaintextFrameState) {
	offset := 0
	for offset < len(raw) && (raw[offset] == '\r' || raw[offset] == '\n') {
		offset++
	}
	if offset == len(raw) {
		return nil, "", offset, sipPlaintextFrameIncomplete
	}
	payload := raw[offset:]
	lineEnd := bytes.IndexByte(payload, '\n')
	if lineEnd < 0 {
		return nil, "", offset, sipPlaintextFrameIncomplete
	}
	startLine := strings.TrimSpace(string(payload[:lineEnd]))
	if !isSIPStartLine(startLine) {
		return nil, "", 0, sipPlaintextFrameInvalid
	}

	headerEnd := bytes.Index(payload, []byte("\r\n\r\n"))
	separatorLength := 4
	if headerEnd < 0 {
		headerEnd = bytes.Index(payload, []byte("\n\n"))
		separatorLength = 2
	}
	if headerEnd < 0 {
		return nil, "", offset, sipPlaintextFrameIncomplete
	}
	contentLength, ok := sipPlaintextContentLength(payload[:headerEnd])
	if !ok {
		return nil, "", 0, sipPlaintextFrameInvalid
	}
	frameLength := headerEnd + separatorLength + contentLength
	if frameLength > maxSIPPlaintextBuffer {
		return nil, "", 0, sipPlaintextFrameInvalid
	}
	if len(payload) < frameLength {
		return nil, "", offset, sipPlaintextFrameIncomplete
	}
	return payload[:frameLength], startLine, offset + frameLength, sipPlaintextFrameComplete
}

func sipPlaintextContentLength(header []byte) (int, bool) {
	for _, line := range bytes.Split(header, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		separator := bytes.IndexByte(line, ':')
		if separator < 0 {
			continue
		}
		name := strings.TrimSpace(string(line[:separator]))
		if !strings.EqualFold(name, "Content-Length") && !strings.EqualFold(name, "l") {
			continue
		}
		value := strings.TrimSpace(string(line[separator+1:]))
		contentLength, err := strconv.Atoi(value)
		if err != nil || contentLength < 0 {
			return 0, false
		}
		return contentLength, true
	}
	return 0, true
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
