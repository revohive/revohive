package imscore

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxSIPPlaintextBuffer        = 4 << 20
	defaultSIPDiagnosticMaxBytes = 10 << 20
	defaultSIPDiagnosticBackups  = 3
	maximumSIPDiagnosticBackups  = 100
	defaultSIPDiagnosticLogPath  = "logs/sip-diagnostics.log"
)

type SIPDiagnosticMode string

const (
	SIPDiagnosticModeOff      SIPDiagnosticMode = "off"
	SIPDiagnosticModeRedacted SIPDiagnosticMode = "redacted"
	SIPDiagnosticModeFull     SIPDiagnosticMode = "full"
)

type SIPDiagnosticConfig struct {
	Mode         SIPDiagnosticMode
	Path         string
	MaxFileBytes int64
	MaxBackups   int
}

func (c SIPDiagnosticConfig) normalizedMode() SIPDiagnosticMode {
	return SIPDiagnosticMode(strings.ToLower(strings.TrimSpace(string(c.Mode))))
}

func (c SIPDiagnosticConfig) enabled() bool {
	mode := c.normalizedMode()
	return mode != "" && mode != SIPDiagnosticModeOff
}

func (c SIPDiagnosticConfig) normalized() (SIPDiagnosticConfig, error) {
	c.Mode = c.normalizedMode()
	switch c.Mode {
	case "", SIPDiagnosticModeOff:
		c.Mode = SIPDiagnosticModeOff
	case SIPDiagnosticModeRedacted, SIPDiagnosticModeFull:
	default:
		return SIPDiagnosticConfig{}, fmt.Errorf("unsupported IMS SIP diagnostic mode %q", c.Mode)
	}
	c.Path = strings.TrimSpace(c.Path)
	if c.Path == "" {
		c.Path = defaultSIPDiagnosticLogPath
	}
	if c.MaxFileBytes <= 0 {
		c.MaxFileBytes = defaultSIPDiagnosticMaxBytes
	}
	if c.MaxBackups <= 0 {
		c.MaxBackups = defaultSIPDiagnosticBackups
	}
	if c.MaxBackups > maximumSIPDiagnosticBackups {
		return SIPDiagnosticConfig{}, fmt.Errorf("IMS SIP diagnostic max_backups %d exceeds limit %d", c.MaxBackups, maximumSIPDiagnosticBackups)
	}
	return c, nil
}

type sipPacketObservation struct {
	Direction   string
	Network     string
	Source      string
	Destination string
	Payload     []byte
	Timestamp   time.Time
}

type sipDiagnosticLogger struct {
	mu            sync.Mutex
	file          *os.File
	path          string
	mode          SIPDiagnosticMode
	maxFileBytes  int64
	maxBackups    int
	fileBytes     int64
	redactionKey  [32]byte
	sequence      uint64
	streams       map[sipPlaintextStreamKey]*sipPlaintextStream
	onError       func(error)
	errorReported bool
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

func newSIPDiagnosticLogger(config SIPDiagnosticConfig, onError func(error)) (*sipDiagnosticLogger, error) {
	config, err := config.normalized()
	if err != nil {
		return nil, err
	}
	if config.Mode == SIPDiagnosticModeOff {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(config.Path), 0o700); err != nil {
		return nil, fmt.Errorf("create SIP diagnostic directory: %w", err)
	}
	file, err := os.OpenFile(config.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open SIP diagnostic file %q: %w", config.Path, err)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("secure SIP diagnostic file %q: %w", config.Path, err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("stat SIP diagnostic file %q: %w", config.Path, err)
	}
	logger := &sipDiagnosticLogger{
		file:         file,
		path:         config.Path,
		mode:         config.Mode,
		maxFileBytes: config.MaxFileBytes,
		maxBackups:   config.MaxBackups,
		fileBytes:    info.Size(),
		streams:      make(map[sipPlaintextStreamKey]*sipPlaintextStream),
		onError:      onError,
	}
	if config.Mode == SIPDiagnosticModeRedacted {
		if _, err := rand.Read(logger.redactionKey[:]); err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("initialize SIP diagnostic redaction key: %w", err)
		}
	}
	return logger, nil
}

func closeSIPDiagnosticLogger(logger *sipDiagnosticLogger) error {
	if logger == nil {
		return nil
	}
	return logger.Close()
}

func (l *sipDiagnosticLogger) Close() error {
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

func (l *sipDiagnosticLogger) disableLocked(err error) {
	if l == nil {
		return
	}
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	l.streams = nil
	if err != nil && !l.errorReported {
		l.errorReported = true
		if l.onError != nil {
			l.onError(err)
		}
	}
}

func (l *sipDiagnosticLogger) rotateLocked() error {
	if l == nil || l.file == nil {
		return nil
	}
	if err := l.file.Close(); err != nil {
		return fmt.Errorf("close SIP diagnostic file for rotation: %w", err)
	}
	l.file = nil
	lastBackup := fmt.Sprintf("%s.%d", l.path, l.maxBackups)
	if err := os.Remove(lastBackup); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove oldest SIP diagnostic backup %q: %w", lastBackup, err)
	}
	for index := l.maxBackups - 1; index >= 1; index-- {
		from := fmt.Sprintf("%s.%d", l.path, index)
		to := fmt.Sprintf("%s.%d", l.path, index+1)
		if err := os.Rename(from, to); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("rotate SIP diagnostic backup %q: %w", from, err)
		}
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("rotate SIP diagnostic file %q: %w", l.path, err)
	}
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open rotated SIP diagnostic file %q: %w", l.path, err)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return fmt.Errorf("secure rotated SIP diagnostic file %q: %w", l.path, err)
	}
	l.file = file
	l.fileBytes = 0
	return nil
}

func (l *sipDiagnosticLogger) writeLocked(payload string) {
	if l == nil || l.file == nil || payload == "" {
		return
	}
	if l.fileBytes > 0 && l.fileBytes+int64(len(payload)) > l.maxFileBytes {
		if err := l.rotateLocked(); err != nil {
			l.disableLocked(err)
			return
		}
	}
	written, err := io.WriteString(l.file, payload)
	l.fileBytes += int64(written)
	if err == nil && written != len(payload) {
		err = io.ErrShortWrite
	}
	if err != nil {
		l.disableLocked(fmt.Errorf("write SIP diagnostic file %q: %w", l.path, err))
	}
}

func (l *sipDiagnosticLogger) observe(observation sipPacketObservation) {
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

func (l *sipDiagnosticLogger) writeObservationLocked(
	observation sipPacketObservation,
	payload []byte,
	startLine string,
) {
	if l.file == nil {
		return
	}
	wireBytes := len(payload)
	if l.mode == SIPDiagnosticModeRedacted {
		observation.Source = l.redactionToken(observation.Source)
		observation.Destination = l.redactionToken(observation.Destination)
		payload = l.redactPayload(payload)
		if _, redactedStartLine, ok := sipPlaintextPayload(payload); ok {
			startLine = redactedStartLine
		} else {
			startLine = "[redacted SIP frame]"
		}
	}
	l.sequence++
	sequence := l.sequence
	var dump strings.Builder
	fmt.Fprintf(&dump,
		"\n========== SIP #%d %s %s %s -> %s (%d wire bytes, %s, mode=%s) ==========\n",
		sequence,
		observation.Direction,
		observation.Network,
		observation.Source,
		observation.Destination,
		wireBytes,
		observation.Timestamp.UTC().Format("2006-01-02T15:04:05.000Z"),
		l.mode,
	)
	dump.WriteString(renderSIPBytes(payload))
	dump.WriteByte('\n')
	fmt.Fprintf(&dump, "========== end SIP #%d: %s ==========\n\n", sequence, startLine)
	l.writeLocked(dump.String())
}

func (l *sipDiagnosticLogger) redactionToken(value string) string {
	mac := hmac.New(sha256.New, l.redactionKey[:])
	_, _ = mac.Write([]byte(value))
	sum := mac.Sum(nil)
	return fmt.Sprintf("[redacted:%x]", sum[:6])
}

func (l *sipDiagnosticLogger) redactPayload(payload []byte) []byte {
	headerEnd := bytes.Index(payload, []byte("\r\n\r\n"))
	separatorLength := 4
	if headerEnd < 0 {
		headerEnd = bytes.Index(payload, []byte("\n\n"))
		separatorLength = 2
	}
	if headerEnd < 0 {
		return []byte(fmt.Sprintf("[redacted SIP payload: %d bytes, %s]", len(payload), l.redactionToken(string(payload))))
	}
	header := strings.ReplaceAll(string(payload[:headerEnd]), "\r\n", "\n")
	lines := strings.Split(header, "\n")
	if len(lines) == 0 {
		return nil
	}
	if fields := strings.Fields(lines[0]); len(fields) >= 3 && !strings.HasPrefix(lines[0], "SIP/2.0 ") {
		lines[0] = fields[0] + " " + l.redactionToken(fields[1]) + " SIP/2.0"
	}
	for index := 1; index < len(lines); index++ {
		line := strings.TrimSuffix(lines[index], "\r")
		if strings.TrimSpace(line) == "" {
			lines[index] = ""
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			lines[index] = "\t" + l.redactionToken(strings.TrimSpace(line))
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			lines[index] = l.redactionToken(line)
			continue
		}
		if isSafeSIPDiagnosticHeader(name) {
			lines[index] = strings.TrimSpace(name) + ": " + strings.TrimSpace(value)
			continue
		}
		lines[index] = strings.TrimSpace(name) + ": " + l.redactionToken(strings.TrimSpace(value))
	}
	body := payload[headerEnd+separatorLength:]
	redacted := strings.Join(lines, "\r\n") + "\r\n\r\n"
	if len(body) > 0 {
		redacted += fmt.Sprintf("[redacted body: %d bytes, %s]", len(body), l.redactionToken(string(body)))
	}
	return []byte(redacted)
}

func isSafeSIPDiagnosticHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "allow", "content-length", "content-type", "cseq", "event", "expires",
		"max-forwards", "min-expires", "proxy-require", "require", "retry-after",
		"subscription-state", "supported":
		return true
	default:
		return false
	}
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
