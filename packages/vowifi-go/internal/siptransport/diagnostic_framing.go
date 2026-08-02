package siptransport

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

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
