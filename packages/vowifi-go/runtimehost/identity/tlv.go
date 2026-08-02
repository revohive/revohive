package identity

import (
	"strings"
)

func isRecordMissing(resp []byte) bool {
	if len(resp) < 2 {
		return false
	}
	sw1, sw2 := resp[len(resp)-2], resp[len(resp)-1]
	return sw1 == 0x6A && (sw2 == 0x82 || sw2 == 0x83)
}

func parseTransparentFileSizeFromFCP(fcp []byte) int {
	for _, v := range collectTLVValues(fcp, 0x80) {
		if n := bigEndianInt(v); n > 0 {
			return n
		}
	}
	return 0
}

func parseLinearFixedMetaFromFCP(fcp []byte) (recordLen int, records int) {
	fileSize := parseTransparentFileSizeFromFCP(fcp)
	for _, v := range collectTLVValues(fcp, 0x82) {
		switch {
		case len(v) >= 5:
			recordLen = int(v[2])<<8 | int(v[3])
			records = int(v[4])
		case len(v) >= 4:
			recordLen = int(v[2])<<8 | int(v[3])
		case len(v) >= 2:
			recordLen = int(v[len(v)-1])
		}
		if recordLen > 0 {
			break
		}
	}
	if records <= 0 && fileSize > 0 && recordLen > 0 {
		records = fileSize / recordLen
	}
	return recordLen, records
}

func collectTLVValues(data []byte, wantTags ...byte) [][]byte {
	want := make(map[byte]struct{}, len(wantTags))
	for _, tag := range wantTags {
		want[tag] = struct{}{}
	}
	var out [][]byte
	var walk func([]byte)
	walk = func(buf []byte) {
		for len(buf) >= 2 {
			tag, rest, ok := readTLVTag(buf)
			if !ok {
				return
			}
			length, rest, ok := readTLVLength(rest)
			if !ok || length > len(rest) {
				return
			}
			value := rest[:length]
			buf = rest[length:]
			if _, ok := want[tag[len(tag)-1]]; ok {
				out = append(out, append([]byte(nil), value...))
			}
			if tag[0]&0x20 != 0 || tag[0] == 0x62 {
				walk(value)
			}
		}
	}
	walk(data)
	return out
}

func readTLVTag(buf []byte) ([]byte, []byte, bool) {
	if len(buf) == 0 {
		return nil, nil, false
	}
	tag := []byte{buf[0]}
	buf = buf[1:]
	if tag[0]&0x1F == 0x1F {
		for len(buf) > 0 {
			b := buf[0]
			tag = append(tag, b)
			buf = buf[1:]
			if b&0x80 == 0 {
				break
			}
		}
	}
	return tag, buf, true
}

func readTLVLength(buf []byte) (int, []byte, bool) {
	if len(buf) == 0 {
		return 0, nil, false
	}
	first := buf[0]
	buf = buf[1:]
	if first&0x80 == 0 {
		return int(first), buf, true
	}
	count := int(first & 0x7F)
	if count == 0 || count > 4 || len(buf) < count {
		return 0, nil, false
	}
	length := 0
	for i := 0; i < count; i++ {
		length = length<<8 | int(buf[i])
	}
	return length, buf[count:], true
}

func decodeIdentityValues(data []byte) []string {
	values := collectTLVValues(data, 0x80)
	if len(values) == 0 {
		values = [][]byte{data}
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if s := normalizeIdentityString(value); s != "" {
			out = appendUniqueString(out, s)
		}
	}
	return out
}

func normalizeIdentityString(value []byte) string {
	start, end := 0, len(value)
	for start < end && (value[start] == 0x00 || value[start] == 0xff || value[start] <= 0x20) {
		start++
	}
	for end > start && (value[end-1] == 0x00 || value[end-1] == 0xff || value[end-1] <= 0x20) {
		end--
	}
	if start >= end {
		return ""
	}
	clean := make([]byte, 0, end-start)
	for _, b := range value[start:end] {
		if b >= 0x20 && b != 0x7f {
			clean = append(clean, b)
		}
	}
	return strings.TrimSpace(string(clean))
}

func appendUniqueString(list []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return list
	}
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

func bigEndianInt(v []byte) int {
	n := 0
	for _, b := range v {
		n = n<<8 | int(b)
	}
	return n
}
