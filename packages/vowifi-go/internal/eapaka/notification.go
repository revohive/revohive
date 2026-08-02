package eapaka

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

func NotificationCodeToString(code uint16) string {
	switch code {
	case 0:
		return "success"
	case 16384:
		return "general failure after authentication"
	case 32768:
		return "success after authentication"
	default:
		return fmt.Sprintf("notification %d", code)
	}
}

func IsFailureNotificationCode(code uint16) bool {
	return code < 32768
}

func findATMACOffsetInPacket(encoded []byte) (int, bool) {
	p, err := Parse(encoded)
	if err != nil || (p.Type != TypeAKA && p.Type != TypeAKAPrime) {
		return 0, false
	}
	off, ok := FindAttributeOffset(p.Data, AttrMAC)
	if !ok {
		return 0, false
	}
	return 8 + off + 4, true
}

func hmacSHA256PRF(key, seed []byte, n int) []byte {
	out := make([]byte, 0, n)
	var previous []byte
	for counter := byte(1); len(out) < n; counter++ {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(previous)
		_, _ = mac.Write(seed)
		_, _ = mac.Write([]byte{counter})
		previous = mac.Sum(nil)
		out = append(out, previous...)
	}
	return out[:n]
}

func clone(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
