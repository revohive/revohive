package ikev2

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"strings"
)

var (
	ErrUnsupportedPRF     = errors.New("unsupported prf")
	ErrUnsupportedDHGroup = errors.New("unsupported diffie-hellman group")
)

type PRF interface {
	Compute(key, data []byte) []byte
	KeyLen() int
}

type hmacPRF struct {
	name    string
	keyLen  int
	newHash func() hash.Hash
}

func (p hmacPRF) Compute(key, data []byte) []byte {
	mac := hmac.New(p.newHash, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func (p hmacPRF) KeyLen() int {
	return p.keyLen
}

func GetPRF(id uint16) (PRF, error) {
	switch id {
	case 2:
		return hmacPRF{name: "sha1", keyLen: 20, newHash: sha1.New}, nil
	case 5:
		return hmacPRF{name: "sha256", keyLen: 32, newHash: sha256.New}, nil
	case 6:
		return hmacPRF{name: "sha384", keyLen: 48, newHash: sha512.New384}, nil
	case 7:
		return hmacPRF{name: "sha512", keyLen: 64, newHash: sha512.New}, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedPRF, id)
	}
}

func ParsePRF(name string) (uint16, error) {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.TrimPrefix(normalized, "prf")
	normalized = strings.TrimPrefix(normalized, "-")
	normalized = strings.TrimPrefix(normalized, "_")
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, "-", "")
	switch normalized {
	case "sha1":
		return 2, nil
	case "sha256":
		return 5, nil
	case "sha384":
		return 6, nil
	case "sha512":
		return 7, nil
	default:
		return 0, fmt.Errorf("%w %q", ErrUnsupportedPRF, name)
	}
}

func PrfPlus(prf PRF, key, seed []byte, n int) ([]byte, error) {
	if prf == nil {
		return nil, ErrUnsupportedPRF
	}
	if n < 0 {
		return nil, errors.New("negative prf+ length")
	}
	var out []byte
	var previous []byte
	for counter := byte(1); len(out) < n; counter++ {
		if counter == 0 {
			return nil, errors.New("prf+ counter overflow")
		}
		buf := make([]byte, 0, len(previous)+len(seed)+1)
		buf = append(buf, previous...)
		buf = append(buf, seed...)
		buf = append(buf, counter)
		previous = prf.Compute(key, buf)
		out = append(out, previous...)
	}
	return CloneBytes(out[:n]), nil
}
