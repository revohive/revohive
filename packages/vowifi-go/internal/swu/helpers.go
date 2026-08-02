package swu

import (
	"crypto/rand"
	"encoding/binary"
)

func randomUint64() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		if x := binary.BigEndian.Uint64(b[:]); x != 0 {
			return x
		}
	}
	return 1
}

func randomUint32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		if x := binary.BigEndian.Uint32(b[:]); x != 0 {
			return x
		}
	}
	return 1
}

func clone(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
