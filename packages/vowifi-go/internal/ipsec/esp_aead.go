package ipsec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
)

func encapsulateAEADWithNextHeaderInto(dst []byte, sa *SecurityAssociation, seq uint32, payload []byte, nextHeader byte) ([]byte, error) {
	aead, err := sa.aead()
	if err != nil {
		return nil, err
	}
	paddedLen := paddedPayloadLen(len(payload), 4)
	plain := make([]byte, paddedLen)
	copy(plain, payload)
	padLen := paddedLen - len(payload) - 2
	for i := 0; i < padLen; i++ {
		plain[len(payload)+i] = byte(i + 1)
	}
	plain[paddedLen-2] = byte(padLen)
	plain[paddedLen-1] = nextHeader

	salt, err := sa.aeadSalt()
	if err != nil {
		return nil, err
	}
	iv := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	nonce := make([]byte, 0, len(salt)+len(iv))
	nonce = append(nonce, salt...)
	nonce = append(nonce, iv...)

	out := dst
	out = append(out, make([]byte, 8)...)
	binary.BigEndian.PutUint32(out[len(out)-8:len(out)-4], sa.SPI)
	binary.BigEndian.PutUint32(out[len(out)-4:], seq)
	aad := out[len(out)-8:]
	out = append(out, iv...)
	out = aead.Seal(out, nonce, plain, aad)
	return out, nil
}

func decapsulateAEADWithNextHeaderInto(dst []byte, sa *SecurityAssociation, packet []byte) ([]byte, byte, error) {
	aead, err := sa.aead()
	if err != nil {
		return nil, 0, err
	}
	if len(packet) < 8+8+aead.Overhead() {
		return nil, 0, ErrPacketTooShort
	}
	if binary.BigEndian.Uint32(packet[0:4]) != sa.SPI {
		return nil, 0, fmt.Errorf("ESP SPI mismatch")
	}
	salt, err := sa.aeadSalt()
	if err != nil {
		return nil, 0, err
	}
	iv := packet[8:16]
	nonce := make([]byte, 0, len(salt)+len(iv))
	nonce = append(nonce, salt...)
	nonce = append(nonce, iv...)
	plain, err := aead.Open(nil, nonce, packet[16:], packet[:8])
	if err != nil {
		return nil, 0, ErrIntegrity
	}
	// RFC 4303 §3.4.3: replay is checked only after authentication.
	if err := checkReplay(sa, packet); err != nil {
		return nil, 0, err
	}
	if len(plain) < 2 {
		return nil, 0, ErrInvalidPadding
	}
	padLen := int(plain[len(plain)-2])
	nextHeader := plain[len(plain)-1]
	payloadLen := len(plain) - padLen - 2
	if payloadLen < 0 {
		return nil, 0, ErrInvalidPadding
	}
	// RFC 4303 §2.4 makes pad-byte value verification optional (a "SHOULD"), and
	// the datagram is already authenticated above, so — matching the binary
	// (ipsec.DecapsulateWithNextHeaderInto 0x12f00e0, which only checks that
	// padLen fits via the payloadLen < 0 guard above) — we do not require an
	// exact 1,2,3,… sequence. Enforcing it would drop authenticated inbound ESP
	// from a peer using a different padding convention.
	dst = append(dst, plain[:payloadLen]...)
	return dst, nextHeader, nil
}

func (sa *SecurityAssociation) aead() (cipher.AEAD, error) {
	key, _, err := sa.aeadKeyAndSalt()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrUnsupportedCipher
	}
	return cipher.NewGCMWithTagSize(block, 16)
}

func (sa *SecurityAssociation) aeadSalt() ([]byte, error) {
	_, salt, err := sa.aeadKeyAndSalt()
	return salt, err
}
