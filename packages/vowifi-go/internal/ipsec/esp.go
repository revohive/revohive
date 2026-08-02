package ipsec

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

func Encapsulate(sa *SecurityAssociation, payload []byte) ([]byte, error) {
	return EncapsulateWithNextHeader(sa, payload, NextHeaderIPv4)
}

func EncapsulateWithNextHeader(sa *SecurityAssociation, payload []byte, nextHeader byte) ([]byte, error) {
	if sa == nil {
		return nil, errors.New("nil security association")
	}
	seq, err := sa.NextSequenceNumber()
	if err != nil {
		return nil, err
	}
	return EncapsulateWithNextHeaderInto(nil, sa, seq, payload, nextHeader)
}

func EncapsulateInto(dst []byte, sa *SecurityAssociation, seq uint32, payload []byte) ([]byte, error) {
	return EncapsulateWithNextHeaderInto(dst, sa, seq, payload, NextHeaderIPv4)
}

func EncapsulateWithNextHeaderInto(dst []byte, sa *SecurityAssociation, seq uint32, payload []byte, nextHeader byte) ([]byte, error) {
	if sa == nil {
		return nil, errors.New("nil security association")
	}
	if sa.IsAEAD {
		return encapsulateAEADWithNextHeaderInto(dst, sa, seq, payload, nextHeader)
	}
	if isNullEncryption(sa.EncryptionAlg) {
		return encapsulateNullWithNextHeaderInto(dst, sa, seq, payload, nextHeader)
	}
	block, err := sa.cipher()
	if err != nil {
		return nil, err
	}
	blockSize := block.BlockSize()
	paddedLen := paddedPayloadLen(len(payload), blockSize)
	plain := make([]byte, paddedLen)
	copy(plain, payload)
	padLen := paddedLen - len(payload) - 2
	for i := 0; i < padLen; i++ {
		plain[len(payload)+i] = byte(i + 1)
	}
	plain[paddedLen-2] = byte(padLen)
	plain[paddedLen-1] = nextHeader

	iv := make([]byte, blockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	ciphertext := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, plain)

	out := dst
	out = append(out, make([]byte, 8)...)
	binary.BigEndian.PutUint32(out[len(out)-8:len(out)-4], sa.SPI)
	binary.BigEndian.PutUint32(out[len(out)-4:], seq)
	out = append(out, iv...)
	out = append(out, ciphertext...)
	out = append(out, integritySum(sa, out)...)
	return out, nil
}

func Decapsulate(sa *SecurityAssociation, packet []byte) ([]byte, error) {
	payload, _, err := DecapsulateWithNextHeader(sa, packet)
	return payload, err
}

func DecapsulateWithNextHeader(sa *SecurityAssociation, packet []byte) ([]byte, byte, error) {
	return DecapsulateWithNextHeaderInto(nil, sa, packet)
}

func DecapsulateWithNextHeaderInto(dst []byte, sa *SecurityAssociation, packet []byte) ([]byte, byte, error) {
	if sa == nil {
		return nil, 0, errors.New("nil security association")
	}
	if sa.IsAEAD {
		return decapsulateAEADWithNextHeaderInto(dst, sa, packet)
	}
	if isNullEncryption(sa.EncryptionAlg) {
		return decapsulateNullWithNextHeaderInto(dst, sa, packet)
	}
	block, err := sa.cipher()
	if err != nil {
		return nil, 0, err
	}
	icvLen := sa.effectiveICVLength()
	minLen := 8 + block.BlockSize() + icvLen + block.BlockSize()
	if len(packet) < minLen {
		return nil, 0, ErrPacketTooShort
	}
	if binary.BigEndian.Uint32(packet[0:4]) != sa.SPI {
		return nil, 0, fmt.Errorf("ESP SPI mismatch")
	}
	if icvLen > 0 {
		body, got := packet[:len(packet)-icvLen], packet[len(packet)-icvLen:]
		want := integritySum(sa, body)
		if !hmac.Equal(got, want) {
			return nil, 0, ErrIntegrity
		}
	}
	// RFC 4303 §3.4.3: replay is checked only after authentication.
	if err := checkReplay(sa, packet); err != nil {
		return nil, 0, err
	}
	encrypted := packet[8 : len(packet)-icvLen]
	iv := encrypted[:block.BlockSize()]
	ciphertext := encrypted[block.BlockSize():]
	if len(ciphertext) == 0 || len(ciphertext)%block.BlockSize() != 0 {
		return nil, 0, ErrPacketTooShort
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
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

func encapsulateNullWithNextHeaderInto(dst []byte, sa *SecurityAssociation, seq uint32, payload []byte, nextHeader byte) ([]byte, error) {
	paddedLen := paddedPayloadLen(len(payload), 4)
	plain := make([]byte, paddedLen)
	copy(plain, payload)
	padLen := paddedLen - len(payload) - 2
	for i := 0; i < padLen; i++ {
		plain[len(payload)+i] = byte(i + 1)
	}
	plain[paddedLen-2] = byte(padLen)
	plain[paddedLen-1] = nextHeader

	out := dst
	out = append(out, make([]byte, 8)...)
	binary.BigEndian.PutUint32(out[len(out)-8:len(out)-4], sa.SPI)
	binary.BigEndian.PutUint32(out[len(out)-4:], seq)
	out = append(out, plain...)
	out = append(out, integritySum(sa, out)...)
	return out, nil
}

func decapsulateNullWithNextHeaderInto(dst []byte, sa *SecurityAssociation, packet []byte) ([]byte, byte, error) {
	icvLen := sa.effectiveICVLength()
	if len(packet) < 8+2+icvLen {
		return nil, 0, ErrPacketTooShort
	}
	if binary.BigEndian.Uint32(packet[0:4]) != sa.SPI {
		return nil, 0, fmt.Errorf("ESP SPI mismatch")
	}
	if icvLen > 0 {
		body, got := packet[:len(packet)-icvLen], packet[len(packet)-icvLen:]
		want := integritySum(sa, body)
		if !hmac.Equal(got, want) {
			return nil, 0, ErrIntegrity
		}
	}
	if err := checkReplay(sa, packet); err != nil {
		return nil, 0, err
	}
	plain := packet[8 : len(packet)-icvLen]
	if len(plain) < 2 {
		return nil, 0, ErrInvalidPadding
	}
	padLen := int(plain[len(plain)-2])
	nextHeader := plain[len(plain)-1]
	payloadLen := len(plain) - padLen - 2
	if payloadLen < 0 {
		return nil, 0, ErrInvalidPadding
	}
	dst = append(dst, plain[:payloadLen]...)
	return dst, nextHeader, nil
}

func EncapsulationLayout(payloadLen, blockSize, icvLen int) (headerLen, ivLen, paddedLen, totalLen int) {
	paddedLen = paddedPayloadLen(payloadLen, blockSize)
	headerLen = 8
	ivLen = blockSize
	totalLen = headerLen + ivLen + paddedLen + icvLen
	return
}

func encapsulationLayout(payloadLen, blockSize, icvLen int) (int, int, int, int) {
	return EncapsulationLayout(payloadLen, blockSize, icvLen)
}

func paddedPayloadLen(payloadLen, blockSize int) int {
	n := payloadLen + 2
	if rem := n % blockSize; rem != 0 {
		n += blockSize - rem
	}
	return n
}
