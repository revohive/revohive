package eapaka

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
)

func BuildSignedEAPResponse(eapType, identifier, subtype byte, attrs, kAut []byte) ([]byte, error) {
	p := &EAPPacket{
		Code:       CodeResponse,
		Identifier: identifier,
		Type:       eapType,
		Subtype:    subtype,
		Data:       clone(attrs),
	}
	encoded := p.Encode()
	mac, err := CalculateATMAC(encoded, eapType, kAut)
	if err != nil {
		return nil, err
	}
	off, ok := FindAttributeOffset(attrs, AttrMAC)
	if !ok {
		return nil, ErrATMACMissing
	}
	macStart := 8 + off + 4
	if macStart+16 > len(encoded) {
		return nil, ErrATMACShort
	}
	copy(encoded[macStart:macStart+16], mac)
	return encoded, nil
}

func CalculateATMAC(encoded []byte, eapType byte, kAut []byte) ([]byte, error) {
	off, ok := findATMACOffsetInPacket(encoded)
	if !ok {
		return nil, ErrATMACMissing
	}
	if off+16 > len(encoded) {
		return nil, ErrATMACShort
	}
	msg := clone(encoded)
	for i := 0; i < 16; i++ {
		msg[off+i] = 0
	}
	var sum []byte
	switch eapType {
	case TypeAKA:
		mac := hmac.New(sha1.New, kAut)
		_, _ = mac.Write(msg)
		sum = mac.Sum(nil)
	case TypeAKAPrime:
		mac := hmac.New(sha256.New, kAut)
		_, _ = mac.Write(msg)
		sum = mac.Sum(nil)
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedEAPType, eapType)
	}
	return clone(sum[:16]), nil
}

func VerifyATMAC(encoded []byte, eapType byte, kAut []byte) error {
	off, ok := findATMACOffsetInPacket(encoded)
	if !ok {
		return ErrATMACMissing
	}
	if off+16 > len(encoded) {
		return ErrATMACShort
	}
	want := encoded[off : off+16]
	got, err := CalculateATMAC(encoded, eapType, kAut)
	if err != nil {
		return err
	}
	if !hmac.Equal(want, got) {
		return errors.New("EAP-AKA AT_MAC validation failed")
	}
	return nil
}

func BuildSyncFailureResponse(eapType, identifier byte, auts []byte, extraAttrs ...Attribute) []byte {
	attrs := []Attribute{ATAUTS(auts)}
	attrs = append(attrs, extraAttrs...)
	return (&EAPPacket{
		Code:       CodeResponse,
		Identifier: identifier,
		Type:       eapType,
		Subtype:    SubtypeAKASynchronizationFailure,
		Data:       AppendAttributes(attrs...),
	}).Encode()
}
