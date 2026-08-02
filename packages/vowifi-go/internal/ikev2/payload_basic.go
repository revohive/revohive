package ikev2

import (
	"encoding/binary"
)

type EncryptedPayloadKE struct {
	Group uint16
	Data  []byte
}

func (p *EncryptedPayloadKE) Type() byte { return PayloadKE }

func (p *EncryptedPayloadKE) Encode() ([]byte, error) {
	out := make([]byte, 4+len(p.Data))
	binary.BigEndian.PutUint16(out[0:2], p.Group)
	copy(out[4:], p.Data)
	return out, nil
}

func DecodePayloadKE(data []byte) (*EncryptedPayloadKE, error) {
	if len(data) < 4 {
		return nil, ErrPayloadTooShort
	}
	return &EncryptedPayloadKE{Group: binary.BigEndian.Uint16(data[0:2]), Data: clone(data[4:])}, nil
}

type EncryptedPayloadNonce struct {
	Data []byte
}

func (p *EncryptedPayloadNonce) Type() byte { return PayloadNonce }

func (p *EncryptedPayloadNonce) Encode() ([]byte, error) { return clone(p.Data), nil }

func DecodePayloadNonce(data []byte) (*EncryptedPayloadNonce, error) {
	return &EncryptedPayloadNonce{Data: clone(data)}, nil
}

type EncryptedPayloadNotify struct {
	ProtocolID byte
	SPISize    byte
	NotifyType uint16
	SPI        []byte
	Data       []byte
}

func (p *EncryptedPayloadNotify) Type() byte { return PayloadNotify }

func (p *EncryptedPayloadNotify) Encode() ([]byte, error) {
	if len(p.SPI) > 255 {
		return nil, ErrPayloadLength
	}
	out := make([]byte, 4, 4+len(p.SPI)+len(p.Data))
	out[0] = p.ProtocolID
	out[1] = byte(len(p.SPI))
	if p.SPISize != 0 {
		out[1] = p.SPISize
	}
	binary.BigEndian.PutUint16(out[2:4], p.NotifyType)
	out = append(out, p.SPI...)
	out = append(out, p.Data...)
	return out, nil
}

func DecodePayloadNotify(data []byte) (*EncryptedPayloadNotify, error) {
	if len(data) < 4 {
		return nil, ErrPayloadTooShort
	}
	spiLen := int(data[1])
	if 4+spiLen > len(data) {
		return nil, ErrPayloadLength
	}
	return &EncryptedPayloadNotify{
		ProtocolID: data[0],
		SPISize:    data[1],
		NotifyType: binary.BigEndian.Uint16(data[2:4]),
		SPI:        clone(data[4 : 4+spiLen]),
		Data:       clone(data[4+spiLen:]),
	}, nil
}

type EncryptedPayloadEAP struct {
	Data []byte
}

func (p *EncryptedPayloadEAP) Type() byte { return PayloadEAP }

func (p *EncryptedPayloadEAP) Encode() ([]byte, error) { return clone(p.Data), nil }

func DecodePayloadEAP(data []byte) (*EncryptedPayloadEAP, error) {
	return &EncryptedPayloadEAP{Data: clone(data)}, nil
}

type EncryptedPayloadID struct {
	PayloadType byte
	IDType      byte
	Data        []byte
}

func (p *EncryptedPayloadID) Type() byte {
	if p.PayloadType == 0 {
		return PayloadIDi
	}
	return p.PayloadType
}

func (p *EncryptedPayloadID) Encode() ([]byte, error) {
	out := make([]byte, 4+len(p.Data))
	out[0] = p.IDType
	copy(out[4:], p.Data)
	return out, nil
}

func DecodePayloadID(payloadType byte, data []byte) (*EncryptedPayloadID, error) {
	if len(data) < 4 {
		return nil, ErrPayloadTooShort
	}
	return &EncryptedPayloadID{PayloadType: payloadType, IDType: data[0], Data: clone(data[4:])}, nil
}

type EncryptedPayloadAuth struct {
	Method byte
	Data   []byte
}

func (p *EncryptedPayloadAuth) Type() byte { return PayloadAUTH }

func (p *EncryptedPayloadAuth) Encode() ([]byte, error) {
	out := make([]byte, 4+len(p.Data))
	out[0] = p.Method
	copy(out[4:], p.Data)
	return out, nil
}

func DecodePayloadAuth(data []byte) (*EncryptedPayloadAuth, error) {
	if len(data) < 4 {
		return nil, ErrPayloadTooShort
	}
	return &EncryptedPayloadAuth{Method: data[0], Data: clone(data[4:])}, nil
}
