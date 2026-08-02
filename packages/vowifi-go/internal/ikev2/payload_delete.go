package ikev2

import (
	"encoding/binary"
	"fmt"
)

type EncryptedPayloadDelete struct {
	ProtocolID byte
	SPIs       [][]byte
}

func (p *EncryptedPayloadDelete) Type() byte { return PayloadDelete }

func (p *EncryptedPayloadDelete) Encode() ([]byte, error) {
	spiSize := 0
	if len(p.SPIs) > 0 {
		spiSize = len(p.SPIs[0])
	}
	if spiSize > 255 || len(p.SPIs) > 65535 {
		return nil, ErrPayloadLength
	}
	out := make([]byte, 4)
	out[0] = p.ProtocolID
	out[1] = byte(spiSize)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(p.SPIs)))
	for _, spi := range p.SPIs {
		if len(spi) != spiSize {
			return nil, fmt.Errorf("ikev2 delete SPI size mismatch")
		}
		out = append(out, spi...)
	}
	return out, nil
}

func DecodePayloadDelete(data []byte) (*EncryptedPayloadDelete, error) {
	if len(data) < 4 {
		return nil, ErrPayloadTooShort
	}
	spiSize := int(data[1])
	count := int(binary.BigEndian.Uint16(data[2:4]))
	if 4+spiSize*count > len(data) {
		return nil, ErrPayloadLength
	}
	p := &EncryptedPayloadDelete{ProtocolID: data[0]}
	for off := 4; len(p.SPIs) < count; off += spiSize {
		p.SPIs = append(p.SPIs, clone(data[off:off+spiSize]))
	}
	return p, nil
}
