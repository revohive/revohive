package ikev2

import (
	"encoding/binary"
)

type EncryptedPayloadSA struct {
	Proposals []Proposal
}

func (p *EncryptedPayloadSA) Type() byte { return PayloadSA }

func (p *EncryptedPayloadSA) Encode() ([]byte, error) {
	var out []byte
	for i := range p.Proposals {
		next := byte(0)
		if i < len(p.Proposals)-1 {
			next = 2
		}
		body, err := p.Proposals[i].encodeWithNext(next)
		if err != nil {
			return nil, err
		}
		out = append(out, body...)
	}
	return out, nil
}

type Proposal struct {
	Number     byte
	ProtocolID byte
	SPI        []byte
	Transforms []Transform
}

func NewProposal(number, protocolID byte, spi []byte) Proposal {
	return Proposal{Number: number, ProtocolID: protocolID, SPI: clone(spi)}
}

func (p *Proposal) AddTransform(t Transform) {
	if p != nil {
		p.Transforms = append(p.Transforms, t)
	}
}

func (p *Proposal) AddTransformWithKeyLen(transformType uint8, transformID uint16, keyLen uint16) {
	if p != nil {
		p.Transforms = append(p.Transforms, Transform{
			Type:       transformType,
			ID:         transformID,
			Attributes: []TransformAttribute{{Type: AttrKeyLength, Value: keyLen}},
		})
	}
}

func (p Proposal) Encode() ([]byte, error) {
	return p.encodeWithNext(0)
}

func (p Proposal) encodeWithNext(next byte) ([]byte, error) {
	if len(p.SPI) > 255 || len(p.Transforms) > 255 {
		return nil, ErrInvalidTransform
	}
	var transforms []byte
	for i := range p.Transforms {
		tNext := byte(0)
		if i < len(p.Transforms)-1 {
			tNext = 3
		}
		body := p.Transforms[i].encodeWithNext(tNext)
		transforms = append(transforms, body...)
	}
	length := 8 + len(p.SPI) + len(transforms)
	out := make([]byte, 8, length)
	out[0] = next
	binary.BigEndian.PutUint16(out[2:4], uint16(length))
	out[4] = p.Number
	out[5] = p.ProtocolID
	out[6] = byte(len(p.SPI))
	out[7] = byte(len(p.Transforms))
	out = append(out, p.SPI...)
	out = append(out, transforms...)
	return out, nil
}

type Transform struct {
	Type       uint8
	ID         uint16
	Attributes []TransformAttribute
}

func (t Transform) Encode() []byte {
	return t.encodeWithNext(0)
}

func (t Transform) encodeWithNext(next byte) []byte {
	var attrs []byte
	for _, attr := range t.Attributes {
		attrs = append(attrs, attr.Encode()...)
	}
	length := 8 + len(attrs)
	out := make([]byte, 8, length)
	out[0] = next
	binary.BigEndian.PutUint16(out[2:4], uint16(length))
	out[4] = t.Type
	binary.BigEndian.PutUint16(out[6:8], t.ID)
	out = append(out, attrs...)
	return out
}

type TransformAttribute struct {
	Type  uint16
	Value uint16
	Data  []byte
}

func (a TransformAttribute) Encode() []byte {
	if len(a.Data) == 0 {
		out := make([]byte, 4)
		binary.BigEndian.PutUint16(out[0:2], 0x8000|a.Type)
		binary.BigEndian.PutUint16(out[2:4], a.Value)
		return out
	}
	out := make([]byte, 4+len(a.Data))
	binary.BigEndian.PutUint16(out[0:2], a.Type)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(a.Data)))
	copy(out[4:], a.Data)
	return out
}

func DecodePayloadSA(data []byte) (*EncryptedPayloadSA, error) {
	var proposals []Proposal
	for off := 0; off < len(data); {
		proposal, consumed, err := DecodeProposal(data[off:])
		if err != nil {
			return nil, err
		}
		proposals = append(proposals, proposal)
		off += consumed
	}
	return &EncryptedPayloadSA{Proposals: proposals}, nil
}

func DecodeProposal(data []byte) (Proposal, int, error) {
	if len(data) < 8 {
		return Proposal{}, 0, ErrPayloadTooShort
	}
	length := int(binary.BigEndian.Uint16(data[2:4]))
	if length < 8 || length > len(data) {
		return Proposal{}, 0, ErrPayloadLength
	}
	spiLen := int(data[6])
	if 8+spiLen > length {
		return Proposal{}, 0, ErrPayloadLength
	}
	p := Proposal{
		Number:     data[4],
		ProtocolID: data[5],
		SPI:        clone(data[8 : 8+spiLen]),
	}
	for off := 8 + spiLen; off < length; {
		t, consumed, err := DecodeTransform(data[off:length])
		if err != nil {
			return Proposal{}, 0, err
		}
		p.Transforms = append(p.Transforms, t)
		off += consumed
	}
	return p, length, nil
}

func DecodeTransform(data []byte) (Transform, int, error) {
	if len(data) < 8 {
		return Transform{}, 0, ErrPayloadTooShort
	}
	length := int(binary.BigEndian.Uint16(data[2:4]))
	if length < 8 || length > len(data) {
		return Transform{}, 0, ErrPayloadLength
	}
	t := Transform{Type: data[4], ID: binary.BigEndian.Uint16(data[6:8])}
	for off := 8; off < length; {
		if off+4 > length {
			return Transform{}, 0, ErrPayloadTooShort
		}
		attrType := binary.BigEndian.Uint16(data[off : off+2])
		attrLenOrValue := binary.BigEndian.Uint16(data[off+2 : off+4])
		if attrType&0x8000 != 0 {
			t.Attributes = append(t.Attributes, TransformAttribute{Type: attrType & 0x7fff, Value: attrLenOrValue})
			off += 4
			continue
		}
		attrLen := int(attrLenOrValue)
		if off+4+attrLen > length {
			return Transform{}, 0, ErrPayloadLength
		}
		t.Attributes = append(t.Attributes, TransformAttribute{Type: attrType, Data: clone(data[off+4 : off+4+attrLen])})
		off += 4 + attrLen
	}
	return t, length, nil
}
