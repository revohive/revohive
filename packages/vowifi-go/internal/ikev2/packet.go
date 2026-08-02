package ikev2

import (
	"encoding/binary"
	"errors"
)

type IKEHeader struct {
	SPIi         uint64
	SPIr         uint64
	NextPayload  byte
	Version      byte
	ExchangeType byte
	Flags        byte
	MessageID    uint32
	Length       uint32
}

type IKESAKeys struct {
	SKD  []byte
	SKAi []byte
	SKAr []byte
	SKEi []byte
	SKEr []byte
	SKPi []byte
	SKPr []byte
}

func (h *IKEHeader) Encode() []byte {
	if h == nil {
		return nil
	}
	out := make([]byte, 28)
	binary.BigEndian.PutUint64(out[0:8], h.SPIi)
	binary.BigEndian.PutUint64(out[8:16], h.SPIr)
	out[16] = h.NextPayload
	out[17] = h.Version
	out[18] = h.ExchangeType
	out[19] = h.Flags
	binary.BigEndian.PutUint32(out[20:24], h.MessageID)
	binary.BigEndian.PutUint32(out[24:28], h.Length)
	return out
}

func DecodeHeader(data []byte) (*IKEHeader, error) {
	if len(data) < 28 {
		return nil, ErrPacketTooShort
	}
	return &IKEHeader{
		SPIi:         binary.BigEndian.Uint64(data[0:8]),
		SPIr:         binary.BigEndian.Uint64(data[8:16]),
		NextPayload:  data[16],
		Version:      data[17],
		ExchangeType: data[18],
		Flags:        data[19],
		MessageID:    binary.BigEndian.Uint32(data[20:24]),
		Length:       binary.BigEndian.Uint32(data[24:28]),
	}, nil
}

type Payload interface {
	Type() byte
	Encode() ([]byte, error)
}

type criticalPayload interface {
	Critical() bool
}

type IKEPacket struct {
	Header   *IKEHeader
	Payloads []Payload
}

func (p *IKEPacket) Encode() ([]byte, error) {
	if p == nil {
		return nil, errors.New("nil IKE packet")
	}
	if p.Header == nil {
		p.Header = &IKEHeader{Version: VersionIKEv2}
	}
	payloadBytes := make([]byte, 0)
	for i, payload := range p.Payloads {
		if payload == nil {
			continue
		}
		next := PayloadNone
		if i < len(p.Payloads)-1 && p.Payloads[i+1] != nil {
			next = p.Payloads[i+1].Type()
		}
		body, err := payload.Encode()
		if err != nil {
			return nil, err
		}
		flags := byte(0)
		if cp, ok := payload.(criticalPayload); ok && cp.Critical() {
			flags = 0x80
		}
		payloadBytes = append(payloadBytes, next, flags, 0, 0)
		binary.BigEndian.PutUint16(payloadBytes[len(payloadBytes)-2:], uint16(len(body)+4))
		payloadBytes = append(payloadBytes, body...)
	}
	if len(p.Payloads) > 0 && p.Payloads[0] != nil {
		p.Header.NextPayload = p.Payloads[0].Type()
	} else {
		p.Header.NextPayload = PayloadNone
	}
	p.Header.Length = uint32(28 + len(payloadBytes))
	header := p.Header.Encode()
	return append(header, payloadBytes...), nil
}

func EncodePayloadChain(payloads []Payload) ([]byte, error) {
	payloadBytes := make([]byte, 0)
	for i, payload := range payloads {
		if payload == nil {
			continue
		}
		next := PayloadNone
		if i < len(payloads)-1 && payloads[i+1] != nil {
			next = payloads[i+1].Type()
		}
		body, err := payload.Encode()
		if err != nil {
			return nil, err
		}
		flags := byte(0)
		if cp, ok := payload.(criticalPayload); ok && cp.Critical() {
			flags = 0x80
		}
		payloadBytes = append(payloadBytes, next, flags, 0, 0)
		binary.BigEndian.PutUint16(payloadBytes[len(payloadBytes)-2:], uint16(len(body)+4))
		payloadBytes = append(payloadBytes, body...)
	}
	return payloadBytes, nil
}

func DecodePayloadChain(firstPayload byte, data []byte) ([]Payload, error) {
	var payloads []Payload
	next := firstPayload
	for off := 0; next != PayloadNone && off < len(data); {
		if off+4 > len(data) {
			return nil, ErrPayloadTooShort
		}
		payloadNext, flags := data[off], data[off+1]
		payloadLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		if payloadLen < 4 {
			return nil, ErrPayloadTooShort
		}
		if off+payloadLen > len(data) {
			return nil, ErrPayloadLength
		}
		payload, err := decodePayload(next, flags, data[off+4:off+payloadLen])
		if err != nil {
			return nil, err
		}
		payloads = append(payloads, payload)
		next = payloadNext
		off += payloadLen
	}
	return payloads, nil
}

func DecodePacket(data []byte) (*IKEPacket, error) {
	header, err := DecodeHeader(data)
	if err != nil {
		return nil, err
	}
	if int(header.Length) > len(data) {
		return nil, ErrPayloadLength
	}
	if header.Length == 0 {
		header.Length = uint32(len(data))
	}
	limit := int(header.Length)
	packet := &IKEPacket{Header: header}
	next := header.NextPayload
	for off := 28; next != PayloadNone && off < limit; {
		if off+4 > limit {
			return nil, ErrPayloadTooShort
		}
		payloadNext, flags := data[off], data[off+1]
		payloadLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		if payloadLen < 4 {
			return nil, ErrPayloadTooShort
		}
		if off+payloadLen > limit {
			return nil, ErrPayloadLength
		}
		body := data[off+4 : off+payloadLen]
		payload, err := decodePayload(next, flags, body)
		if err != nil {
			return nil, err
		}
		packet.Payloads = append(packet.Payloads, payload)
		next = payloadNext
		off += payloadLen
	}
	return packet, nil
}

type PayloadHeader struct {
	NextPayload byte
	Flags       byte
	Length      uint16
}

func (h PayloadHeader) Encode() []byte {
	out := make([]byte, 4)
	out[0] = h.NextPayload
	out[1] = h.Flags
	binary.BigEndian.PutUint16(out[2:4], h.Length)
	return out
}

func DecodePayloadHeader(data []byte) (PayloadHeader, error) {
	if len(data) < 4 {
		return PayloadHeader{}, ErrPayloadTooShort
	}
	return PayloadHeader{
		NextPayload: data[0],
		Flags:       data[1],
		Length:      binary.BigEndian.Uint16(data[2:4]),
	}, nil
}

type RawPayload struct {
	PayloadType byte
	Data        []byte
	CriticalBit bool
}

func (p *RawPayload) Type() byte { return p.PayloadType }

func (p *RawPayload) Critical() bool { return p.CriticalBit }

func (p *RawPayload) Encode() ([]byte, error) { return clone(p.Data), nil }

func decodePayload(payloadType, flags byte, body []byte) (Payload, error) {
	switch payloadType {
	case PayloadSA:
		return DecodePayloadSA(body)
	case PayloadKE:
		return DecodePayloadKE(body)
	case PayloadIDi, PayloadIDr:
		return DecodePayloadID(payloadType, body)
	case PayloadAUTH:
		return DecodePayloadAuth(body)
	case PayloadNonce:
		return DecodePayloadNonce(body)
	case PayloadNotify:
		return DecodePayloadNotify(body)
	case PayloadDelete:
		return DecodePayloadDelete(body)
	case PayloadCP:
		return DecodePayloadCP(body)
	case PayloadEAP:
		return DecodePayloadEAP(body)
	case PayloadTSi, PayloadTSr:
		return DecodePayloadTS(payloadType, body)
	default:
		return &RawPayload{PayloadType: payloadType, Data: clone(body), CriticalBit: flags&0x80 != 0}, nil
	}
}
