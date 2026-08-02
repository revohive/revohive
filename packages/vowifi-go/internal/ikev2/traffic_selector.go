package ikev2

import (
	"encoding/binary"
	"net"
)

type EncryptedPayloadTS struct {
	PayloadType byte
	Selectors   []TrafficSelector
}

func (p *EncryptedPayloadTS) Type() byte {
	if p.PayloadType == 0 {
		return PayloadTSi
	}
	return p.PayloadType
}

func (p *EncryptedPayloadTS) Encode() ([]byte, error) {
	if len(p.Selectors) > 255 {
		return nil, ErrPayloadLength
	}
	out := []byte{byte(len(p.Selectors)), 0, 0, 0}
	for _, ts := range p.Selectors {
		out = append(out, ts.Encode()...)
	}
	return out, nil
}

type TrafficSelector struct {
	Type      byte
	Protocol  byte
	StartPort uint16
	EndPort   uint16
	StartAddr net.IP
	EndAddr   net.IP
}

func NewTrafficSelectorIPV4(start, end net.IP, startPort, endPort uint16, proto byte) TrafficSelector {
	return TrafficSelector{Type: TSIPv4AddrRange, Protocol: proto, StartPort: startPort, EndPort: endPort, StartAddr: cloneIP4(start), EndAddr: cloneIP4(end)}
}

func NewTrafficSelectorIPV6(start, end net.IP, startPort, endPort uint16, proto byte) TrafficSelector {
	return TrafficSelector{Type: TSIPv6AddrRange, Protocol: proto, StartPort: startPort, EndPort: endPort, StartAddr: cloneIP16(start), EndAddr: cloneIP16(end)}
}

func (ts TrafficSelector) Encode() []byte {
	addrLen := 4
	start, end := ts.StartAddr.To4(), ts.EndAddr.To4()
	if ts.Type == TSIPv6AddrRange {
		addrLen = 16
		start, end = ts.StartAddr.To16(), ts.EndAddr.To16()
	}
	out := make([]byte, 8+2*addrLen)
	out[0] = ts.Type
	out[1] = ts.Protocol
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint16(out[4:6], ts.StartPort)
	binary.BigEndian.PutUint16(out[6:8], ts.EndPort)
	copy(out[8:8+addrLen], start)
	copy(out[8+addrLen:], end)
	return out
}

func DecodePayloadTS(payloadType byte, data []byte) (*EncryptedPayloadTS, error) {
	if len(data) < 4 {
		return nil, ErrPayloadTooShort
	}
	count := int(data[0])
	out := &EncryptedPayloadTS{PayloadType: payloadType}
	for off := 4; off < len(data) && len(out.Selectors) < count; {
		if off+8 > len(data) {
			return nil, ErrPayloadTooShort
		}
		length := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		if length < 8 || off+length > len(data) {
			return nil, ErrPayloadLength
		}
		ts := TrafficSelector{
			Type:      data[off],
			Protocol:  data[off+1],
			StartPort: binary.BigEndian.Uint16(data[off+4 : off+6]),
			EndPort:   binary.BigEndian.Uint16(data[off+6 : off+8]),
		}
		addrLen := (length - 8) / 2
		if addrLen > 0 && 8+2*addrLen <= length {
			ts.StartAddr = net.IP(clone(data[off+8 : off+8+addrLen]))
			ts.EndAddr = net.IP(clone(data[off+8+addrLen : off+8+2*addrLen]))
		}
		out.Selectors = append(out.Selectors, ts)
		off += length
	}
	return out, nil
}
