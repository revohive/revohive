package ikev2

import (
	"encoding/binary"
	"net"
)

type EncryptedPayloadCP struct {
	ConfigType byte
	Attributes []CPAttribute
}

func (p *EncryptedPayloadCP) Type() byte { return PayloadCP }

func (p *EncryptedPayloadCP) Encode() ([]byte, error) {
	out := []byte{p.ConfigType, 0, 0, 0}
	for _, attr := range p.Attributes {
		out = append(out, attr.Encode()...)
	}
	return out, nil
}

type CPAttribute struct {
	Type  uint16
	Value []byte
}

func (a CPAttribute) Encode() []byte {
	out := make([]byte, 4+len(a.Value))
	binary.BigEndian.PutUint16(out[0:2], a.Type)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(a.Value)))
	copy(out[4:], a.Value)
	return out
}

func DecodePayloadCP(data []byte) (*EncryptedPayloadCP, error) {
	if len(data) < 4 {
		return nil, ErrPayloadTooShort
	}
	cp := &EncryptedPayloadCP{ConfigType: data[0]}
	for off := 4; off < len(data); {
		attr, consumed, err := decodeCPAttribute(data[off:])
		if err != nil {
			return nil, err
		}
		cp.Attributes = append(cp.Attributes, attr)
		off += consumed
	}
	return cp, nil
}

func decodeCPAttribute(data []byte) (CPAttribute, int, error) {
	if len(data) < 4 {
		return CPAttribute{}, 0, ErrPayloadTooShort
	}
	length := int(binary.BigEndian.Uint16(data[2:4]))
	if 4+length > len(data) {
		return CPAttribute{}, 0, ErrPayloadLength
	}
	return CPAttribute{Type: binary.BigEndian.Uint16(data[0:2]), Value: clone(data[4 : 4+length])}, 4 + length, nil
}

type CPConfig struct {
	IPv4Addrs []net.IP
	IPv6Addrs []net.IP
	DNS       []net.IP
	Raw       []CPAttribute
}

func ParseCPConfig(cp *EncryptedPayloadCP) CPConfig {
	var cfg CPConfig
	if cp == nil {
		return cfg
	}
	cfg.Raw = append([]CPAttribute(nil), cp.Attributes...)
	for _, attr := range cp.Attributes {
		switch attr.Type {
		case CPAttrInternalIPv4Address:
			if len(attr.Value) >= 4 {
				cfg.IPv4Addrs = append(cfg.IPv4Addrs, net.IP(clone(attr.Value[:4])))
			}
		case CPAttrInternalIPv4DNS:
			if len(attr.Value) >= 4 {
				cfg.DNS = append(cfg.DNS, net.IP(clone(attr.Value[:4])))
			}
		case CPAttrInternalIPv6Address:
			if len(attr.Value) >= 16 {
				cfg.IPv6Addrs = append(cfg.IPv6Addrs, net.IP(clone(attr.Value[:16])))
			}
		case CPAttrInternalIPv6DNS:
			if len(attr.Value) >= 16 {
				cfg.DNS = append(cfg.DNS, net.IP(clone(attr.Value[:16])))
			}
		}
	}
	return cfg
}

func (c *CPConfig) HasIPv4() bool { return c != nil && len(c.IPv4Addrs) > 0 }

func (c *CPConfig) HasIPv6() bool { return c != nil && len(c.IPv6Addrs) > 0 }
