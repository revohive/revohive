package eapaka

import (
	"encoding/binary"
	"errors"
)

const (
	CodeRequest  byte = 1
	CodeResponse byte = 2
	CodeSuccess  byte = 3
	CodeFailure  byte = 4

	TypeAKA      byte = 23
	TypeAKAPrime byte = 50

	SubtypeAKAChallenge              byte = 1
	SubtypeAKAAuthenticationReject   byte = 2
	SubtypeAKASynchronizationFailure byte = 4
	SubtypeAKAIdentity               byte = 5
	SubtypeAKANotification           byte = 12
	SubtypeAKAReauth                 byte = 13
	SubtypeAKAClientError            byte = 14

	AttrRAND            byte = 1
	AttrAUTN            byte = 2
	AttrRES             byte = 3
	AttrAUTS            byte = 4
	AttrPadding         byte = 6
	AttrNonceMT         byte = 7
	AttrPermanentIDReq  byte = 10
	AttrMAC             byte = 11
	AttrNotification    byte = 12
	AttrAnyIDReq        byte = 13
	AttrIdentity        byte = 14
	AttrVersionList     byte = 15
	AttrSelectedVersion byte = 16
	AttrFullAuthIDReq   byte = 17
	AttrCounter         byte = 19
	AttrCounterTooSmall byte = 20
	AttrNonceS          byte = 21
	AttrClientErrorCode byte = 22
	AttrKDFInput        byte = 23
	AttrKDF             byte = 24
	AttrCheckcode       byte = 134
	AttrResultInd       byte = 135
	AttrBidding         byte = 136
)

var (
	ErrPacketTooShort       = errors.New("EAP packet too short")
	ErrPacketLengthMismatch = errors.New("EAP length exceeds data")
	ErrAttributeLengthZero  = errors.New("attribute length zero")
	ErrAttributeLength      = errors.New("attribute length exceeds data")
	ErrATMACMissing         = errors.New("EAP-AKA AT_MAC missing")
	ErrATMACShort           = errors.New("EAP-AKA AT_MAC too short")
	ErrUnsupportedEAPType   = errors.New("unsupported EAP-AKA type")
)

type EAPPacket struct {
	Code       byte
	Identifier byte
	Type       byte
	Subtype    byte
	Data       []byte
}

type Attribute struct {
	Type   byte
	Length byte
	Value  []byte
}

type Keys struct {
	MK    []byte
	KEncr []byte
	KAut  []byte
	KRe   []byte
	MSK   []byte
	EMSK  []byte
}

type FastReauthContext struct {
	Enabled      bool
	ReauthID     string
	MK           []byte
	KEncr        []byte
	KAut         []byte
	KRe          []byte
	NonceS       []byte
	Counter      uint16
	CounterSmall bool
}

func Parse(data []byte) (*EAPPacket, error) {
	if len(data) < 4 {
		return nil, ErrPacketTooShort
	}
	length := int(binary.BigEndian.Uint16(data[2:4]))
	if len(data) < length {
		return nil, ErrPacketLengthMismatch
	}
	p := &EAPPacket{
		Code:       data[0],
		Identifier: data[1],
	}
	if (p.Code == CodeRequest || p.Code == CodeResponse) && length > 4 {
		p.Type = data[4]
		if p.Type == TypeAKA || p.Type == TypeAKAPrime {
			if length > 5 {
				p.Subtype = data[5]
				if length > 8 {
					p.Data = data[8:length]
				}
			}
		} else {
			p.Data = data[5:length]
		}
	}
	return p, nil
}

func (p *EAPPacket) Encode() []byte {
	if p == nil {
		return nil
	}
	length := 4
	if p.Code == CodeRequest || p.Code == CodeResponse {
		if p.Type == TypeAKA || p.Type == TypeAKAPrime {
			length = 8 + len(p.Data)
		} else {
			length = 5 + len(p.Data)
		}
	}
	out := make([]byte, length)
	out[0] = p.Code
	out[1] = p.Identifier
	binary.BigEndian.PutUint16(out[2:4], uint16(length))
	if p.Code == CodeRequest || p.Code == CodeResponse {
		out[4] = p.Type
		if p.Type == TypeAKA || p.Type == TypeAKAPrime {
			out[5] = p.Subtype
			copy(out[8:], p.Data)
		} else {
			copy(out[5:], p.Data)
		}
	}
	return out
}

func ParseAttributes(data []byte) (map[byte]*Attribute, error) {
	attrs := make(map[byte]*Attribute)
	for off := 0; off < len(data); {
		if off+2 > len(data) {
			break
		}
		t := data[off]
		l := data[off+1]
		total := int(l) * 4
		if total == 0 {
			return nil, ErrAttributeLengthZero
		}
		if off+total > len(data) {
			return nil, ErrAttributeLength
		}
		attrs[t] = &Attribute{
			Type:   t,
			Length: l,
			Value:  data[off+2 : off+total],
		}
		off += total
	}
	return attrs, nil
}

func (a Attribute) Encode() []byte {
	total := 2 + len(a.Value)
	if total%4 != 0 {
		total += 4 - total%4
	}
	if total == 0 {
		total = 4
	}
	out := make([]byte, total)
	out[0] = a.Type
	out[1] = byte(total / 4)
	copy(out[2:], a.Value)
	return out
}

func NewAttribute(attrType byte, value []byte) Attribute {
	return Attribute{Type: attrType, Value: clone(value)}
}

func AppendAttributes(attrs ...Attribute) []byte {
	var out []byte
	for _, attr := range attrs {
		out = append(out, attr.Encode()...)
	}
	return out
}

func AttributeWithReserved(attrType byte, payload []byte) Attribute {
	v := make([]byte, 2+len(payload))
	copy(v[2:], payload)
	return NewAttribute(attrType, v)
}

func ATRES(res []byte) Attribute {
	bitLen := len(res) * 8
	v := make([]byte, 2+len(res))
	binary.BigEndian.PutUint16(v[:2], uint16(bitLen))
	copy(v[2:], res)
	return NewAttribute(AttrRES, v)
}

func ATIdentity(identity string) Attribute {
	v := make([]byte, 2+len(identity))
	binary.BigEndian.PutUint16(v[:2], uint16(len(identity)))
	copy(v[2:], []byte(identity))
	return NewAttribute(AttrIdentity, v)
}

func ATMACPlaceholder() Attribute {
	return AttributeWithReserved(AttrMAC, make([]byte, 16))
}

// ATCheckcode carries the SIM/AKA identity-exchange transcript digest.  The
// first two bytes of the attribute value are reserved, just like AT_MAC.
func ATCheckcode(checkcode []byte) Attribute {
	return AttributeWithReserved(AttrCheckcode, checkcode)
}

// ATResultInd acknowledges a peer's request for a protected result indication.
func ATResultInd() Attribute {
	return AttributeWithReserved(AttrResultInd, nil)
}

func ATNotification(code uint16) Attribute {
	v := make([]byte, 2)
	binary.BigEndian.PutUint16(v, code)
	return NewAttribute(AttrNotification, v)
}

func ATAUTS(auts []byte) Attribute {
	return AttributeWithReserved(AttrAUTS, auts)
}

func ATCounter(counter uint16) Attribute {
	v := make([]byte, 2)
	binary.BigEndian.PutUint16(v, counter)
	return NewAttribute(AttrCounter, v)
}

func ATCounterTooSmall() Attribute {
	return NewAttribute(AttrCounterTooSmall, nil)
}

func FindAttributeOffset(data []byte, attrType byte) (int, bool) {
	for off := 0; off+2 <= len(data); {
		total := int(data[off+1]) * 4
		if total == 0 || off+total > len(data) {
			return 0, false
		}
		if data[off] == attrType {
			return off, true
		}
		off += total
	}
	return 0, false
}
