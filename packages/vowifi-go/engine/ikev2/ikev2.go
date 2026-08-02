package ikev2

import (
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	PayloadNone   byte = 0
	PayloadSA     byte = 33
	PayloadKE     byte = 34
	PayloadIDi    byte = 35
	PayloadIDr    byte = 36
	PayloadCERT   byte = 37
	PayloadAUTH   byte = 39
	PayloadNonce  byte = 40
	PayloadNotify byte = 41
	PayloadDelete byte = 42
	PayloadVendor byte = 43
	PayloadTSi    byte = 44
	PayloadTSr    byte = 45
	PayloadSK     byte = 46
	PayloadCP     byte = 47
	PayloadEAP    byte = 48
	PayloadSKF    byte = 53

	ExchangeIKE_SA_INIT   byte = 34
	ExchangeIKE_AUTH      byte = 35
	ExchangeCREATE_CHILD  byte = 36
	ExchangeINFORMATIONAL byte = 37

	VersionIKEv2 byte = 0x20

	FlagInitiator byte = 0x08
	FlagVersion   byte = 0x10
	FlagResponse  byte = 0x20

	ProtocolIKE byte = 1
	ProtocolAH  byte = 2
	ProtocolESP byte = 3

	TransformEncryption       uint8 = 1
	TransformPRF              uint8 = 2
	TransformIntegrity        uint8 = 3
	TransformDiffieHellman    uint8 = 4
	TransformExtendedSequence uint8 = 5

	ENCR_AES_CBC    uint16 = 12
	ENCR_AES_CTR    uint16 = 13
	ENCR_AES_GCM_16 uint16 = 20

	PRF_HMAC_SHA1     uint16 = 2
	PRF_HMAC_SHA2_256 uint16 = 5
	PRF_HMAC_SHA2_384 uint16 = 6
	PRF_HMAC_SHA2_512 uint16 = 7

	AUTH_HMAC_SHA1_96      uint16 = 2
	AUTH_AES_XCBC_96       uint16 = 5
	AUTH_HMAC_SHA2_256_128 uint16 = 12
	AUTH_HMAC_SHA2_384_192 uint16 = 13
	AUTH_HMAC_SHA2_512_256 uint16 = 14

	DH_NONE     uint16 = 0
	DH_MODP1024 uint16 = 2
	DH_MODP1536 uint16 = 5
	DH_MODP2048 uint16 = 14
	DH_MODP3072 uint16 = 15
	DH_MODP4096 uint16 = 16
	DH_ECP256   uint16 = 19
	DH_ECP384   uint16 = 20

	ESNNo  uint16 = 0
	ESNYes uint16 = 1

	AttrKeyLength uint16 = 14
	// Attr3GPPAuthLifetime is the private ESP transform attribute used by the
	// vohive binary to derive Child/IKE rekey and reauth timers from the ePDG's
	// negotiated SA lifetime. It is encoded as a TLV with a 4-byte big-endian
	// second count.
	Attr3GPPAuthLifetime uint16 = 16403

	NotifyNATDetectionSourceIP      uint16 = 16388
	NotifyNATDetectionDestinationIP uint16 = 16389
	NotifyCookie                    uint16 = 16390
	NotifyUseTransportMode          uint16 = 16391
	NotifyRekeySA                   uint16 = 16393
	NotifyMOBIKESupported           uint16 = 16396
	// NotifyAuthLifetime carries the number of seconds before the initiator must
	// repeat authentication (RFC 4478). It is sent in a protected IKE_AUTH or
	// INFORMATIONAL exchange with ProtocolID=0 and no SPI.
	NotifyAuthLifetime          uint16 = 16403
	NotifyEAPOnlyAuthentication uint16 = 16417
	// NotifyVendorStatus16410 is a vendor-private status notify the vohive binary
	// appends to every IKE_AUTH request (buildIKEAuthInitPayloads 0x133b360, no
	// data, ProtocolID 0). Meaning undocumented; replicated for parity.
	NotifyVendorStatus16410 uint16 = 16410
	// NotifyInitialContact (RFC 7296 §1.4, type 16384) tells the responder this is
	// the only SA currently active for this initiator SPI. Binary appends it to the
	// IKE_AUTH request.
	NotifyInitialContact  uint16 = 16384
	NotifyChildSANotFound uint16 = 44
	// NotifyInvalidKEPayload (RFC 7296 §3.10.1, type 17) is an IKE_SA_INIT error
	// response whose 2-byte data is the DH group the responder wants; the
	// initiator retries the exchange with a KE payload for that group.
	NotifyInvalidKEPayload uint16 = 17
	// NotifyFragmentationSupported (RFC 7383, type 16430) advertises IKEv2
	// message fragmentation. The binary appends it unconditionally to every
	// IKE_SA_INIT as the last payload (buildIKESAInitPacket 0x134eac0).
	NotifyFragmentationSupported uint16 = 16430

	// MOBIKE (RFC 4555) / Redirect (RFC 5685) private-use notifies used by the
	// ePDG to steer an established SA. Values match the vohive binary's
	// handleIncomingInformational (0x130e8e0): UPDATE_SA_ADDRESSES=16400,
	// ADDITIONAL_IP*=16401, REDIRECT=16407.
	NotifyUpdateSAAddresses uint16 = 16400
	NotifyAdditionalIP      uint16 = 16401
	NotifyRedirect          uint16 = 16407

	IDTypeFQDN       byte = 2
	IDTypeRFC822Addr byte = 3
	IDTypeKeyID      byte = 11

	AuthMethodSharedKeyMIC byte = 2

	CP_CFG_REQUEST byte = 1
	CP_CFG_REPLY   byte = 2

	CPAttrInternalIPv4Address uint16 = 1
	CPAttrInternalIPv4DNS     uint16 = 3
	CPAttrInternalIPv6Address uint16 = 8
	CPAttrInternalIPv6DNS     uint16 = 10

	TSIPv4AddrRange byte = 7
	TSIPv6AddrRange byte = 8
)

var (
	ErrPacketTooShort   = errors.New("ikev2 packet too short")
	ErrPayloadTooShort  = errors.New("ikev2 payload too short")
	ErrPayloadLength    = errors.New("ikev2 payload length exceeds packet")
	ErrInvalidTransform = errors.New("ikev2 invalid transform")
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

func (p *RawPayload) Type() byte              { return p.PayloadType }
func (p *RawPayload) Critical() bool          { return p.CriticalBit }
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

func (p *EncryptedPayloadNonce) Type() byte              { return PayloadNonce }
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

func (p *EncryptedPayloadEAP) Type() byte              { return PayloadEAP }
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

// CreateMultiProposalIKE parses one or more proposal labels into an IKE SA
// payload (one Proposal substructure per label). A malformed label returns an
// error so a misconfigured carrier preset fails loudly instead of emitting the
// wrong on-wire crypto.
func CreateMultiProposalIKE(algs ...string) (*EncryptedPayloadSA, error) {
	sa := &EncryptedPayloadSA{}
	for i, alg := range algs {
		p := NewProposal(byte(i+1), ProtocolIKE, nil)
		if err := addTransformsFromLabel(&p, alg, true); err != nil {
			return nil, fmt.Errorf("ike proposal %q: %w", alg, err)
		}
		sa.Proposals = append(sa.Proposals, p)
	}
	return sa, nil
}

// CreateMultiProposalESP parses ESP proposal labels into an SA payload. ESP
// labels are parsed best-effort: an unparseable label is skipped rather than
// failing the whole SA, matching the binary's leniency for CHILD_SA proposals.
func CreateMultiProposalESP(algs ...string) *EncryptedPayloadSA {
	sa := &EncryptedPayloadSA{}
	for i, alg := range algs {
		p := NewProposal(byte(i+1), ProtocolESP, nil)
		if err := addTransformsFromLabel(&p, alg, false); err != nil {
			continue
		}
		sa.Proposals = append(sa.Proposals, p)
	}
	return sa
}

// addTransformsFromLabel parses a proposal label and appends transforms to p in
// the binary's order (ENCR, INTEG, PRF, DH for IKE; ENCR, INTEG, ESN for ESP).
// It mirrors engine_swu.parseIKEProposal (0x131b860) and its token tables.
//
// Label grammar (lower-cased, dash-separated):
//   - IKE non-AEAD: "<encr>-<integ>-<prf>-<dh>" (4 parts) or "<encr>-<integ>-<dh>"
//     (3 parts; PRF defaults to the integrity hash, encoded in PRF transform-ID space).
//   - IKE AEAD:     "<encr>-<prf>-<dh>" (3 parts; no INTEG transform).
//   - ESP:          "<encr>-<integ>" (2 parts) or a lone AEAD encr (1 part);
//     trailing tokens are ignored so IKE-style labels fed to the ESP builder parse.
//
// IKE labels are validated strictly; unknown tokens return an error.
func addTransformsFromLabel(p *Proposal, label string, ike bool) error {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(label)), "-")
	if len(parts) == 0 || parts[0] == "" {
		return fmt.Errorf("empty label")
	}
	encrID, keyBits, aead, err := parseEncrToken(parts[0])
	if err != nil {
		return err
	}
	var (
		integID, prfID, dhID uint16
		haveInteg            bool
	)
	switch {
	case ike && aead:
		if len(parts) < 3 {
			return fmt.Errorf("aead proposal: expected <encr>-<prf>-<dh>")
		}
		if prfID, err = parsePRFToken(parts[1]); err != nil {
			return err
		}
		if dhID, err = parseDHToken(parts[2]); err != nil {
			return err
		}
	case ike:
		if len(parts) != 3 && len(parts) != 4 {
			return fmt.Errorf("expected 3 or 4 parts, got %d", len(parts))
		}
		if integID, err = parseIntegToken(parts[1]); err != nil {
			return err
		}
		haveInteg = true
		prfTok, dhTok := parts[1], parts[2] // PRF defaults to the integrity hash
		if len(parts) == 4 {
			prfTok, dhTok = parts[2], parts[3]
		}
		if prfID, err = parsePRFToken(prfTok); err != nil {
			return err
		}
		if dhID, err = parseDHToken(dhTok); err != nil {
			return err
		}
	default:
		// ESP: encr + optional integ; ignore any trailing prf/dh tokens.
		if len(parts) >= 2 && !aead {
			if id, err := parseIntegToken(parts[1]); err == nil {
				integID, haveInteg = id, true
			}
		}
	}

	if keyBits > 0 {
		p.AddTransformWithKeyLen(TransformEncryption, encrID, keyBits)
	} else {
		p.AddTransform(Transform{Type: TransformEncryption, ID: encrID})
	}
	if haveInteg {
		p.AddTransform(Transform{Type: TransformIntegrity, ID: integID})
	}
	if ike {
		p.AddTransform(Transform{Type: TransformPRF, ID: prfID})
		p.AddTransform(Transform{Type: TransformDiffieHellman, ID: dhID})
	} else {
		p.AddTransform(Transform{Type: TransformExtendedSequence, ID: ESNNo})
	}
	return nil
}

// parseEncrToken mirrors the binary's parseEncr (0x131d5c0): it returns the
// on-wire encryption transform ID, the key length in bits (0 = none), and
// whether the cipher is a combined-mode AEAD (which omits a separate INTEG).
func parseEncrToken(tok string) (id uint16, keyBits uint16, aead bool, err error) {
	switch tok {
	case "des":
		return 2, 0, false, nil
	case "3des":
		return 3, 0, false, nil
	case "aes128":
		return ENCR_AES_CBC, 128, false, nil
	case "aes256":
		return ENCR_AES_CBC, 256, false, nil
	case "aes128gcm16":
		return ENCR_AES_GCM_16, 128, true, nil
	case "aes256gcm16":
		return ENCR_AES_GCM_16, 256, true, nil
	default:
		return 0, 0, false, fmt.Errorf("unsupported encryption token %q", tok)
	}
}

// parseIntegToken mirrors the binary's parseInteg (0x131d7a0).
func parseIntegToken(tok string) (uint16, error) {
	switch tok {
	case "sha1":
		return AUTH_HMAC_SHA1_96, nil
	case "sha256":
		return AUTH_HMAC_SHA2_256_128, nil
	case "sha384":
		return AUTH_HMAC_SHA2_384_192, nil
	case "sha512":
		return AUTH_HMAC_SHA2_512_256, nil
	default:
		return 0, fmt.Errorf("unsupported integrity token %q", tok)
	}
}

// parsePRFToken mirrors the binary's parsePRF (0x131d8e0): an optional "prf"
// prefix is stripped before lookup.
func parsePRFToken(tok string) (uint16, error) {
	tok = strings.TrimPrefix(tok, "prf")
	switch tok {
	case "sha1":
		return PRF_HMAC_SHA1, nil
	case "sha256":
		return PRF_HMAC_SHA2_256, nil
	case "sha384":
		return PRF_HMAC_SHA2_384, nil
	case "sha512":
		return PRF_HMAC_SHA2_512, nil
	default:
		return 0, fmt.Errorf("unsupported prf token %q", tok)
	}
}

// parseDHToken mirrors the binary's parseDH (0x131da60).
func parseDHToken(tok string) (uint16, error) {
	switch tok {
	case "modp1024":
		return DH_MODP1024, nil
	case "modp1536":
		return DH_MODP1536, nil
	case "modp2048":
		return DH_MODP2048, nil
	case "modp3072":
		return DH_MODP3072, nil
	case "modp4096":
		return DH_MODP4096, nil
	case "ecp256":
		return DH_ECP256, nil
	case "ecp384":
		return DH_ECP384, nil
	default:
		return 0, fmt.Errorf("unsupported dh token %q", tok)
	}
}

func CalculateNATDetectionHash(spii, spir uint64, ip []byte, port uint16) []byte {
	h := sha1.New()
	var b [18]byte
	binary.BigEndian.PutUint64(b[0:8], spii)
	binary.BigEndian.PutUint64(b[8:16], spir)
	h.Write(b[:16])
	h.Write(ip)
	binary.BigEndian.PutUint16(b[:2], port)
	h.Write(b[:2])
	return h.Sum(nil)
}

func CreateNATDetectionNotify(spii, spir uint64, ip []byte, port uint16, source bool) *EncryptedPayloadNotify {
	notifyType := NotifyNATDetectionDestinationIP
	if source {
		notifyType = NotifyNATDetectionSourceIP
	}
	return &EncryptedPayloadNotify{
		ProtocolID: ProtocolIKE,
		NotifyType: notifyType,
		Data:       CalculateNATDetectionHash(spii, spir, ip, port),
	}
}

func NotifyTypeToString(t uint16) string {
	switch t {
	case NotifyNATDetectionSourceIP:
		return "NAT_DETECTION_SOURCE_IP"
	case NotifyNATDetectionDestinationIP:
		return "NAT_DETECTION_DESTINATION_IP"
	case NotifyCookie:
		return "COOKIE"
	case NotifyUseTransportMode:
		return "USE_TRANSPORT_MODE"
	case NotifyRekeySA:
		return "REKEY_SA"
	case NotifyAuthLifetime:
		return "AUTH_LIFETIME"
	case NotifyEAPOnlyAuthentication:
		return "EAP_ONLY_AUTHENTICATION"
	case NotifyChildSANotFound:
		return "CHILD_SA_NOT_FOUND"
	default:
		return fmt.Sprintf("NOTIFY_%d", t)
	}
}

func clone(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}

func cloneIP4(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return net.IP(clone(v4))
	}
	return net.IPv4zero
}

func cloneIP16(ip net.IP) net.IP {
	if v16 := ip.To16(); v16 != nil {
		return net.IP(clone(v16))
	}
	return net.IPv6zero
}
