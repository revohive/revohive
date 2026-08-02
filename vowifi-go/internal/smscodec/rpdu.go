package smscodec

import (
	"errors"
	"fmt"
	"strings"
)

const (
	RPMessageTypeDataMO  byte = 0x00
	RPMessageTypeDataMT  byte = 0x01
	RPMessageTypeAckMO   byte = 0x02
	RPMessageTypeAckMT   byte = 0x03
	RPMessageTypeErrorMO byte = 0x04
	RPMessageTypeErrorMT byte = 0x05
)

type RPDUClass struct {
	Name        string
	MessageType byte
	MessageRef  byte
	Cause       byte
}

type RPData struct {
	MessageType byte
	MessageRef  byte
	Originator  string
	Destination string
	UserData    []byte
}

func EncodeAddress(addr string) ([]byte, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return []byte{0}, nil
	}

	typ := byte(0x81)
	if strings.HasPrefix(addr, "+") {
		typ = 0x91
		addr = strings.TrimPrefix(addr, "+")
	}
	if addr == "" {
		return nil, errors.New("SMS address is empty")
	}

	semiLen := (len(addr) + 1) / 2
	out := make([]byte, semiLen+2)
	out[0] = byte(semiLen + 1)
	out[1] = typ
	for i, r := range addr {
		if r < '0' || r > '9' {
			return nil, fmt.Errorf("SMS address contains non-digit %q", r)
		}
		n := byte(r - '0')
		idx := 2 + i/2
		if i%2 == 0 {
			out[idx] |= n
		} else {
			out[idx] |= n << 4
		}
	}
	if len(addr)%2 == 1 {
		out[len(out)-1] |= 0xf0
	}
	return out, nil
}

func DecodeAddressValue(value []byte) (string, error) {
	if len(value) == 0 {
		return "", nil
	}
	typ := value[0]
	var b strings.Builder
	if typ == 0x91 {
		b.WriteByte('+')
	}
	for _, octet := range value[1:] {
		lo := octet & 0x0f
		hi := (octet >> 4) & 0x0f
		if lo <= 9 {
			b.WriteByte('0' + lo)
		} else if lo != 0x0f {
			return "", fmt.Errorf("invalid BCD digit 0x%x", lo)
		}
		if hi <= 9 {
			b.WriteByte('0' + hi)
		} else if hi != 0x0f {
			return "", fmt.Errorf("invalid BCD digit 0x%x", hi)
		}
	}
	return b.String(), nil
}

func BuildRPData(messageRef byte, tpdu []byte, destination string) ([]byte, error) {
	addr, err := EncodeAddress(destination)
	if err != nil {
		return nil, err
	}
	if len(tpdu) > 255 {
		return nil, fmt.Errorf("TPDU too large for RP-DATA: %d", len(tpdu))
	}
	out := make([]byte, 0, 4+len(addr)+len(tpdu))
	out = append(out, RPMessageTypeDataMO, messageRef, 0)
	out = append(out, addr...)
	out = append(out, byte(len(tpdu)))
	out = append(out, tpdu...)
	return out, nil
}

func BuildRPAck(messageRef byte) []byte {
	return []byte{RPMessageTypeAckMO, messageRef}
}

func ClassifyRPDU(rpdu []byte) RPDUClass {
	if len(rpdu) == 0 {
		return RPDUClass{Name: "unknown"}
	}
	msgType := rpdu[0]
	var mr byte
	if len(rpdu) > 1 {
		mr = rpdu[1]
	}
	switch msgType {
	case RPMessageTypeDataMO, RPMessageTypeDataMT:
		return RPDUClass{Name: "rp-data", MessageType: msgType, MessageRef: mr}
	case RPMessageTypeAckMO, RPMessageTypeAckMT:
		return RPDUClass{Name: "rp-ack", MessageType: msgType, MessageRef: mr}
	case RPMessageTypeErrorMO, RPMessageTypeErrorMT:
		cause, _ := ParseRPErrorCause(rpdu)
		return RPDUClass{Name: "rp-error", MessageType: msgType, MessageRef: mr, Cause: cause}
	default:
		return RPDUClass{Name: "unknown", MessageType: msgType, MessageRef: mr}
	}
}

func ParseRPErrorCause(rpdu []byte) (byte, error) {
	if len(rpdu) < 4 {
		return 0, errors.New("RP-ERROR too short")
	}
	if rpdu[0] != RPMessageTypeErrorMO && rpdu[0] != RPMessageTypeErrorMT {
		return 0, fmt.Errorf("not RP-ERROR message type 0x%02x", rpdu[0])
	}
	ieLen := int(rpdu[2])
	if ieLen == 0 {
		return 0, errors.New("RP-ERROR cause IE empty")
	}
	if len(rpdu) < 3+ieLen {
		return 0, errors.New("RP-ERROR cause IE truncated")
	}
	return rpdu[3] & 0x7f, nil
}

func ParseRPDataWithAddresses(rpdu []byte) (RPData, error) {
	if len(rpdu) < 5 {
		return RPData{}, errors.New("RP-DATA too short")
	}
	out := RPData{MessageType: rpdu[0], MessageRef: rpdu[1]}
	if out.MessageType != RPMessageTypeDataMO && out.MessageType != RPMessageTypeDataMT {
		return RPData{}, fmt.Errorf("not RP-DATA message type 0x%02x", out.MessageType)
	}

	off := 3
	originLen := int(rpdu[2])
	if len(rpdu) < off+originLen {
		return RPData{}, errors.New("originator address truncated")
	}
	if originLen > 0 {
		origin, err := DecodeAddressValue(rpdu[off : off+originLen])
		if err != nil {
			return RPData{}, err
		}
		out.Originator = origin
	}
	off += originLen
	if len(rpdu) <= off {
		return RPData{}, errors.New("destination address missing")
	}

	destLen := int(rpdu[off])
	off++
	if len(rpdu) < off+destLen {
		return RPData{}, errors.New("destination address truncated")
	}
	if destLen > 0 {
		dest, err := DecodeAddressValue(rpdu[off : off+destLen])
		if err != nil {
			return RPData{}, err
		}
		out.Destination = dest
	}
	off += destLen
	if len(rpdu) <= off {
		return RPData{}, errors.New("RP user data missing")
	}

	userLen := int(rpdu[off])
	off++
	if len(rpdu) < off+userLen {
		return RPData{}, errors.New("RP user data truncated")
	}
	out.UserData = append([]byte(nil), rpdu[off:off+userLen]...)
	return out, nil
}
