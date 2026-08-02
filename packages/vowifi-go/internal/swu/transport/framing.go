package transport

import "encoding/binary"

const (
	NonESPMarkerSize = 4
	NATKeepaliveByte = 0xff

	ikeHeaderLen      = 28
	ikeVersionOffset  = 17
	ikeVersionByte    = 0x20
	ikeExchangeOffset = 18
)

// parseIKEPayload distinguishes IKEv2 from ESP without relying on the remote
// port. NAT-T framed IKE has its non-ESP marker removed before delivery.
func parseIKEPayload(data []byte) (payload []byte, isIKE bool) {
	if len(data) < NonESPMarkerSize {
		return nil, false
	}
	if binary.BigEndian.Uint32(data[:NonESPMarkerSize]) == 0 {
		if len(data) < NonESPMarkerSize+ikeHeaderLen ||
			data[NonESPMarkerSize+ikeVersionOffset] != ikeVersionByte ||
			!isIKEExchangeType(data[NonESPMarkerSize+ikeExchangeOffset]) {
			return nil, false
		}
		return data[NonESPMarkerSize:], true
	}
	if len(data) < ikeHeaderLen ||
		data[ikeVersionOffset] != ikeVersionByte ||
		!isIKEExchangeType(data[ikeExchangeOffset]) {
		return nil, false
	}
	return data, true
}

func isIKEExchangeType(exchangeType byte) bool {
	return exchangeType >= 34 && exchangeType <= 37
}

func isNATKeepalivePayload(data []byte) bool {
	return len(data) == 1 && data[0] == NATKeepaliveByte
}

func prepareIKEUDPPayload(data []byte, remotePort int) []byte {
	if remotePort == 4500 {
		return prependNonESPMarker(data)
	}
	return data
}

func prependNonESPMarker(data []byte) []byte {
	out := make([]byte, NonESPMarkerSize, NonESPMarkerSize+len(data))
	return append(out, data...)
}
