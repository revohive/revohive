package swu

import (
	"encoding/binary"
	"errors"
	"sync/atomic"
)

const defaultSWuInnerPacketMTU = 1280
const ipv6FragmentNextHeader byte = 44

var ipv6InnerFragmentIDCounter atomic.Uint32

func fragmentInnerPacketForESP(packet []byte) ([][]byte, error) {
	return fragmentInnerPacketForESPMTU(packet, defaultSWuInnerPacketMTU)
}

func fragmentInnerPacketForESPMTU(packet []byte, mtu int) ([][]byte, error) {
	if mtu <= 0 || len(packet) == 0 || len(packet) <= mtu {
		return [][]byte{clone(packet)}, nil
	}
	switch packet[0] >> 4 {
	case 4:
		return fragmentIPv4InnerPacket(packet, mtu)
	case 6:
		return fragmentIPv6InnerPacket(packet, mtu)
	default:
		return [][]byte{clone(packet)}, nil
	}
}

func fragmentIPv4InnerPacket(packet []byte, mtu int) ([][]byte, error) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return nil, errors.New("swu: invalid IPv4 inner packet for fragmentation")
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < 20 || len(packet) < ihl {
		return nil, errors.New("swu: invalid IPv4 inner header length for fragmentation")
	}
	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen < ihl || totalLen > len(packet) {
		return nil, errors.New("swu: invalid IPv4 inner total length for fragmentation")
	}
	if totalLen <= mtu {
		return [][]byte{clone(packet[:totalLen])}, nil
	}
	flagsFrag := binary.BigEndian.Uint16(packet[6:8])
	if flagsFrag&0x4000 != 0 {
		return nil, errors.New("swu: IPv4 inner packet exceeds MTU with DF set")
	}
	baseOffset := int(flagsFrag&0x1fff) * 8
	originalMore := flagsFrag&0x2000 != 0
	maxPayload := ((mtu - ihl) / 8) * 8
	if maxPayload <= 0 {
		return nil, errors.New("swu: IPv4 inner MTU too small for fragmentation")
	}
	payload := packet[ihl:totalLen]
	fragments := make([][]byte, 0, (len(payload)+maxPayload-1)/maxPayload)
	for offset := 0; offset < len(payload); offset += maxPayload {
		size := len(payload) - offset
		more := originalMore
		if size > maxPayload {
			size = maxPayload
			more = true
		}
		fragLen := ihl + size
		frag := make([]byte, fragLen)
		copy(frag[:ihl], packet[:ihl])
		copy(frag[ihl:], payload[offset:offset+size])
		binary.BigEndian.PutUint16(frag[2:4], uint16(fragLen))
		var fragFlags uint16
		if more {
			fragFlags |= 0x2000
		}
		fragFlags |= uint16((baseOffset + offset) / 8)
		binary.BigEndian.PutUint16(frag[6:8], fragFlags)
		frag[10], frag[11] = 0, 0
		binary.BigEndian.PutUint16(frag[10:12], ipv4InnerHeaderChecksum(frag[:ihl]))
		fragments = append(fragments, frag)
	}
	return fragments, nil
}

func fragmentIPv6InnerPacket(packet []byte, mtu int) ([][]byte, error) {
	if len(packet) < 40 || packet[0]>>4 != 6 {
		return nil, errors.New("swu: invalid IPv6 inner packet for fragmentation")
	}
	totalLen := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
	if totalLen < 40 || totalLen > len(packet) {
		return nil, errors.New("swu: invalid IPv6 inner payload length for fragmentation")
	}
	if totalLen <= mtu {
		return [][]byte{clone(packet[:totalLen])}, nil
	}
	layout, err := ipv6InnerFragmentLayout(packet[:totalLen])
	if err != nil {
		return nil, err
	}
	fragmentID := layout.id
	if fragmentID == 0 {
		fragmentID = nextIPv6InnerFragmentID()
	}
	fragmentHeaderOffset := layout.payloadOffset
	fragmentable := packet[layout.payloadOffset:totalLen]
	if layout.hasFragmentHeader {
		fragmentHeaderOffset = layout.fragmentHeaderOffset
		fragmentable = packet[layout.fragmentHeaderOffset+8 : totalLen]
	}
	unfragmentableLen := fragmentHeaderOffset + 8
	maxPayload := ((mtu - unfragmentableLen) / 8) * 8
	if maxPayload <= 0 {
		return nil, errors.New("swu: IPv6 inner MTU too small for fragmentation")
	}
	fragments := make([][]byte, 0, (len(fragmentable)+maxPayload-1)/maxPayload)
	for offset := 0; offset < len(fragmentable); offset += maxPayload {
		size := len(fragmentable) - offset
		more := layout.more
		if size > maxPayload {
			size = maxPayload
			more = true
		}
		fragLen := unfragmentableLen + size
		frag := make([]byte, fragLen)
		copy(frag[:fragmentHeaderOffset], packet[:fragmentHeaderOffset])
		frag[layout.nextHeaderOffset] = ipv6FragmentNextHeader
		binary.BigEndian.PutUint16(frag[4:6], uint16(fragLen-40))
		fragHeader := frag[fragmentHeaderOffset : fragmentHeaderOffset+8]
		fragHeader[0] = layout.nextHeader
		var flags uint16
		flags |= uint16(((layout.baseOffset + offset) / 8) << 3)
		if more {
			flags |= 1
		}
		binary.BigEndian.PutUint16(fragHeader[2:4], flags)
		binary.BigEndian.PutUint32(fragHeader[4:8], fragmentID)
		copy(frag[unfragmentableLen:], fragmentable[offset:offset+size])
		fragments = append(fragments, frag)
	}
	return fragments, nil
}

type ipv6InnerFragmentHeaderLayout struct {
	payloadOffset        int
	nextHeaderOffset     int
	nextHeader           byte
	hasFragmentHeader    bool
	fragmentHeaderOffset int
	baseOffset           int
	more                 bool
	id                   uint32
}

func ipv6InnerFragmentLayout(packet []byte) (ipv6InnerFragmentHeaderLayout, error) {
	offset := 40
	next := packet[6]
	nextOffset := 6
	for isIPv6InnerExtensionHeader(next) {
		if offset >= len(packet) {
			return ipv6InnerFragmentHeaderLayout{}, errors.New("swu: invalid IPv6 inner extension header")
		}
		if next == ipv6FragmentNextHeader {
			if offset+8 > len(packet) {
				return ipv6InnerFragmentHeaderLayout{}, errors.New("swu: invalid IPv6 inner fragment header")
			}
			flags := binary.BigEndian.Uint16(packet[offset+2 : offset+4])
			return ipv6InnerFragmentHeaderLayout{
				payloadOffset:        offset + 8,
				nextHeaderOffset:     nextOffset,
				nextHeader:           packet[offset],
				hasFragmentHeader:    true,
				fragmentHeaderOffset: offset,
				baseOffset:           int((flags>>3)&0x1fff) * 8,
				more:                 flags&1 != 0,
				id:                   binary.BigEndian.Uint32(packet[offset+4 : offset+8]),
			}, nil
		}
		headerLen := 0
		switch next {
		case 51:
			if offset+2 > len(packet) {
				return ipv6InnerFragmentHeaderLayout{}, errors.New("swu: invalid IPv6 inner AH header")
			}
			headerLen = (int(packet[offset+1]) + 2) * 4
		default:
			if offset+2 > len(packet) {
				return ipv6InnerFragmentHeaderLayout{}, errors.New("swu: invalid IPv6 inner extension header")
			}
			headerLen = (int(packet[offset+1]) + 1) * 8
		}
		if headerLen <= 0 || offset+headerLen > len(packet) {
			return ipv6InnerFragmentHeaderLayout{}, errors.New("swu: invalid IPv6 inner extension length")
		}
		next = packet[offset]
		nextOffset = offset
		offset += headerLen
	}
	return ipv6InnerFragmentHeaderLayout{
		payloadOffset:    offset,
		nextHeaderOffset: nextOffset,
		nextHeader:       next,
	}, nil
}

func isIPv6InnerExtensionHeader(next byte) bool {
	switch next {
	case 0, 43, ipv6FragmentNextHeader, 51, 60:
		return true
	default:
		return false
	}
}

func nextIPv6InnerFragmentID() uint32 {
	id := ipv6InnerFragmentIDCounter.Add(1)
	if id == 0 {
		id = ipv6InnerFragmentIDCounter.Add(1)
	}
	return id
}

func ipv4InnerHeaderChecksum(header []byte) uint16 {
	var sum uint32
	limit := len(header)
	if limit%2 != 0 {
		limit--
	}
	for i := 0; i < limit; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	if len(header)%2 != 0 {
		sum += uint32(header[len(header)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
