package ipsec3gpp

import (
	"encoding/binary"
	"errors"
	"time"
)

const ipFragmentTTL = 30 * time.Second
const ipv6FragmentNextHeader byte = 44

type ipv4FragmentKey struct {
	src   [4]byte
	dst   [4]byte
	proto byte
	id    uint16
}

type ipv4FragmentSet struct {
	header   []byte
	pieces   map[int][]byte
	totalLen int
	updated  time.Time
}

type ipv6FragmentKey struct {
	src        [16]byte
	dst        [16]byte
	nextHeader byte
	id         uint32
}

type ipv6FragmentSet struct {
	header           []byte
	nextHeaderOffset int
	pieces           map[int][]byte
	totalLen         int
	updated          time.Time
}

func fragmentIPPacket(packet []byte, mtu int) ([][]byte, error) {
	if mtu <= 0 || len(packet) <= mtu || len(packet) == 0 {
		return [][]byte{cloneBytes(packet)}, nil
	}
	switch packet[0] >> 4 {
	case 4:
		return fragmentIPv4Packet(packet, mtu)
	case 6:
		return fragmentIPv6Packet(packet, mtu)
	default:
		return [][]byte{cloneBytes(packet)}, nil
	}
}

func fragmentIPv4Packet(packet []byte, mtu int) ([][]byte, error) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return nil, errors.New("ipsec3gpp: invalid IPv4 packet for fragmentation")
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < 20 || len(packet) < ihl {
		return nil, errors.New("ipsec3gpp: invalid IPv4 header length for fragmentation")
	}
	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen < ihl || totalLen > len(packet) {
		return nil, errors.New("ipsec3gpp: invalid IPv4 total length for fragmentation")
	}
	if totalLen <= mtu {
		return [][]byte{cloneBytes(packet[:totalLen])}, nil
	}
	flagsFrag := binary.BigEndian.Uint16(packet[6:8])
	if flagsFrag&0x4000 != 0 {
		return nil, errors.New("ipsec3gpp: IPv4 DF packet exceeds MTU")
	}
	maxPayload := ((mtu - ihl) / 8) * 8
	if maxPayload <= 0 {
		return nil, errors.New("ipsec3gpp: IPv4 MTU too small for fragmentation")
	}
	payload := packet[ihl:totalLen]
	fragments := make([][]byte, 0, (len(payload)+maxPayload-1)/maxPayload)
	for offset := 0; offset < len(payload); offset += maxPayload {
		remaining := len(payload) - offset
		size := remaining
		more := false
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
		fragFlags |= uint16(offset / 8)
		binary.BigEndian.PutUint16(frag[6:8], fragFlags)
		frag[10], frag[11] = 0, 0
		binary.BigEndian.PutUint16(frag[10:12], ipv4HeaderChecksum(frag[:ihl]))
		fragments = append(fragments, frag)
	}
	return fragments, nil
}

func fragmentIPv6Packet(packet []byte, mtu int) ([][]byte, error) {
	if len(packet) < 40 || packet[0]>>4 != 6 {
		return nil, errors.New("ipsec3gpp: invalid IPv6 packet for fragmentation")
	}
	totalLen := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
	if totalLen < 40 || totalLen > len(packet) {
		return nil, errors.New("ipsec3gpp: invalid IPv6 payload length for fragmentation")
	}
	if totalLen <= mtu {
		return [][]byte{cloneBytes(packet[:totalLen])}, nil
	}
	layout, err := ipv6FragmentLayout(packet[:totalLen])
	if err != nil {
		return nil, err
	}
	fragmentID := layout.id
	if fragmentID == 0 {
		fragmentID = nextIPv6ID()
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
		return nil, errors.New("ipsec3gpp: IPv6 MTU too small for fragmentation")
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

type ipv6FragmentHeaderLayout struct {
	payloadOffset        int
	nextHeaderOffset     int
	nextHeader           byte
	hasFragmentHeader    bool
	fragmentHeaderOffset int
	baseOffset           int
	more                 bool
	id                   uint32
}

func ipv6FragmentLayout(packet []byte) (ipv6FragmentHeaderLayout, error) {
	offset := 40
	next := packet[6]
	nextOffset := 6
	for isIPv6ExtensionHeader(next) {
		if offset >= len(packet) {
			return ipv6FragmentHeaderLayout{}, errors.New("ipsec3gpp: invalid IPv6 extension header")
		}
		if next == ipv6FragmentNextHeader {
			if offset+8 > len(packet) {
				return ipv6FragmentHeaderLayout{}, errors.New("ipsec3gpp: invalid IPv6 fragment header")
			}
			flags := binary.BigEndian.Uint16(packet[offset+2 : offset+4])
			return ipv6FragmentHeaderLayout{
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
				return ipv6FragmentHeaderLayout{}, errors.New("ipsec3gpp: invalid IPv6 AH header")
			}
			headerLen = (int(packet[offset+1]) + 2) * 4
		default:
			if offset+2 > len(packet) {
				return ipv6FragmentHeaderLayout{}, errors.New("ipsec3gpp: invalid IPv6 extension header")
			}
			headerLen = (int(packet[offset+1]) + 1) * 8
		}
		if headerLen <= 0 || offset+headerLen > len(packet) {
			return ipv6FragmentHeaderLayout{}, errors.New("ipsec3gpp: invalid IPv6 extension length")
		}
		next = packet[offset]
		nextOffset = offset
		offset += headerLen
	}
	return ipv6FragmentHeaderLayout{
		payloadOffset:    offset,
		nextHeaderOffset: nextOffset,
		nextHeader:       next,
	}, nil
}

func nextIPv6ID() uint32 {
	id := ipv6IDCounter.Add(1)
	if id == 0 {
		id = ipv6IDCounter.Add(1)
	}
	return id
}

func (c *PacketConn) reassembleIPv4(packet []byte) ([]byte, bool, error) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return nil, false, nil
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < 20 || len(packet) < ihl {
		return nil, false, errors.New("ipsec3gpp: invalid IPv4 fragment header length")
	}
	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen < ihl || totalLen > len(packet) {
		return nil, false, errors.New("ipsec3gpp: invalid IPv4 fragment total length")
	}
	flagsFrag := binary.BigEndian.Uint16(packet[6:8])
	more := flagsFrag&0x2000 != 0
	offset := int(flagsFrag&0x1fff) * 8
	if !more && offset == 0 {
		return nil, false, nil
	}
	key := ipv4FragmentKey{
		proto: packet[9],
		id:    binary.BigEndian.Uint16(packet[4:6]),
	}
	copy(key.src[:], packet[12:16])
	copy(key.dst[:], packet[16:20])
	payload := cloneBytes(packet[ihl:totalLen])
	now := time.Now()

	c.reassemblyMu.Lock()
	defer c.reassemblyMu.Unlock()
	c.pruneFragmentsLocked(now)
	if c.reassembly == nil {
		c.reassembly = make(map[ipv4FragmentKey]*ipv4FragmentSet)
	}
	set := c.reassembly[key]
	if set == nil {
		set = &ipv4FragmentSet{pieces: make(map[int][]byte), totalLen: -1}
		c.reassembly[key] = set
	}
	set.updated = now
	if offset == 0 {
		set.header = cloneBytes(packet[:ihl])
	}
	set.pieces[offset] = payload
	if !more {
		set.totalLen = offset + len(payload)
	}
	if set.header == nil || set.totalLen < 0 {
		return nil, true, nil
	}
	assembledPayload := make([]byte, 0, set.totalLen)
	for next := 0; next < set.totalLen; {
		piece, ok := set.pieces[next]
		if !ok || len(piece) == 0 || next+len(piece) > set.totalLen {
			return nil, true, nil
		}
		assembledPayload = append(assembledPayload, piece...)
		next += len(piece)
	}
	delete(c.reassembly, key)
	outLen := len(set.header) + len(assembledPayload)
	if outLen > 0xffff {
		return nil, true, errors.New("ipsec3gpp: reassembled IPv4 packet too large")
	}
	out := make([]byte, outLen)
	copy(out, set.header)
	copy(out[len(set.header):], assembledPayload)
	binary.BigEndian.PutUint16(out[2:4], uint16(outLen))
	binary.BigEndian.PutUint16(out[6:8], 0)
	out[10], out[11] = 0, 0
	binary.BigEndian.PutUint16(out[10:12], ipv4HeaderChecksum(out[:len(set.header)]))
	return out, true, nil
}

func (c *PacketConn) reassembleIPv6(packet []byte) ([]byte, bool, error) {
	if len(packet) < 40 || packet[0]>>4 != 6 {
		return nil, false, nil
	}
	totalLen := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
	if totalLen < 40 || totalLen > len(packet) {
		return nil, false, errors.New("ipsec3gpp: invalid IPv6 fragment payload length")
	}
	layout, err := ipv6FragmentLayout(packet[:totalLen])
	if err != nil {
		return nil, false, err
	}
	if !layout.hasFragmentHeader {
		return nil, false, nil
	}
	fragmentHeader := packet[layout.fragmentHeaderOffset : layout.fragmentHeaderOffset+8]
	flags := binary.BigEndian.Uint16(fragmentHeader[2:4])
	more := flags&1 != 0
	offset := int((flags>>3)&0x1fff) * 8
	key := ipv6FragmentKey{
		nextHeader: fragmentHeader[0],
		id:         binary.BigEndian.Uint32(fragmentHeader[4:8]),
	}
	copy(key.src[:], packet[8:24])
	copy(key.dst[:], packet[24:40])
	payload := cloneBytes(packet[layout.fragmentHeaderOffset+8 : totalLen])
	now := time.Now()

	c.reassemblyMu.Lock()
	defer c.reassemblyMu.Unlock()
	c.pruneFragmentsLocked(now)
	if c.reassembly6 == nil {
		c.reassembly6 = make(map[ipv6FragmentKey]*ipv6FragmentSet)
	}
	set := c.reassembly6[key]
	if set == nil {
		set = &ipv6FragmentSet{pieces: make(map[int][]byte), totalLen: -1, nextHeaderOffset: -1}
		c.reassembly6[key] = set
	}
	set.updated = now
	if offset == 0 {
		set.header = cloneBytes(packet[:layout.fragmentHeaderOffset])
		set.nextHeaderOffset = layout.nextHeaderOffset
	}
	set.pieces[offset] = payload
	if !more {
		set.totalLen = offset + len(payload)
	}
	if set.header == nil || set.totalLen < 0 || set.nextHeaderOffset < 0 {
		return nil, true, nil
	}
	assembledPayload := make([]byte, 0, set.totalLen)
	for next := 0; next < set.totalLen; {
		piece, ok := set.pieces[next]
		if !ok || len(piece) == 0 || next+len(piece) > set.totalLen {
			return nil, true, nil
		}
		assembledPayload = append(assembledPayload, piece...)
		next += len(piece)
	}
	delete(c.reassembly6, key)
	outLen := len(set.header) + len(assembledPayload)
	if outLen-40 > 0xffff {
		return nil, true, errors.New("ipsec3gpp: reassembled IPv6 packet too large")
	}
	out := make([]byte, outLen)
	copy(out, set.header)
	copy(out[len(set.header):], assembledPayload)
	binary.BigEndian.PutUint16(out[4:6], uint16(outLen-40))
	if set.nextHeaderOffset >= len(out) {
		return nil, true, errors.New("ipsec3gpp: invalid IPv6 reassembly next-header offset")
	}
	out[set.nextHeaderOffset] = key.nextHeader
	return out, true, nil
}

func (c *PacketConn) pruneFragmentsLocked(now time.Time) {
	for key, set := range c.reassembly {
		if set == nil || now.Sub(set.updated) > ipFragmentTTL {
			delete(c.reassembly, key)
		}
	}
	for key, set := range c.reassembly6 {
		if set == nil || now.Sub(set.updated) > ipFragmentTTL {
			delete(c.reassembly6, key)
		}
	}
}
