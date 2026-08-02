package ipsec3gpp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync/atomic"

	"github.com/iniwex5/vowifi-go/internal/ipsec"
)

const (
	ipProtoTCP byte = 6
	ipProtoUDP byte = 17
	ipProtoESP byte = 50
)

var ErrInboundSPIUnavailable = errors.New("ipsec3gpp: inbound ESP SPI unavailable")

type Transport struct {
	policy Policy

	outbound []transportFlow
	inbound  map[uint32]*transportFlow

	outboundPackets    atomic.Uint64
	inboundPackets     atomic.Uint64
	passthroughPackets atomic.Uint64
	transformErrors    atomic.Uint64
}

type TransportStats struct {
	OutboundPackets    uint64
	InboundPackets     uint64
	PassthroughPackets uint64
	TransformErrors    uint64
}

type transformResult struct {
	packet      []byte
	transformed bool
}

type transportFlow struct {
	outboundSPI uint32
	inboundSPI  uint32
	localPort   int
	remotePort  int
	outSA       *ipsec.SecurityAssociation
	inSA        *ipsec.SecurityAssociation
}

type ipPacketInfo struct {
	version          int
	payloadOffset    int
	nextHeaderOffset int
	nextHeader       byte
	srcIP            net.IP
	dstIP            net.IP
	payload          []byte
	srcPort          int
	dstPort          int
	fragmented       bool
}

func NewTransport(policy Policy) (*Transport, error) {
	if policy.Replay <= 0 {
		return nil, errors.New("ipsec3gpp: replay window unavailable")
	}
	localIP, remoteIP, err := normalizeIPPair(policy.LocalIP, policy.RemoteIP)
	if err != nil {
		return nil, err
	}
	policy.LocalIP = localIP
	policy.RemoteIP = remoteIP
	flowC, err := newTransportFlow(policy.FlowC, policy.Replay)
	if err != nil {
		return nil, err
	}
	flowS, err := newTransportFlow(policy.FlowS, policy.Replay)
	if err != nil {
		return nil, err
	}
	t := &Transport{
		policy:   policy,
		outbound: []transportFlow{flowC, flowS},
		inbound:  make(map[uint32]*transportFlow, 2),
	}
	for i := range t.outbound {
		flow := &t.outbound[i]
		if _, exists := t.inbound[flow.inboundSPI]; exists {
			return nil, fmt.Errorf("ipsec3gpp: duplicate inbound ESP SPI 0x%08x", flow.inboundSPI)
		}
		t.inbound[flow.inboundSPI] = flow
	}
	return t, nil
}

func (t *Transport) TransformOutbound(packet []byte) ([]byte, bool, error) {
	if t == nil {
		return nil, false, errors.New("ipsec3gpp: nil transport")
	}
	info, err := parseIPPacket(packet)
	if err != nil {
		t.transformErrors.Add(1)
		return nil, false, err
	}
	flow := t.matchOutbound(info)
	if flow == nil {
		t.passthroughPackets.Add(1)
		return cloneBytes(packet), false, nil
	}
	seq, err := flow.outSA.NextSequenceNumber()
	if err != nil {
		t.transformErrors.Add(1)
		return nil, true, err
	}
	espPayload, err := ipsec.EncapsulateWithNextHeaderInto(nil, flow.outSA, seq, info.payload, info.nextHeader)
	if err != nil {
		t.transformErrors.Add(1)
		return nil, true, err
	}
	out, err := replaceIPPayload(packet, info, ipProtoESP, espPayload)
	if err != nil {
		t.transformErrors.Add(1)
		return nil, true, err
	}
	t.outboundPackets.Add(1)
	return out, true, nil
}

func (t *Transport) TransformInbound(packet []byte) ([]byte, bool, error) {
	if t == nil {
		return nil, false, errors.New("ipsec3gpp: nil transport")
	}
	info, err := parseIPPacket(packet)
	if err != nil {
		t.transformErrors.Add(1)
		return nil, false, err
	}
	if info.nextHeader != ipProtoESP || !ipEqual(info.srcIP, t.policy.RemoteIP) || !ipEqual(info.dstIP, t.policy.LocalIP) {
		t.passthroughPackets.Add(1)
		return cloneBytes(packet), false, nil
	}
	if len(info.payload) < 8 {
		t.transformErrors.Add(1)
		return nil, true, errors.New("ipsec3gpp: ESP payload too short")
	}
	spi := binary.BigEndian.Uint32(info.payload[:4])
	flow := t.inbound[spi]
	if flow == nil {
		return nil, true, fmt.Errorf("%w: 0x%08x", ErrInboundSPIUnavailable, spi)
	}
	plain, nextHeader, err := ipsec.DecapsulateWithNextHeaderInto(nil, flow.inSA, info.payload)
	if err != nil {
		t.transformErrors.Add(1)
		return nil, true, err
	}
	out, err := replaceIPPayload(packet, info, nextHeader, plain)
	if err != nil {
		t.transformErrors.Add(1)
		return nil, true, err
	}
	t.inboundPackets.Add(1)
	return out, true, nil
}

func (t *Transport) Stats() TransportStats {
	if t == nil {
		return TransportStats{}
	}
	return TransportStats{
		OutboundPackets:    t.outboundPackets.Load(),
		InboundPackets:     t.inboundPackets.Load(),
		PassthroughPackets: t.passthroughPackets.Load(),
		TransformErrors:    t.transformErrors.Load(),
	}
}

func (t *Transport) matchOutbound(info ipPacketInfo) *transportFlow {
	if t == nil || info.fragmented || (info.nextHeader != ipProtoUDP && info.nextHeader != ipProtoTCP) {
		return nil
	}
	if !ipEqual(info.srcIP, t.policy.LocalIP) || !ipEqual(info.dstIP, t.policy.RemoteIP) {
		return nil
	}
	for i := range t.outbound {
		flow := &t.outbound[i]
		if info.srcPort == flow.localPort && info.dstPort == flow.remotePort {
			return flow
		}
	}
	return nil
}

func newTransportFlow(policy FlowPolicy, replay int) (transportFlow, error) {
	if err := validateFlowPolicy(policy); err != nil {
		return transportFlow{}, err
	}
	outSA, err := newSAForFlow(policy.OutboundSPI, policy, replay, false)
	if err != nil {
		return transportFlow{}, err
	}
	inSA, err := newSAForFlow(policy.InboundSPI, policy, replay, true)
	if err != nil {
		return transportFlow{}, err
	}
	return transportFlow{
		outboundSPI: policy.OutboundSPI,
		inboundSPI:  policy.InboundSPI,
		localPort:   policy.LocalPort,
		remotePort:  policy.RemotePort,
		outSA:       outSA,
		inSA:        inSA,
	}, nil
}

func newSAForFlow(spi uint32, policy FlowPolicy, replay int, inbound bool) (*ipsec.SecurityAssociation, error) {
	authKey, encKey, err := DeriveSecureChannelKeys(policy.CK, policy.IK, policy.AuthAlg, policy.EncAlg)
	if err != nil {
		return nil, err
	}
	encAlg, err := espEncAlgLabel(policy.EncAlg)
	if err != nil {
		return nil, err
	}
	authAlg, err := espAuthAlgLabel(policy.AuthAlg)
	if err != nil {
		return nil, err
	}
	sa := ipsec.NewSecurityAssociationCBC(spi, encAlg, encKey, authAlg, authKey)
	if inbound {
		sa.ReplayWindow = ipsec.NewAntiReplayWindow(replay)
	}
	return sa, nil
}

func espEncAlgLabel(alg string) (string, error) {
	switch normalizeEncAlg(alg) {
	case "aes-cbc":
		return "aes-cbc", nil
	case "null":
		return "null", nil
	case "3des-cbc":
		return "3des-cbc", nil
	default:
		return "", fmt.Errorf("ipsec3gpp: unsupported encryption algorithm %q", alg)
	}
}

func espAuthAlgLabel(alg string) (string, error) {
	switch normalizeAuthAlg(alg) {
	case "hmac-sha-1-96":
		return "hmac-sha1-96", nil
	case "hmac-md5-96":
		return "hmac-md5-96", nil
	default:
		return "", fmt.Errorf("ipsec3gpp: unsupported authentication algorithm %q", alg)
	}
}

func parseIPPacket(packet []byte) (ipPacketInfo, error) {
	if len(packet) == 0 {
		return ipPacketInfo{}, errors.New("ipsec3gpp: empty IP packet")
	}
	switch packet[0] >> 4 {
	case 4:
		return parseIPv4Packet(packet)
	case 6:
		return parseIPv6Packet(packet)
	default:
		return ipPacketInfo{}, errors.New("ipsec3gpp: unsupported IP version")
	}
}

func parseIPv4Packet(packet []byte) (ipPacketInfo, error) {
	if len(packet) < 20 {
		return ipPacketInfo{}, errors.New("ipsec3gpp: IPv4 packet too short")
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < 20 || len(packet) < ihl {
		return ipPacketInfo{}, errors.New("ipsec3gpp: invalid IPv4 header length")
	}
	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen < ihl || len(packet) < totalLen {
		return ipPacketInfo{}, errors.New("ipsec3gpp: invalid IPv4 total length")
	}
	flagsFrag := binary.BigEndian.Uint16(packet[6:8])
	info := ipPacketInfo{
		version:          4,
		payloadOffset:    ihl,
		nextHeaderOffset: 9,
		nextHeader:       packet[9],
		srcIP:            cloneIP(net.IP(packet[12:16])),
		dstIP:            cloneIP(net.IP(packet[16:20])),
		payload:          packet[ihl:totalLen],
		fragmented:       flagsFrag&0x3fff != 0,
	}
	fillTransportPorts(&info)
	return info, nil
}

func parseIPv6Packet(packet []byte) (ipPacketInfo, error) {
	if len(packet) < 40 {
		return ipPacketInfo{}, errors.New("ipsec3gpp: IPv6 packet too short")
	}
	payloadLen := int(binary.BigEndian.Uint16(packet[4:6]))
	totalLen := 40 + payloadLen
	if len(packet) < totalLen {
		return ipPacketInfo{}, errors.New("ipsec3gpp: invalid IPv6 payload length")
	}
	payloadOffset, nextHeader, nextHeaderOffset, fragmented, err := parseIPv6ExtensionHeaders(packet[:totalLen])
	if err != nil {
		return ipPacketInfo{}, err
	}
	info := ipPacketInfo{
		version:          6,
		payloadOffset:    payloadOffset,
		nextHeaderOffset: nextHeaderOffset,
		nextHeader:       nextHeader,
		srcIP:            cloneIP(net.IP(packet[8:24])),
		dstIP:            cloneIP(net.IP(packet[24:40])),
		payload:          packet[payloadOffset:totalLen],
		fragmented:       fragmented,
	}
	fillTransportPorts(&info)
	return info, nil
}

func parseIPv6ExtensionHeaders(packet []byte) (payloadOffset int, nextHeader byte, nextHeaderOffset int, fragmented bool, err error) {
	offset := 40
	next := packet[6]
	nextOffset := 6
	for isIPv6ExtensionHeader(next) {
		if offset >= len(packet) {
			return 0, 0, 0, false, errors.New("ipsec3gpp: invalid IPv6 extension header")
		}
		switch next {
		case 44:
			if offset+8 > len(packet) {
				return 0, 0, 0, false, errors.New("ipsec3gpp: invalid IPv6 fragment header")
			}
			next = packet[offset]
			nextOffset = offset
			offset += 8
			fragmented = true
			return offset, next, nextOffset, fragmented, nil
		case 51:
			if offset+2 > len(packet) {
				return 0, 0, 0, false, errors.New("ipsec3gpp: invalid IPv6 AH header")
			}
			headerLen := (int(packet[offset+1]) + 2) * 4
			if headerLen <= 0 || offset+headerLen > len(packet) {
				return 0, 0, 0, false, errors.New("ipsec3gpp: invalid IPv6 AH length")
			}
			next = packet[offset]
			nextOffset = offset
			offset += headerLen
		default:
			if offset+2 > len(packet) {
				return 0, 0, 0, false, errors.New("ipsec3gpp: invalid IPv6 extension header")
			}
			headerLen := (int(packet[offset+1]) + 1) * 8
			if headerLen <= 0 || offset+headerLen > len(packet) {
				return 0, 0, 0, false, errors.New("ipsec3gpp: invalid IPv6 extension length")
			}
			next = packet[offset]
			nextOffset = offset
			offset += headerLen
		}
	}
	return offset, next, nextOffset, fragmented, nil
}

func isIPv6ExtensionHeader(next byte) bool {
	switch next {
	case 0, 43, 44, 51, 60:
		return true
	default:
		return false
	}
}

func fillTransportPorts(info *ipPacketInfo) {
	if info == nil || info.fragmented || (info.nextHeader != ipProtoUDP && info.nextHeader != ipProtoTCP) || len(info.payload) < 4 {
		return
	}
	info.srcPort = int(binary.BigEndian.Uint16(info.payload[0:2]))
	info.dstPort = int(binary.BigEndian.Uint16(info.payload[2:4]))
}

func replaceIPPayload(packet []byte, info ipPacketInfo, nextHeader byte, payload []byte) ([]byte, error) {
	if info.payloadOffset < 0 || info.payloadOffset > len(packet) {
		return nil, errors.New("ipsec3gpp: invalid IP payload offset")
	}
	outLen := info.payloadOffset + len(payload)
	out := make([]byte, outLen)
	copy(out, packet[:info.payloadOffset])
	copy(out[info.payloadOffset:], payload)
	switch info.version {
	case 4:
		if outLen > 0xffff {
			return nil, errors.New("ipsec3gpp: IPv4 packet too large")
		}
		binary.BigEndian.PutUint16(out[2:4], uint16(outLen))
		out[9] = nextHeader
		out[10], out[11] = 0, 0
		binary.BigEndian.PutUint16(out[10:12], ipv4HeaderChecksum(out[:info.payloadOffset]))
	case 6:
		if outLen-40 > 0xffff {
			return nil, errors.New("ipsec3gpp: IPv6 payload too large")
		}
		binary.BigEndian.PutUint16(out[4:6], uint16(outLen-40))
		if info.nextHeaderOffset < 0 || info.nextHeaderOffset >= len(out) {
			return nil, errors.New("ipsec3gpp: invalid IPv6 next-header offset")
		}
		out[info.nextHeaderOffset] = nextHeader
	default:
		return nil, errors.New("ipsec3gpp: unsupported IP version")
	}
	return out, nil
}

func ipv4HeaderChecksum(header []byte) uint16 {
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

func ipEqual(a, b net.IP) bool {
	if len(a) == 0 || len(b) == 0 {
		return len(a) == 0 && len(b) == 0
	}
	if a4, b4 := a.To4(), b.To4(); a4 != nil && b4 != nil {
		return net.IP(a4).Equal(net.IP(b4))
	}
	a16, b16 := a.To16(), b.To16()
	return a16 != nil && b16 != nil && a.To4() == nil && b.To4() == nil && net.IP(a16).Equal(net.IP(b16))
}
