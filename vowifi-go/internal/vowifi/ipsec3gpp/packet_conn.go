package ipsec3gpp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const defaultPacketConnMTU = 1280

var ipv4IDCounter atomic.Uint32
var ipv6IDCounter atomic.Uint32

type PacketEndpoint interface {
	WritePacket(context.Context, []byte) error
	ReadPacket(context.Context) ([]byte, error)
}

type PacketObservation struct {
	Direction   string
	Network     string
	Source      string
	Destination string
	Payload     []byte
	Timestamp   time.Time
}

type PacketObserver func(PacketObservation)

type PacketConnConfig struct {
	Endpoint   PacketEndpoint
	LocalIP    net.IP
	LocalPort  int
	RemoteIP   net.IP
	RemotePort int
	Transport  *Transport
	Observer   PacketObserver
}

type PacketConn struct {
	endpoint PacketEndpoint
	local    *net.UDPAddr
	remote   *net.UDPAddr

	ctx    context.Context
	cancel context.CancelFunc

	transformMu sync.RWMutex
	transform   *Transport
	observer    PacketObserver

	reassemblyMu sync.Mutex
	reassembly   map[ipv4FragmentKey]*ipv4FragmentSet
	reassembly6  map[ipv6FragmentKey]*ipv6FragmentSet

	deadlineMu    sync.RWMutex
	readDeadline  time.Time
	writeDeadline time.Time
}

func NewPacketConn(cfg PacketConnConfig) (*PacketConn, error) {
	if cfg.Endpoint == nil {
		return nil, errors.New("ipsec3gpp: packet endpoint unavailable")
	}
	localIP := normalizePacketConnIP(cfg.LocalIP)
	remoteIP := normalizePacketConnIP(cfg.RemoteIP)
	if localIP == nil || remoteIP == nil {
		return nil, errors.New("ipsec3gpp: packet conn local/remote IP unavailable")
	}
	if localIP.To4() == nil && localIP.To16() == nil {
		return nil, fmt.Errorf("ipsec3gpp: invalid local IP %q", cfg.LocalIP)
	}
	if remoteIP.To4() == nil && remoteIP.To16() == nil {
		return nil, fmt.Errorf("ipsec3gpp: invalid remote IP %q", cfg.RemoteIP)
	}
	localPort := cfg.LocalPort
	if localPort <= 0 {
		localPort = 5060
	}
	remotePort := cfg.RemotePort
	if remotePort <= 0 {
		remotePort = 5060
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &PacketConn{
		endpoint:  cfg.Endpoint,
		local:     &net.UDPAddr{IP: localIP, Port: localPort},
		remote:    &net.UDPAddr{IP: remoteIP, Port: remotePort},
		ctx:       ctx,
		cancel:    cancel,
		transform: cfg.Transport,
		observer:  cfg.Observer,
	}, nil
}

func (c *PacketConn) SetTransport(t *Transport) {
	if c == nil {
		return
	}
	c.transformMu.Lock()
	c.transform = t
	c.transformMu.Unlock()
}

func (c *PacketConn) Transport() *Transport {
	if c == nil {
		return nil
	}
	c.transformMu.RLock()
	defer c.transformMu.RUnlock()
	return c.transform
}

func (c *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if c == nil {
		return 0, nil, net.ErrClosed
	}
	for {
		ctx, cancel := c.contextWithDeadline(true)
		packet, err := c.endpoint.ReadPacket(ctx)
		cancel()
		if err != nil {
			if c.ctx.Err() != nil {
				return 0, nil, net.ErrClosed
			}
			return 0, nil, err
		}
		packet, complete, err := c.reassembleInbound(packet)
		if err != nil || !complete {
			continue
		}
		if t := c.Transport(); t != nil {
			transformed, _, err := t.TransformInbound(packet)
			if err != nil {
				continue
			}
			packet = transformed
		}
		payload, src, dst, ok := udpPayloadFromIPPacket(packet)
		if !ok || !udpAddrMatches(dst, c.local) || !udpAddrMatches(src, c.remote) {
			continue
		}
		c.observePacket("INBOUND", src, dst, payload)
		n := copy(b, payload)
		return n, src, nil
	}
}

func (c *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c == nil {
		return 0, net.ErrClosed
	}
	remote, err := c.resolveRemoteAddr(addr)
	if err != nil {
		return 0, err
	}
	packet, err := buildUDPPacket(c.local, remote, b)
	if err != nil {
		return 0, err
	}
	if t := c.Transport(); t != nil {
		transformed, _, err := t.TransformOutbound(packet)
		if err != nil {
			return 0, err
		}
		packet = transformed
	}
	packets, err := fragmentIPPacket(packet, defaultPacketConnMTU)
	if err != nil {
		return 0, err
	}
	ctx, cancel := c.contextWithDeadline(false)
	defer cancel()
	for _, packet := range packets {
		if err := c.endpoint.WritePacket(ctx, packet); err != nil {
			if c.ctx.Err() != nil {
				return 0, net.ErrClosed
			}
			return 0, err
		}
	}
	c.observePacket("OUTBOUND", c.local, remote, b)
	return len(b), nil
}

func (c *PacketConn) observePacket(direction string, source, destination *net.UDPAddr, payload []byte) {
	if c == nil || c.observer == nil {
		return
	}
	observation := PacketObservation{
		Direction:   direction,
		Network:     "UDP",
		Source:      udpAddrString(source),
		Destination: udpAddrString(destination),
		Payload:     cloneBytes(payload),
		Timestamp:   time.Now().UTC(),
	}
	// Diagnostics must never interrupt SIP delivery, even if an injected
	// observer is faulty.
	func() {
		defer func() { _ = recover() }()
		c.observer(observation)
	}()
}

func udpAddrString(addr *net.UDPAddr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

func (c *PacketConn) Close() error {
	if c == nil {
		return nil
	}
	c.cancel()
	return nil
}

func (c *PacketConn) LocalAddr() net.Addr {
	if c == nil || c.local == nil {
		return nil
	}
	return cloneUDPAddr(c.local)
}

func (c *PacketConn) SetDeadline(t time.Time) error {
	if c == nil {
		return net.ErrClosed
	}
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	return nil
}

func (c *PacketConn) SetReadDeadline(t time.Time) error {
	if c == nil {
		return net.ErrClosed
	}
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.deadlineMu.Unlock()
	return nil
}

func (c *PacketConn) SetWriteDeadline(t time.Time) error {
	if c == nil {
		return net.ErrClosed
	}
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	return nil
}

func (c *PacketConn) contextWithDeadline(read bool) (context.Context, context.CancelFunc) {
	c.deadlineMu.RLock()
	deadline := c.writeDeadline
	if read {
		deadline = c.readDeadline
	}
	c.deadlineMu.RUnlock()
	if deadline.IsZero() {
		return c.ctx, func() {}
	}
	return context.WithDeadline(c.ctx, deadline)
}

func (c *PacketConn) resolveRemoteAddr(addr net.Addr) (*net.UDPAddr, error) {
	if addr == nil {
		return cloneUDPAddr(c.remote), nil
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil {
			return cloneUDPAddr(c.remote), nil
		}
		out := cloneUDPAddr(a)
		if out.IP == nil {
			out.IP = cloneIP(c.remote.IP)
		}
		if out.Port == 0 {
			out.Port = c.remote.Port
		}
		return out, nil
	default:
		udp, err := net.ResolveUDPAddr("udp", addr.String())
		if err != nil {
			return nil, err
		}
		return udp, nil
	}
}

func (c *PacketConn) reassembleInbound(packet []byte) ([]byte, bool, error) {
	if c == nil {
		return nil, false, net.ErrClosed
	}
	out, fragmented, err := c.reassembleIPv4(packet)
	if err != nil {
		return nil, false, err
	}
	if fragmented {
		return out, out != nil, nil
	}
	out, fragmented, err = c.reassembleIPv6(packet)
	if err != nil {
		return nil, false, err
	}
	if fragmented {
		return out, out != nil, nil
	}
	return packet, true, nil
}

func buildUDPPacket(local, remote *net.UDPAddr, payload []byte) ([]byte, error) {
	if local == nil || remote == nil || local.IP == nil || remote.IP == nil {
		return nil, errors.New("ipsec3gpp: UDP packet local/remote address unavailable")
	}
	if local4, remote4 := local.IP.To4(), remote.IP.To4(); local4 != nil && remote4 != nil {
		return buildIPv4UDPPacket(local4, local.Port, remote4, remote.Port, payload), nil
	}
	local16, remote16 := local.IP.To16(), remote.IP.To16()
	if local16 == nil || remote16 == nil || local.IP.To4() != nil || remote.IP.To4() != nil {
		return nil, errors.New("ipsec3gpp: UDP packet IP family mismatch")
	}
	return buildIPv6UDPPacket(local16, local.Port, remote16, remote.Port, payload), nil
}

func buildIPv4UDPPacket(srcIP net.IP, srcPort int, dstIP net.IP, dstPort int, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	out := make([]byte, totalLen)
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(out[4:6], nextIPv4ID())
	out[8] = 64
	out[9] = ipProtoUDP
	copy(out[12:16], srcIP.To4())
	copy(out[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(out[10:12], ipv4HeaderChecksum(out[:20]))
	writeUDPHeader(out[20:], srcPort, dstPort, payload)
	binary.BigEndian.PutUint16(out[26:28], udpChecksumIPv4(srcIP.To4(), dstIP.To4(), out[20:]))
	return out
}

func nextIPv4ID() uint16 {
	id := uint16(ipv4IDCounter.Add(1))
	if id == 0 {
		id = uint16(ipv4IDCounter.Add(1))
	}
	return id
}

func buildIPv6UDPPacket(srcIP net.IP, srcPort int, dstIP net.IP, dstPort int, payload []byte) []byte {
	udpLen := 8 + len(payload)
	out := make([]byte, 40+udpLen)
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:6], uint16(udpLen))
	out[6] = ipProtoUDP
	out[7] = 64
	copy(out[8:24], srcIP.To16())
	copy(out[24:40], dstIP.To16())
	writeUDPHeader(out[40:], srcPort, dstPort, payload)
	binary.BigEndian.PutUint16(out[46:48], udpChecksumIPv6(srcIP.To16(), dstIP.To16(), out[40:]))
	return out
}

func writeUDPHeader(udp []byte, srcPort int, dstPort int, payload []byte) {
	binary.BigEndian.PutUint16(udp[0:2], uint16(srcPort))
	binary.BigEndian.PutUint16(udp[2:4], uint16(dstPort))
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
}

func udpPayloadFromIPPacket(packet []byte) ([]byte, *net.UDPAddr, *net.UDPAddr, bool) {
	info, err := parseIPPacket(packet)
	if err != nil || info.nextHeader != ipProtoUDP || len(info.payload) < 8 {
		return nil, nil, nil, false
	}
	udpLen := int(binary.BigEndian.Uint16(info.payload[4:6]))
	if udpLen < 8 || udpLen > len(info.payload) {
		return nil, nil, nil, false
	}
	src := &net.UDPAddr{IP: cloneIP(info.srcIP), Port: int(binary.BigEndian.Uint16(info.payload[0:2]))}
	dst := &net.UDPAddr{IP: cloneIP(info.dstIP), Port: int(binary.BigEndian.Uint16(info.payload[2:4]))}
	return info.payload[8:udpLen], src, dst, true
}

func udpChecksumIPv4(srcIP, dstIP net.IP, udp []byte) uint16 {
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], srcIP.To4())
	copy(pseudo[4:8], dstIP.To4())
	pseudo[9] = ipProtoUDP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udp)))
	return finishChecksum(checksumAdd(checksumAdd(0, pseudo), udp))
}

func udpChecksumIPv6(srcIP, dstIP net.IP, udp []byte) uint16 {
	pseudo := make([]byte, 40)
	copy(pseudo[0:16], srcIP.To16())
	copy(pseudo[16:32], dstIP.To16())
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(udp)))
	pseudo[39] = ipProtoUDP
	return finishChecksum(checksumAdd(checksumAdd(0, pseudo), udp))
}

func checksumAdd(sum uint32, b []byte) uint32 {
	limit := len(b)
	if limit%2 != 0 {
		limit--
	}
	for i := 0; i < limit; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 != 0 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func finishChecksum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	out := ^uint16(sum)
	if out == 0 {
		return 0xffff
	}
	return out
}

func udpAddrMatches(got, want *net.UDPAddr) bool {
	if got == nil || want == nil {
		return false
	}
	if want.Port != 0 && got.Port != want.Port {
		return false
	}
	if want.IP == nil || want.IP.IsUnspecified() {
		return true
	}
	return ipEqual(got.IP, want.IP)
}

func cloneUDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	return &net.UDPAddr{IP: cloneIP(addr.IP), Port: addr.Port, Zone: addr.Zone}
}

func normalizePacketConnIP(ip net.IP) net.IP {
	if ip4 := ip.To4(); ip4 != nil {
		return cloneIP(ip4)
	}
	if ip16 := ip.To16(); ip16 != nil {
		return cloneIP(ip16)
	}
	return nil
}
