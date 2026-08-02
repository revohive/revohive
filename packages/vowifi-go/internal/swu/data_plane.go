package swu

import (
	"context"
	"errors"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"github.com/iniwex5/vowifi-go/internal/ipsec"
	"go.uber.org/zap"
	"net"
	"sync"
	"sync/atomic"
)

type InnerPacketEndpoint interface {
	WritePacket(context.Context, []byte) error
	ReadPacket(context.Context) ([]byte, error)
	Close() error
	Snapshot() InnerPacketSnapshot
}

type InnerPacketSnapshot struct {
	InboundPackets      uint64
	OutboundPackets     uint64
	EncapsulationErrors uint64
	SAMisses            uint64
	SendErrors          uint64
	DecapsulationErrors uint64
	LastInboundLen      uint64
	LastOutboundLen     uint64
}

type dataPlaneRuntimeStats struct {
	inboundPackets      uint64
	outboundPackets     uint64
	encapsulationErrors uint64
	saMisses            uint64
	sendErrors          uint64
	decapsulationErrors uint64
	lastInboundLen      uint64
	lastOutboundLen     uint64
}

// dataPlaneState owns the application-facing inner packet endpoint.
type dataPlaneState struct {
	innerPacketMu sync.RWMutex
	innerPacket   InnerPacketEndpoint
}

type userspaceInnerPacketEndpoint struct {
	session *Session
	inbound chan []byte
	done    chan struct{}
	closeMu sync.RWMutex
	closed  bool
	cancel  context.CancelFunc
	stats   dataPlaneRuntimeStats
}

func (s *Session) EncapsulateESP(payload []byte, nextHeader byte) ([]byte, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	s.mu.RLock()
	sa := s.childSAOut
	s.mu.RUnlock()
	if sa == nil {
		return nil, errors.New("outbound Child SA unavailable")
	}
	return ipsec.EncapsulateWithNextHeader(sa, payload, nextHeader)
}

func (s *Session) DecapsulateESP(packet []byte) ([]byte, byte, error) {
	if s == nil {
		return nil, 0, ErrNotImplemented
	}
	s.mu.RLock()
	sa := s.childSAIn
	s.mu.RUnlock()
	if sa == nil {
		return nil, 0, errors.New("inbound Child SA unavailable")
	}
	return ipsec.DecapsulateWithNextHeader(sa, packet)
}

func (s *Session) SendESP(payload []byte, nextHeader byte) error {
	packet, err := s.EncapsulateESP(payload, nextHeader)
	if err != nil {
		return err
	}
	s.mu.RLock()
	socket := s.socket
	s.mu.RUnlock()
	if socket == nil {
		return errors.New("ESP socket unavailable")
	}
	return socket.SendESP(packet)
}

func (s *Session) ReceiveESP(ctx context.Context) ([]byte, byte, error) {
	if s == nil {
		return nil, 0, ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.RLock()
	socket := s.socket
	s.mu.RUnlock()
	if socket == nil {
		return nil, 0, errors.New("ESP socket unavailable")
	}
	packet, err := socket.ReceiveESP(ctx)
	if err != nil {
		return nil, 0, err
	}
	return s.DecapsulateESP(packet.Data)
}

func (s *Session) InnerPacketEndpoint() InnerPacketEndpoint {
	if s == nil {
		return nil
	}
	s.innerPacketMu.RLock()
	defer s.innerPacketMu.RUnlock()
	return s.innerPacket
}

func (s *Session) startDataPlane(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	s.innerPacketMu.Lock()
	if s.innerPacket != nil {
		s.innerPacketMu.Unlock()
		return nil
	}
	endpoint := newUserspaceInnerPacketEndpoint(s)
	s.innerPacket = endpoint
	s.innerPacketMu.Unlock()
	endpoint.start(ctx)
	s.logUserspaceDataPlaneStarted()
	return nil
}

func (s *Session) stopDataPlane() {
	if s == nil {
		return
	}
	s.innerPacketMu.Lock()
	endpoint := s.innerPacket
	s.innerPacket = nil
	s.innerPacketMu.Unlock()
	if endpoint != nil {
		_ = endpoint.Close()
	}
}

func cloneCPConfig(cfg ikev2.CPConfig) ikev2.CPConfig {
	out := ikev2.CPConfig{
		IPv4Addrs: make([]net.IP, 0, len(cfg.IPv4Addrs)),
		IPv6Addrs: make([]net.IP, 0, len(cfg.IPv6Addrs)),
		DNS:       make([]net.IP, 0, len(cfg.DNS)),
		Raw:       append([]ikev2.CPAttribute(nil), cfg.Raw...),
	}
	for _, ip := range cfg.IPv4Addrs {
		out.IPv4Addrs = append(out.IPv4Addrs, cloneIP(ip))
	}
	for _, ip := range cfg.IPv6Addrs {
		out.IPv6Addrs = append(out.IPv6Addrs, cloneIP(ip))
	}
	for _, ip := range cfg.DNS {
		out.DNS = append(out.DNS, cloneIP(ip))
	}
	return out
}

func sameCPNetworkConfig(left, right ikev2.CPConfig) bool {
	return sameIPSet(left.IPv4Addrs, right.IPv4Addrs) &&
		sameIPSet(left.IPv6Addrs, right.IPv6Addrs) &&
		sameIPSet(left.DNS, right.DNS)
}

func sameIPSet(left, right []net.IP) bool {
	if len(left) != len(right) {
		return false
	}
	matched := make([]bool, len(right))
	for _, candidate := range left {
		found := false
		for i, peer := range right {
			if !matched[i] && candidate.Equal(peer) {
				matched[i] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func cloneIP(ip net.IP) net.IP {
	if len(ip) == 0 {
		return nil
	}
	out := make(net.IP, len(ip))
	copy(out, ip)
	return out
}

func newUserspaceInnerPacketEndpoint(s *Session) *userspaceInnerPacketEndpoint {
	return &userspaceInnerPacketEndpoint{
		session: s,
		inbound: make(chan []byte, 128),
		done:    make(chan struct{}),
	}
}

func (e *userspaceInnerPacketEndpoint) start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	readCtx, cancel := context.WithCancel(ctx)
	e.closeMu.Lock()
	if e.closed {
		e.closeMu.Unlock()
		cancel()
		return
	}
	e.cancel = cancel
	e.closeMu.Unlock()
	go e.readOuterESP(readCtx)
}

func (e *userspaceInnerPacketEndpoint) WritePacket(ctx context.Context, packet []byte) error {
	if e == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.closeMu.RLock()
	if e.closed {
		e.closeMu.RUnlock()
		return context.Canceled
	}
	defer e.closeMu.RUnlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	atomicAddUint64(&e.stats.outboundPackets, 1)
	atomicStoreUint64(&e.stats.lastOutboundLen, uint64(len(packet)))
	err := e.session.SendESP(packet, innerPacketNextHeader(packet))
	if err != nil {
		if errors.Is(err, context.Canceled) {
			atomicAddUint64(&e.stats.saMisses, 1)
		} else {
			atomicAddUint64(&e.stats.encapsulationErrors, 1)
			atomicAddUint64(&e.stats.sendErrors, 1)
		}
		return err
	}
	return nil
}

func (e *userspaceInnerPacketEndpoint) ReadPacket(ctx context.Context) ([]byte, error) {
	if e == nil {
		return nil, ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if e.isClosed() {
		return nil, context.Canceled
	}
	select {
	case packet := <-e.inbound:
		if e.isClosed() {
			return nil, context.Canceled
		}
		return clone(packet), nil
	case <-e.done:
		return nil, context.Canceled
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *userspaceInnerPacketEndpoint) Close() error {
	if e == nil {
		return nil
	}
	e.closeMu.Lock()
	cancel := e.cancel
	e.cancel = nil
	if !e.closed {
		e.closed = true
		close(e.done)
	}
	e.closeMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

func (e *userspaceInnerPacketEndpoint) isClosed() bool {
	if e == nil {
		return true
	}
	e.closeMu.RLock()
	defer e.closeMu.RUnlock()
	return e.closed
}

func (e *userspaceInnerPacketEndpoint) Snapshot() InnerPacketSnapshot {
	if e == nil {
		return InnerPacketSnapshot{}
	}
	return e.stats.innerPacketSnapshot()
}

// OuterTransportStats exposes a point-in-time diagnostic snapshot to consumers
// of the inner endpoint without making the data plane depend on their logging.
func (e *userspaceInnerPacketEndpoint) OuterTransportStats() map[string]any {
	if e == nil || e.session == nil {
		return nil
	}
	return e.session.outerTransportStats()
}

func (e *userspaceInnerPacketEndpoint) readOuterESP(ctx context.Context) {
	for {
		e.session.mu.RLock()
		socket := e.session.socket
		e.session.mu.RUnlock()
		if socket == nil {
			atomicAddUint64(&e.stats.decapsulationErrors, 1)
			return
		}
		pkt, err := socket.ReceiveESP(ctx)
		if err != nil {
			if ctx.Err() == nil && !e.isClosed() {
				atomicAddUint64(&e.stats.decapsulationErrors, 1)
				e.session.logger.Warn("SWu outer ESP transport stopped", zap.Error(err))
				e.session.triggerSessionDown()
			}
			return
		}
		packet, _, err := e.session.DecapsulateESP(pkt.Data)
		if err != nil {
			atomicAddUint64(&e.stats.decapsulationErrors, 1)
			continue
		}
		e.handleOuterESP(packet)
	}
}

func (e *userspaceInnerPacketEndpoint) handleOuterESP(packet []byte) {
	if e == nil {
		return
	}
	atomicStoreUint64(&e.stats.lastInboundLen, uint64(len(packet)))
	out := clone(packet)
	select {
	case e.inbound <- out:
		atomicAddUint64(&e.stats.inboundPackets, 1)
	case <-e.done:
		atomicAddUint64(&e.stats.sendErrors, 1)
	default:
		atomicAddUint64(&e.stats.sendErrors, 1)
	}
}

func (s *Session) encapsulateInnerPacket(packet []byte) ([]byte, error) {
	return s.EncapsulateESP(packet, innerPacketNextHeader(packet))
}

func innerPacketNextHeader(packet []byte) byte {
	if len(packet) == 0 {
		return ipsec.NextHeaderNoNext
	}
	switch packet[0] >> 4 {
	case 4:
		return ipsec.NextHeaderIPv4
	case 6:
		return ipsec.NextHeaderIPv6
	default:
		return ipsec.NextHeaderNoNext
	}
}

func (s *dataPlaneRuntimeStats) innerPacketSnapshot() InnerPacketSnapshot {
	if s == nil {
		return InnerPacketSnapshot{}
	}
	return InnerPacketSnapshot{
		InboundPackets:      atomicLoadUint64(&s.inboundPackets),
		OutboundPackets:     atomicLoadUint64(&s.outboundPackets),
		EncapsulationErrors: atomicLoadUint64(&s.encapsulationErrors),
		SAMisses:            atomicLoadUint64(&s.saMisses),
		SendErrors:          atomicLoadUint64(&s.sendErrors),
		DecapsulationErrors: atomicLoadUint64(&s.decapsulationErrors),
		LastInboundLen:      atomicLoadUint64(&s.lastInboundLen),
		LastOutboundLen:     atomicLoadUint64(&s.lastOutboundLen),
	}
}

func atomicAddUint64(addr *uint64, delta uint64) uint64 {
	return atomic.AddUint64(addr, delta)
}

func atomicStoreUint64(addr *uint64, value uint64) {
	atomic.StoreUint64(addr, value)
}

func atomicLoadUint64(addr *uint64) uint64 {
	return atomic.LoadUint64(addr)
}
