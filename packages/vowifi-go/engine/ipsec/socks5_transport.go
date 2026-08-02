package ipsec

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	proxytransport "github.com/iniwex5/vowifi-go/transport/socks5"
)

type Socks5Transport struct {
	Config Socks5Config

	peerMu sync.RWMutex
	peer   proxytransport.Address
	peers  []proxytransport.Address
	next   int
	pinned bool

	mu          sync.RWMutex
	association *proxytransport.Association
	dnsServer   proxytransport.Address
	terminal    error
	started     bool
	stopped     bool

	ikePackets chan Packet
	espPackets chan Packet
	done       chan struct{}
	stopOnce   sync.Once
	finishOnce sync.Once
	wg         sync.WaitGroup
	cancel     context.CancelFunc

	receivedIKE uint64
	receivedESP uint64
	receivedUDP uint64
	rejectedUDP uint64
	droppedIKE  uint64
	droppedESP  uint64
	sentIKE     uint64
	sentESP     uint64
}

func NewSocks5Transport(cfg Socks5Config, remoteAddr string) (*Socks5Transport, error) {
	peer, err := proxytransport.ParseAddress(remoteAddr, 500)
	if err != nil {
		return nil, fmt.Errorf("parse ePDG address: %w", err)
	}
	return &Socks5Transport{
		Config:     cfg,
		peer:       peer,
		peers:      []proxytransport.Address{peer},
		ikePackets: make(chan Packet, 16),
		espPackets: make(chan Packet, 16),
		done:       make(chan struct{}),
	}, nil
}

func (t *Socks5Transport) Start(ctx context.Context) error {
	if t == nil {
		return errors.New("nil SOCKS5 transport")
	}
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return net.ErrClosed
	}
	if t.started {
		err := t.terminal
		association := t.association
		t.mu.Unlock()
		if err != nil {
			return err
		}
		if association == nil {
			return errors.New("SOCKS5 transport start already in progress")
		}
		return nil
	}
	t.started = true
	t.mu.Unlock()

	association, err := t.dialAssociation(ctx)
	if err != nil {
		t.setTerminal(err)
		t.finish()
		return err
	}

	t.peerMu.RLock()
	peer := t.peer
	t.peerMu.RUnlock()
	if net.ParseIP(strings.Trim(peer.Host, "[]")) == nil {
		resolved, resolveErr := proxytransport.Resolve(ctx, association, peer.Host, t.Config.DNSServers)
		if resolveErr != nil {
			_ = association.Close()
			t.setTerminal(resolveErr)
			t.finish()
			return resolveErr
		}
		peers := make([]proxytransport.Address, 0, len(resolved.All))
		seen := make(map[string]struct{}, len(resolved.All))
		for _, ip := range resolved.All {
			if ip == nil {
				continue
			}
			candidate := proxytransport.Address{Host: ip.String(), Port: peer.Port}
			if _, ok := seen[candidate.String()]; ok {
				continue
			}
			seen[candidate.String()] = struct{}{}
			peers = append(peers, candidate)
		}
		if len(peers) == 0 {
			peers = append(peers, proxytransport.Address{Host: resolved.IP.String(), Port: peer.Port})
		}
		t.setPeers(peers)
		t.mu.Lock()
		t.dnsServer = resolved.Server
		t.mu.Unlock()

		// Keep resolver traffic out of the long-lived IKE/ESP association. Some
		// SOCKS5 relays bind a UDP association's outbound mapping to its first
		// destination; reusing the DNS mapping for ePDG traffic then blackholes IKE.
		// A fresh association also prevents delayed DNS replies from entering the
		// IKE/ESP demultiplexer.
		_ = association.Close()
		association, err = t.dialAssociation(ctx)
		if err != nil {
			t.setTerminal(err)
			t.finish()
			return err
		}
	}

	loopCtx, cancel := context.WithCancel(context.Background())
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		cancel()
		_ = association.Close()
		return net.ErrClosed
	}
	t.association = association
	t.cancel = cancel
	t.wg.Add(1)
	t.mu.Unlock()
	go t.readLoop(loopCtx)
	return nil
}

func (t *Socks5Transport) dialAssociation(ctx context.Context) (*proxytransport.Association, error) {
	return proxytransport.DialUDP(ctx, proxytransport.Config{
		Addr:     t.Config.Addr,
		Username: t.Config.Username,
		Password: t.Config.Password,
	})
}

func (t *Socks5Transport) Stop() error {
	if t == nil {
		return nil
	}
	t.stopOnce.Do(func() {
		t.mu.Lock()
		t.stopped = true
		cancel := t.cancel
		association := t.association
		t.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if association != nil {
			_ = association.Close()
		}
		t.wg.Wait()
		t.finish()
	})
	return nil
}

func (t *Socks5Transport) SendIKE(data []byte) error {
	peer, association, err := t.sendState(true)
	if err != nil {
		return err
	}
	if err := association.SendTo(peer, prepareIKEUDPPayload(data, peer.Port)); err != nil {
		t.fail(err)
		return err
	}
	atomic.AddUint64(&t.sentIKE, 1)
	return nil
}

func (t *Socks5Transport) SendESP(data []byte) error {
	peer, association, err := t.sendState(false)
	if err != nil {
		return err
	}
	if err := association.SendTo(peer, data); err != nil {
		t.fail(err)
		return err
	}
	atomic.AddUint64(&t.sentESP, 1)
	return nil
}

func (t *Socks5Transport) SendNATKeepalive() error {
	peer, association, err := t.sendState(false)
	if err != nil {
		return err
	}
	if err := association.SendTo(peer, []byte{NATKeepaliveByte}); err != nil {
		t.fail(err)
		return err
	}
	return nil
}

func (t *Socks5Transport) ReceiveIKE(ctx context.Context) (Packet, error) {
	return receiveTransportPacket(ctx, t.done, t.ikePackets, t.Err)
}

func (t *Socks5Transport) ReceiveESP(ctx context.Context) (Packet, error) {
	return receiveTransportPacket(ctx, t.done, t.espPackets, t.Err)
}

func (t *Socks5Transport) SetRemotePort(port int) {
	if t == nil || port <= 0 || port > 65535 {
		return
	}
	t.peerMu.Lock()
	t.peer.Port = port
	if !t.pinned {
		for i := range t.peers {
			t.peers[i].Port = port
		}
	}
	t.peerMu.Unlock()
}

func (t *Socks5Transport) LocalIP() net.IP {
	if a := t.associationSnapshot(); a != nil {
		if local := a.LocalAddr(); local != nil {
			return append(net.IP(nil), local.IP...)
		}
	}
	return nil
}

func (t *Socks5Transport) LocalPort() int {
	if a := t.associationSnapshot(); a != nil {
		if local := a.LocalAddr(); local != nil {
			return local.Port
		}
	}
	return 0
}

func (t *Socks5Transport) RemoteIP() net.IP {
	if t == nil {
		return nil
	}
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	return append(net.IP(nil), net.ParseIP(strings.Trim(t.peer.Host, "[]"))...)
}

func (t *Socks5Transport) RemotePort() int {
	if t == nil {
		return 0
	}
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	return t.peer.Port
}

func (t *Socks5Transport) Stats() map[string]any {
	stats := map[string]any{
		"mode":         string(TransportModeSOCKS5),
		"proxy_id":     t.Config.ID,
		"proxy_addr":   t.Config.Addr,
		"local":        net.JoinHostPort(t.LocalIP().String(), fmt.Sprint(t.LocalPort())),
		"remote":       net.JoinHostPort(t.RemoteIP().String(), fmt.Sprint(t.RemotePort())),
		"received_ike": atomic.LoadUint64(&t.receivedIKE),
		"received_esp": atomic.LoadUint64(&t.receivedESP),
		"received_udp": atomic.LoadUint64(&t.receivedUDP),
		"rejected_udp": atomic.LoadUint64(&t.rejectedUDP),
		"dropped_ike":  atomic.LoadUint64(&t.droppedIKE),
		"dropped_esp":  atomic.LoadUint64(&t.droppedESP),
		"sent_ike":     atomic.LoadUint64(&t.sentIKE),
		"sent_esp":     atomic.LoadUint64(&t.sentESP),
	}
	t.peerMu.RLock()
	candidates := make([]string, 0, len(t.peers))
	for _, peer := range t.peers {
		candidates = append(candidates, peer.String())
	}
	stats["remote_candidates"] = candidates
	stats["remote_pinned"] = t.pinned
	t.peerMu.RUnlock()
	if association := t.associationSnapshot(); association != nil {
		if relay := association.RelayAddr(); relay != nil {
			stats["relay"] = relay.String()
		}
	}
	t.mu.RLock()
	if t.dnsServer.Valid() {
		stats["dns_server"] = t.dnsServer.String()
	}
	if t.terminal != nil {
		stats["error"] = t.terminal.Error()
	}
	t.mu.RUnlock()
	return stats
}

func (t *Socks5Transport) Err() error {
	if t == nil {
		return net.ErrClosed
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.terminal
}

func (t *Socks5Transport) readLoop(ctx context.Context) {
	defer t.wg.Done()
	defer t.finish()
	association := t.associationSnapshot()
	if association == nil {
		t.setTerminal(errors.New("SOCKS5 association unavailable"))
		return
	}
	for {
		remote, data, err := association.ReceiveFrom(ctx)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				t.setTerminal(err)
			}
			return
		}
		atomic.AddUint64(&t.receivedUDP, 1)
		if isNATKeepalivePayload(data) {
			continue
		}
		if ike, ok := parseIKEPayload(data); ok {
			if !t.pinPeer(remote) {
				atomic.AddUint64(&t.rejectedUDP, 1)
				continue
			}
			t.deliver(Packet{Addr: remoteUDPAddr(remote), Data: ike}, t.ikePackets, &t.receivedIKE, &t.droppedIKE)
			continue
		}
		if !t.updatePinnedPeer(remote) {
			atomic.AddUint64(&t.rejectedUDP, 1)
			continue
		}
		esp := data
		if len(data) >= NonESPMarkerSize && data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 0 {
			esp = data[NonESPMarkerSize:]
		}
		t.deliver(Packet{Addr: remoteUDPAddr(remote), Data: esp}, t.espPackets, &t.receivedESP, &t.droppedESP)
	}
}

func (t *Socks5Transport) deliver(packet Packet, channel chan Packet, received, dropped *uint64) {
	select {
	case channel <- packet:
		atomic.AddUint64(received, 1)
	default:
		atomic.AddUint64(dropped, 1)
	}
}

func (t *Socks5Transport) sendState(rotate bool) (proxytransport.Address, *proxytransport.Association, error) {
	if t == nil {
		return proxytransport.Address{}, nil, net.ErrClosed
	}
	select {
	case <-t.done:
		return proxytransport.Address{}, nil, firstTransportError(t.Err(), net.ErrClosed)
	default:
	}
	association := t.associationSnapshot()
	if association == nil {
		return proxytransport.Address{}, nil, errors.New("SOCKS5 association not started")
	}
	if rotate {
		return t.nextPeer(), association, nil
	}
	return t.peerSnapshot(), association, nil
}

func (t *Socks5Transport) associationSnapshot() *proxytransport.Association {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.association
}

func (t *Socks5Transport) peerSnapshot() proxytransport.Address {
	t.peerMu.RLock()
	defer t.peerMu.RUnlock()
	return t.peer
}

func (t *Socks5Transport) setPeers(peers []proxytransport.Address) {
	if t == nil || len(peers) == 0 {
		return
	}
	t.peerMu.Lock()
	t.peers = append(t.peers[:0], peers...)
	t.peer = t.peers[0]
	t.next = 0
	t.pinned = false
	t.peerMu.Unlock()
}

// nextPeer rotates IKE retransmissions across all DNS answers until one ePDG
// responds. Once readLoop pins a responder, every later IKE/ESP packet stays on
// that endpoint so one IKE SA can never straddle multiple ePDGs.
func (t *Socks5Transport) nextPeer() proxytransport.Address {
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	if !t.pinned && len(t.peers) > 0 {
		t.peer = t.peers[t.next%len(t.peers)]
		t.next = (t.next + 1) % len(t.peers)
	}
	return t.peer
}

func (t *Socks5Transport) pinPeer(remote proxytransport.Address) bool {
	remoteIP := net.ParseIP(strings.Trim(remote.Host, "[]"))
	if remoteIP == nil {
		return false
	}
	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	if t.pinned {
		peerIP := net.ParseIP(strings.Trim(t.peer.Host, "[]"))
		if peerIP == nil || !remoteIP.Equal(peerIP) {
			return false
		}
		if remote.Port > 0 {
			t.peer.Port = remote.Port
		}
		return true
	}
	for _, candidate := range t.peers {
		candidateIP := net.ParseIP(strings.Trim(candidate.Host, "[]"))
		if candidateIP != nil && remoteIP.Equal(candidateIP) {
			t.peer = remote
			t.pinned = true
			return true
		}
	}
	return false
}

func (t *Socks5Transport) updatePinnedPeer(remote proxytransport.Address) bool {
	t.peerMu.RLock()
	pinned := t.pinned
	t.peerMu.RUnlock()
	return pinned && t.pinPeer(remote)
}

func (t *Socks5Transport) setTerminal(err error) {
	if t == nil || err == nil {
		return
	}
	t.mu.Lock()
	if t.terminal == nil {
		t.terminal = err
	}
	t.mu.Unlock()
}

func (t *Socks5Transport) fail(err error) {
	if t == nil || err == nil {
		return
	}
	t.setTerminal(err)
	if association := t.associationSnapshot(); association != nil {
		_ = association.Close()
	}
}

func (t *Socks5Transport) finish() {
	if t == nil {
		return
	}
	t.finishOnce.Do(func() {
		close(t.done)
		close(t.ikePackets)
		close(t.espPackets)
	})
}

func receiveTransportPacket(ctx context.Context, done <-chan struct{}, packets <-chan Packet, terminal func() error) (Packet, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	terminalError := func() error {
		if terminal == nil {
			return nil
		}
		return terminal()
	}
	select {
	case packet, ok := <-packets:
		if !ok {
			return Packet{}, firstTransportError(terminalError(), net.ErrClosed)
		}
		return packet, nil
	case <-done:
		return Packet{}, firstTransportError(terminalError(), net.ErrClosed)
	case <-ctx.Done():
		return Packet{}, ctx.Err()
	}
}

func firstTransportError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func remoteUDPAddr(addr proxytransport.Address) *net.UDPAddr {
	return &net.UDPAddr{IP: net.ParseIP(strings.Trim(addr.Host, "[]")), Port: addr.Port}
}
