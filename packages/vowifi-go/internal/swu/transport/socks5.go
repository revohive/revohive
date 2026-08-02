package transport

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
