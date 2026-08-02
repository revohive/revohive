package transport

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"

	proxytransport "github.com/iniwex5/vowifi-go/transport/socks5"
)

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
