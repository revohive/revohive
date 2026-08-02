package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
)

type Packet struct {
	Addr *net.UDPAddr
	Data []byte
}

type ESPPacket = Packet

type IKEPacket = Packet

type NetEvent struct {
	Type    string
	Err     error
	Addr    *net.UDPAddr
	Message string
	OldPort int
	NewPort int
}

type SocketManager struct {
	localAddr  *net.UDPAddr
	remoteAddr *net.UDPAddr
	remoteMu   sync.RWMutex
	conn       *net.UDPConn
	ikePackets chan Packet
	espPackets chan Packet
	netEvents  chan NetEvent
	done       chan struct{}
	once       sync.Once
	// Drop/deliver counters, matching the binary's readLoop (0x12f30c0). Sends to
	// the IKE/ESP channels are non-blocking: if the consumer lags the datagram is
	// dropped (and counted) rather than stalling the reader — which would also
	// stall the other traffic class on the shared UDP conn.
	droppedIKE  uint64
	droppedESP  uint64
	receivedESP uint64
	receivedIKE uint64
}

func NewSocketManager(localAddr, remoteAddr string) (*SocketManager, error) {
	laddr, err := net.ResolveUDPAddr("udp", localAddr)
	if err != nil {
		return nil, err
	}
	raddr, err := net.ResolveUDPAddr("udp", remoteAddr)
	if err != nil {
		return nil, err
	}
	return &SocketManager{
		localAddr:  laddr,
		remoteAddr: raddr,
		ikePackets: make(chan Packet, 16),
		espPackets: make(chan Packet, 16),
		netEvents:  make(chan NetEvent, 8),
		done:       make(chan struct{}),
	}, nil
}

func ResolveUDPAddrAll(network, address string) ([]*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			return nil, err
		}
	}
	out := make([]*net.UDPAddr, 0, len(ips))
	for _, ip := range ips {
		addr, err := net.ResolveUDPAddr(network, net.JoinHostPort(ip.String(), port))
		if err != nil {
			return nil, err
		}
		out = append(out, addr)
	}
	return out, nil
}

func (m *SocketManager) Start(context.Context) error {
	if m == nil {
		return nil
	}
	conn, err := net.ListenUDP("udp", m.localAddr)
	if err != nil {
		return err
	}
	m.conn = conn
	go m.readLoop()
	return nil
}

func (m *SocketManager) Stop() error {
	if m == nil {
		return nil
	}
	m.once.Do(func() {
		close(m.done)
		if m.conn != nil {
			_ = m.conn.Close()
		}
	})
	return nil
}

func (m *SocketManager) readLoop() {
	// IKE_AUTH frames carrying a full certificate chain can be far larger than
	// a single MTU; a 4096 read buffer silently truncated them. 65535 covers
	// the maximum UDP/Jumbogram sizes an ePDG will send.
	buf := make([]byte, 65535)
	for {
		n, addr, err := m.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-m.done:
				return
			default:
				select {
				case m.netEvents <- NetEvent{Type: "read_error", Err: err}:
				default:
				}
			}
			_ = m.Stop()
			return
		}
		m.trackRemotePort(addr)
		data := copyDatagramBytes(buf[:n])
		if isNATKeepalivePayload(data) {
			continue
		}
		// Demux is port-agnostic, matching the binary's parseIKEPayload
		// (0x12f17e0): a non-ESP marker + valid IKE header, or a valid IKE
		// header at offset 0; otherwise ESP. This is reliable on any port (the
		// version+exchange-type check rejects random ESP ciphertext at ~1/16384),
		// so there is no port special-casing on receive.
		payload, isIKE := parseIKEPayload(data)
		if isIKE {
			m.deliver(addr, payload, m.ikePackets, &m.receivedIKE, &m.droppedIKE)
			continue
		}
		// ESP. A leading non-ESP marker on a non-IKE packet is malformed; strip
		// it like the binary before delivering, so the ESP consumer sees a raw
		// ESP datagram.
		esp := data
		if len(data) >= NonESPMarkerSize && binary.BigEndian.Uint32(data[:NonESPMarkerSize]) == 0 {
			esp = data[NonESPMarkerSize:]
		}
		m.deliver(addr, esp, m.espPackets, &m.receivedESP, &m.droppedESP)
	}
}

// deliver sends a packet on ch without blocking. If the consumer has fallen
// behind and the channel is full the packet is dropped (and counted) rather than
// stalling the read loop — which would also stall the other traffic class on the
// shared UDP conn. Matches the binary's selectnbsend + dropped* counters.
func (m *SocketManager) deliver(addr *net.UDPAddr, data []byte, ch chan Packet, received, dropped *uint64) {
	select {
	case ch <- Packet{Addr: addr, Data: data}:
		atomic.AddUint64(received, 1)
	default:
		atomic.AddUint64(dropped, 1)
	}
}

func (m *SocketManager) trackRemotePort(addr *net.UDPAddr) {
	if m == nil || addr == nil || addr.Port <= 0 {
		return
	}
	m.remoteMu.Lock()
	if m.remoteAddr == nil || !m.remoteAddr.IP.Equal(addr.IP) || m.remoteAddr.Port == addr.Port {
		m.remoteMu.Unlock()
		return
	}
	oldPort := m.remoteAddr.Port
	m.remoteAddr.Port = addr.Port
	m.remoteMu.Unlock()

	msg := fmt.Sprintf("NAT port changed %d -> %d", oldPort, addr.Port)
	select {
	case m.netEvents <- NetEvent{
		Type:    "nat_port_changed",
		Addr:    cloneUDPAddr(addr),
		Message: msg,
		OldPort: oldPort,
		NewPort: addr.Port,
	}:
	default:
	}
}

func (m *SocketManager) SendIKE(data []byte) error {
	if m == nil || m.conn == nil {
		return errors.New("socket manager not started")
	}
	remote := m.remoteUDPAddr()
	if remote == nil {
		return errors.New("remote address unavailable")
	}
	_, err := m.conn.WriteToUDP(prepareIKEUDPPayload(data, remote.Port), remote)
	return err
}

func (m *SocketManager) SendESP(data []byte) error {
	if m == nil || m.conn == nil {
		return errors.New("socket manager not started")
	}
	remote := m.remoteUDPAddr()
	if remote == nil {
		return errors.New("remote address unavailable")
	}
	_, err := m.conn.WriteToUDP(data, remote)
	return err
}

func (m *SocketManager) SendNATKeepalive() error {
	if m == nil || m.conn == nil {
		return errors.New("socket manager not started")
	}
	remote := m.remoteUDPAddr()
	if remote == nil {
		return errors.New("remote address unavailable")
	}
	_, err := m.conn.WriteToUDP([]byte{NATKeepaliveByte}, remote)
	return err
}

func (m *SocketManager) NetEventsChan() <-chan NetEvent {
	if m == nil {
		return nil
	}
	return m.netEvents
}

func (m *SocketManager) ReceiveIKE(ctx context.Context) (Packet, error) {
	if m == nil {
		return Packet{}, net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case pkt := <-m.ikePackets:
		return pkt, nil
	case <-m.done:
		return Packet{}, net.ErrClosed
	case <-ctx.Done():
		return Packet{}, ctx.Err()
	}
}

func (m *SocketManager) ReceiveESP(ctx context.Context) (Packet, error) {
	if m == nil {
		return Packet{}, net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case pkt := <-m.espPackets:
		return pkt, nil
	case <-m.done:
		return Packet{}, net.ErrClosed
	case <-ctx.Done():
		return Packet{}, ctx.Err()
	}
}

func (m *SocketManager) SetRemotePort(port int) {
	if m != nil && m.remoteAddr != nil {
		m.remoteMu.Lock()
		m.remoteAddr.Port = port
		m.remoteMu.Unlock()
	}
}

func (m *SocketManager) LocalPort() int {
	if m == nil || m.localAddr == nil {
		return 0
	}
	if m.conn != nil {
		return m.conn.LocalAddr().(*net.UDPAddr).Port
	}
	return m.localAddr.Port
}

func (m *SocketManager) RemotePort() int {
	if m == nil || m.remoteAddr == nil {
		return 0
	}
	m.remoteMu.RLock()
	defer m.remoteMu.RUnlock()
	return m.remoteAddr.Port
}

func (m *SocketManager) LocalIP() net.IP {
	if m == nil || m.localAddr == nil {
		return nil
	}
	return m.localAddr.IP
}

func (m *SocketManager) RemoteIP() net.IP {
	if m == nil || m.remoteAddr == nil {
		return nil
	}
	m.remoteMu.RLock()
	defer m.remoteMu.RUnlock()
	return cloneIP(m.remoteAddr.IP)
}

func (m *SocketManager) LocalAddrString() string {
	if m == nil || m.localAddr == nil {
		return ""
	}
	if m.conn != nil {
		return m.conn.LocalAddr().String()
	}
	return m.localAddr.String()
}

func (m *SocketManager) RemoteAddrString() string {
	if m == nil || m.remoteAddr == nil {
		return ""
	}
	m.remoteMu.RLock()
	defer m.remoteMu.RUnlock()
	return m.remoteAddr.String()
}

func (m *SocketManager) Stats() map[string]any {
	return map[string]any{"local": m.LocalAddrString(), "remote": m.RemoteAddrString()}
}

func (m *SocketManager) remoteUDPAddr() *net.UDPAddr {
	if m == nil || m.remoteAddr == nil {
		return nil
	}
	m.remoteMu.RLock()
	defer m.remoteMu.RUnlock()
	return cloneUDPAddr(m.remoteAddr)
}

func cloneUDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	out := *addr
	out.IP = cloneIP(addr.IP)
	if addr.Zone != "" {
		out.Zone = addr.Zone
	}
	return &out
}

func cloneIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	return append(net.IP(nil), ip...)
}

func ParseSockExtError([]byte) (NetEvent, error) {
	return NetEvent{}, errors.New("sock extended errors unavailable")
}

func copyDatagramBytes(data []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	return out
}

func clone(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
