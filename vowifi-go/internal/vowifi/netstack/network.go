package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/iniwex5/vowifi-go/internal/vowifi/ipsec3gpp"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	defaultMTU       = 1400
	defaultQueueSize = 1024
	nicID            = tcpip.NICID(1)
)

type Config struct {
	Endpoint      PacketEndpoint
	LocalIPv4     net.IP
	LocalIPv6     net.IP
	IPv6PrefixLen int
	MTU           int
}

type Network struct {
	ctx    context.Context
	cancel context.CancelFunc
	stack  *stack.Stack
	link   *channel.Endpoint
	bridge *PacketBridge
	ipv4   net.IP
	ipv6   net.IP

	ipsecMu       sync.Mutex
	ipsecPolicies map[uint64]ipsec3gpp.Policy
	nextIPSecID   uint64

	closeOnce sync.Once
}

func NewNetwork(ctx context.Context, cfg Config) (*Network, error) {
	if cfg.Endpoint == nil {
		return nil, errors.New("netstack: packet endpoint unavailable")
	}
	ipv4Addr := normalizeIPv4(cfg.LocalIPv4)
	ipv6Addr := normalizeIPv6(cfg.LocalIPv6)
	if ipv4Addr == nil && ipv6Addr == nil {
		return nil, errors.New("netstack: at least one local IP is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = defaultMTU
	}
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6,
		},
	})
	link := channel.New(defaultQueueSize, uint32(mtu), "")
	if err := s.CreateNIC(nicID, link); err != nil {
		cancel()
		s.Close()
		return nil, tcpipError(err)
	}
	n := &Network{ctx: runCtx, cancel: cancel, stack: s, link: link, ipv4: ipv4Addr, ipv6: ipv6Addr}
	if err := n.configureAddresses(cfg.IPv6PrefixLen); err != nil {
		_ = n.Close()
		return nil, err
	}
	n.configureRoutes()
	bridge, err := NewPacketBridge(runCtx, link, cfg.Endpoint, nil)
	if err != nil {
		_ = n.Close()
		return nil, err
	}
	n.bridge = bridge
	return n, nil
}

func (n *Network) Close() error {
	if n == nil {
		return nil
	}
	n.closeOnce.Do(func() {
		n.cancel()
		if n.bridge != nil {
			_ = n.bridge.Close()
		}
		if n.link != nil {
			n.link.Close()
		}
		if n.stack != nil {
			n.stack.Close()
			n.stack.Wait()
		}
	})
	return nil
}

func (n *Network) DialContext(ctx context.Context, network string, localAddr, remoteAddr net.Addr) (net.Conn, error) {
	return n.dialContext(ctx, network, localAddr, remoteAddr, 0)
}

// DialContextKeepalive enables native TCP keepalive on the connected
// userspace socket before the gVisor endpoint is hidden behind net.Conn.
func (n *Network) DialContextKeepalive(ctx context.Context, network string, localAddr, remoteAddr net.Addr, period time.Duration) (net.Conn, error) {
	if period < 0 {
		return nil, errors.New("netstack: TCP keepalive period must not be negative")
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(network)), "tcp") {
		return nil, fmt.Errorf("netstack: keepalive requires TCP, got %q", network)
	}
	return n.dialContext(ctx, network, localAddr, remoteAddr, period)
}

func (n *Network) dialContext(ctx context.Context, network string, localAddr, remoteAddr net.Addr, keepalivePeriod time.Duration) (net.Conn, error) {
	if n == nil || n.stack == nil {
		return nil, net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	network = strings.ToLower(strings.TrimSpace(network))
	if network != "tcp" && network != "tcp4" && network != "tcp6" &&
		network != "udp" && network != "udp4" && network != "udp6" {
		return nil, fmt.Errorf("netstack: unsupported dial network %q", network)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	remote, remoteProto, err := n.fullAddress(remoteAddr, network)
	if err != nil {
		return nil, err
	}
	local := tcpip.FullAddress{}
	proto := remoteProto
	if localAddr != nil {
		local, proto, err = n.fullAddress(localAddr, network)
		if err != nil {
			return nil, err
		}
		if proto != remoteProto {
			return nil, errors.New("netstack: local and remote address families differ")
		}
	}
	if strings.HasPrefix(network, "udp") {
		var localPtr *tcpip.FullAddress
		if localAddr != nil {
			localPtr = &local
		}
		return gonet.DialUDP(n.stack, localPtr, &remote, proto)
	}
	return dialTCPWithKeepalive(ctx, n.stack, local, remote, proto, keepalivePeriod)
}

func (n *Network) ListenTCP(_ context.Context, addr *net.TCPAddr) (net.Listener, error) {
	return n.listenTCP(addr, 0)
}

// ListenTCPKeepalive enables keepalive on each accepted userspace TCP socket.
func (n *Network) ListenTCPKeepalive(_ context.Context, addr *net.TCPAddr, period time.Duration) (net.Listener, error) {
	return n.listenTCP(addr, period)
}

func (n *Network) ListenPacket(_ context.Context, network string, addr net.Addr) (net.PacketConn, error) {
	if n == nil || n.stack == nil {
		return nil, net.ErrClosed
	}
	network = strings.ToLower(strings.TrimSpace(network))
	if network != "udp" && network != "udp4" && network != "udp6" {
		return nil, fmt.Errorf("netstack: unsupported packet network %q", network)
	}
	full, proto, err := n.fullAddress(addr, network)
	if err != nil {
		return nil, err
	}
	return gonet.DialUDP(n.stack, &full, nil, proto)
}

func (n *Network) InstallIPSec3GPP(_ context.Context, policy ipsec3gpp.Policy) (func() error, error) {
	if n == nil || n.bridge == nil {
		return nil, net.ErrClosed
	}
	transform, err := ipsec3gpp.NewTransport(policy)
	if err != nil {
		return nil, err
	}
	n.ipsecMu.Lock()
	for _, installed := range n.ipsecPolicies {
		if err := validateConcurrentIPSecPolicies(installed, policy); err != nil {
			n.ipsecMu.Unlock()
			return nil, err
		}
	}
	removeTransform, err := n.bridge.InstallTransformer(transform)
	if err != nil {
		n.ipsecMu.Unlock()
		return nil, err
	}
	if n.ipsecPolicies == nil {
		n.ipsecPolicies = make(map[uint64]ipsec3gpp.Policy)
	}
	n.nextIPSecID++
	id := n.nextIPSecID
	n.ipsecPolicies[id] = policy
	n.ipsecMu.Unlock()
	var cleanupOnce sync.Once
	return func() error {
		cleanupOnce.Do(func() {
			removeTransform()
			n.ipsecMu.Lock()
			delete(n.ipsecPolicies, id)
			n.ipsecMu.Unlock()
		})
		return nil
	}, nil
}

func validateConcurrentIPSecPolicies(installed, candidate ipsec3gpp.Policy) error {
	if !installed.LocalIP.Equal(candidate.LocalIP) || !installed.RemoteIP.Equal(candidate.RemoteIP) {
		return nil
	}
	installedFlows := []ipsec3gpp.FlowPolicy{installed.FlowC, installed.FlowS}
	candidateFlows := []ipsec3gpp.FlowPolicy{candidate.FlowC, candidate.FlowS}
	for _, left := range installedFlows {
		for _, right := range candidateFlows {
			if left.LocalPort == right.LocalPort && left.RemotePort == right.RemotePort {
				return fmt.Errorf("netstack: IPsec3GPP outbound selector %d->%d already installed", right.LocalPort, right.RemotePort)
			}
			if left.InboundSPI == right.InboundSPI {
				return fmt.Errorf("netstack: IPsec3GPP inbound SPI 0x%08x already installed", right.InboundSPI)
			}
			if left.OutboundSPI == right.OutboundSPI {
				return fmt.Errorf("netstack: IPsec3GPP outbound SPI 0x%08x already installed", right.OutboundSPI)
			}
		}
	}
	return nil
}

func (n *Network) Stats() BridgeStats {
	if n == nil || n.bridge == nil {
		return BridgeStats{}
	}
	return n.bridge.Stats()
}

func (n *Network) configureAddresses(ipv6PrefixLen int) error {
	if n.ipv4 != nil {
		if err := n.stack.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
			Protocol: header.IPv4ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address: tcpip.AddrFrom4Slice(n.ipv4), PrefixLen: 32,
			},
		}, stack.AddressProperties{}); err != nil {
			return tcpipError(err)
		}
	}
	if n.ipv6 != nil {
		if ipv6PrefixLen <= 0 || ipv6PrefixLen > 128 {
			ipv6PrefixLen = 128
		}
		if err := n.stack.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
			Protocol: header.IPv6ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address: tcpip.AddrFrom16Slice(n.ipv6), PrefixLen: ipv6PrefixLen,
			},
		}, stack.AddressProperties{}); err != nil {
			return tcpipError(err)
		}
	}
	return nil
}

func (n *Network) configureRoutes() {
	routes := make([]tcpip.Route, 0, 2)
	if n.ipv4 != nil {
		routes = append(routes, tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})
	}
	if n.ipv6 != nil {
		routes = append(routes, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
	}
	n.stack.SetRouteTable(routes)
}

func (n *Network) fullAddress(addr net.Addr, network string) (tcpip.FullAddress, tcpip.NetworkProtocolNumber, error) {
	if addr == nil {
		return tcpip.FullAddress{}, 0, errors.New("netstack: address unavailable")
	}
	var ip net.IP
	var port int
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip, port = a.IP, a.Port
	case *net.UDPAddr:
		ip, port = a.IP, a.Port
	default:
		return tcpip.FullAddress{}, 0, fmt.Errorf("netstack: unsupported address type %T", addr)
	}
	if port <= 0 || port > 65535 {
		return tcpip.FullAddress{}, 0, fmt.Errorf("netstack: invalid port %d", port)
	}
	prefer6 := strings.HasSuffix(network, "6")
	prefer4 := strings.HasSuffix(network, "4")
	if ip == nil || ip.IsUnspecified() {
		switch {
		case prefer6:
			ip = n.ipv6
		case prefer4:
			ip = n.ipv4
		case n.ipv6 != nil:
			ip = n.ipv6
		default:
			ip = n.ipv4
		}
	}
	if ip4 := ip.To4(); ip4 != nil {
		if prefer6 {
			return tcpip.FullAddress{}, 0, errors.New("netstack: IPv4 address used with IPv6 network")
		}
		return tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom4Slice(ip4), Port: uint16(port)}, header.IPv4ProtocolNumber, nil
	}
	if ip16 := ip.To16(); ip16 != nil {
		if prefer4 {
			return tcpip.FullAddress{}, 0, errors.New("netstack: IPv6 address used with IPv4 network")
		}
		return tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom16Slice(ip16), Port: uint16(port)}, header.IPv6ProtocolNumber, nil
	}
	return tcpip.FullAddress{}, 0, fmt.Errorf("netstack: invalid IP %q", ip)
}

func normalizeIPv4(ip net.IP) net.IP {
	if ip4 := ip.To4(); ip4 != nil {
		return append(net.IP(nil), ip4...)
	}
	return nil
}

func normalizeIPv6(ip net.IP) net.IP {
	if ip == nil || ip.To4() != nil {
		return nil
	}
	if ip16 := ip.To16(); ip16 != nil {
		return append(net.IP(nil), ip16...)
	}
	return nil
}

func tcpipError(err tcpip.Error) error {
	if err == nil {
		return nil
	}
	return errors.New(err.String())
}
