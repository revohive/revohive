package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var ErrLocalTCPEndpointBusy = errors.New("netstack: local TCP endpoint is still busy")

const tcpListenBacklog = 4096

// tcpListener mirrors gonet.TCPListener but configures the accepted tcpip
// endpoint before gonet hides it behind net.Conn. gonet.TCPConn currently has
// no SetKeepAlive API, so configuring it after Accept is otherwise impossible.
type tcpListener struct {
	ep              tcpip.Endpoint
	wq              *waiter.Queue
	keepalivePeriod time.Duration
	closed          chan struct{}
	closeOnce       sync.Once
}

func (n *Network) listenTCP(addr *net.TCPAddr, keepalivePeriod time.Duration) (net.Listener, error) {
	if n == nil || n.stack == nil {
		return nil, net.ErrClosed
	}
	if keepalivePeriod < 0 {
		return nil, errors.New("netstack: TCP keepalive period must not be negative")
	}
	full, proto, err := n.fullAddress(addr, "tcp")
	if err != nil {
		return nil, err
	}
	var wq waiter.Queue
	ep, tcpErr := n.stack.NewEndpoint(tcp.ProtocolNumber, proto, &wq)
	if tcpErr != nil {
		return nil, errors.New(tcpErr.String())
	}
	if tcpErr := ep.Bind(full); tcpErr != nil {
		ep.Close()
		return nil, &net.OpError{Op: "bind", Net: "tcp", Addr: tcpFullAddress(full), Err: errors.New(tcpErr.String())}
	}
	if tcpErr := ep.Listen(tcpListenBacklog); tcpErr != nil {
		ep.Close()
		return nil, &net.OpError{Op: "listen", Net: "tcp", Addr: tcpFullAddress(full), Err: errors.New(tcpErr.String())}
	}
	return &tcpListener{
		ep:              ep,
		wq:              &wq,
		keepalivePeriod: keepalivePeriod,
		closed:          make(chan struct{}),
	}, nil
}

func (l *tcpListener) Accept() (net.Conn, error) {
	ep, wq, tcpErr := l.ep.Accept(nil)
	if _, blocked := tcpErr.(*tcpip.ErrWouldBlock); blocked {
		entry, notify := waiter.NewChannelEntry(waiter.ReadableEvents)
		l.wq.EventRegister(&entry)
		defer l.wq.EventUnregister(&entry)
		for {
			ep, wq, tcpErr = l.ep.Accept(nil)
			if _, blocked := tcpErr.(*tcpip.ErrWouldBlock); !blocked {
				break
			}
			select {
			case <-l.closed:
				return nil, net.ErrClosed
			case <-notify:
			}
		}
	}
	if tcpErr != nil {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: l.Addr(), Err: errors.New(tcpErr.String())}
	}
	if err := configureTCPKeepalive(ep, l.keepalivePeriod); err != nil {
		ep.Close()
		return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: l.Addr(), Err: err}
	}
	return gonet.NewTCPConn(wq, ep), nil
}

func configureTCPKeepalive(ep tcpip.Endpoint, period time.Duration) error {
	if ep == nil || period <= 0 {
		return nil
	}
	ep.SocketOptions().SetKeepAlive(true)
	idle := tcpip.KeepaliveIdleOption(period)
	if err := ep.SetSockOpt(&idle); err != nil {
		return errors.New(err.String())
	}
	interval := tcpip.KeepaliveIntervalOption(period)
	if err := ep.SetSockOpt(&interval); err != nil {
		return errors.New(err.String())
	}
	return nil
}

func dialTCPWithKeepalive(
	ctx context.Context,
	s *stack.Stack,
	localAddr, remoteAddr tcpip.FullAddress,
	network tcpip.NetworkProtocolNumber,
	period time.Duration,
) (*gonet.TCPConn, error) {
	var wq waiter.Queue
	ep, tcpErr := s.NewEndpoint(tcp.ProtocolNumber, network, &wq)
	if tcpErr != nil {
		return nil, errors.New(tcpErr.String())
	}
	fail := func(err error) (*gonet.TCPConn, error) {
		ep.Close()
		return nil, err
	}

	entry, notify := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)
	select {
	case <-ctx.Done():
		return fail(ctx.Err())
	default:
	}
	if localAddr != (tcpip.FullAddress{}) {
		// IMS sec-agree assigns a fixed protected client port that must be
		// reused when an on-demand TCP flow is recreated. Allow a new endpoint
		// to reclaim that port after the previous connection has closed or is
		// waiting out TCP teardown; the transport still serializes creation so
		// this cannot create two active flows for the same security generation.
		ep.SocketOptions().SetReuseAddress(true)
		if tcpErr = ep.Bind(localAddr); tcpErr != nil {
			return fail(fmt.Errorf("bind %v: %s", tcpFullAddress(localAddr), tcpErr))
		}
	}
	tcpErr = ep.Connect(remoteAddr)
	if _, started := tcpErr.(*tcpip.ErrConnectStarted); started {
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case <-notify:
		}
		tcpErr = ep.LastError()
	}
	if tcpErr != nil {
		var connectErr error = errors.New(tcpErr.String())
		if _, busy := tcpErr.(*tcpip.ErrBadLocalAddress); busy && localAddr != (tcpip.FullAddress{}) {
			connectErr = fmt.Errorf("%w: %s", ErrLocalTCPEndpointBusy, tcpErr.String())
		}
		return fail(&net.OpError{
			Op: "connect", Net: "tcp", Addr: tcpFullAddress(remoteAddr), Err: connectErr,
		})
	}
	if err := configureTCPKeepalive(ep, period); err != nil {
		return fail(&net.OpError{
			Op: "connect", Net: "tcp", Source: tcpFullAddress(localAddr), Addr: tcpFullAddress(remoteAddr), Err: err,
		})
	}
	return gonet.NewTCPConn(&wq, ep), nil
}

func (l *tcpListener) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		close(l.closed)
		l.ep.Close()
	})
	return nil
}

func (l *tcpListener) Addr() net.Addr {
	if l == nil || l.ep == nil {
		return nil
	}
	addr, err := l.ep.GetLocalAddress()
	if err != nil {
		return nil
	}
	return tcpFullAddress(addr)
}

func tcpFullAddress(addr tcpip.FullAddress) *net.TCPAddr {
	return &net.TCPAddr{IP: net.IP(addr.Addr.AsSlice()), Port: int(addr.Port)}
}

var _ net.Listener = (*tcpListener)(nil)
