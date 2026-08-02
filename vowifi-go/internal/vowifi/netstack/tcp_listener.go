package netstack

import (
	"errors"
	"net"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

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
