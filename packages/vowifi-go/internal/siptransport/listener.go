package siptransport

import (
	"net"
	"sync"
)

type singleConnListener struct {
	mu        sync.Mutex
	conn      net.Conn
	accepted  bool
	closed    bool
	closedCh  chan struct{}
	ready     chan struct{}
	readyOnce sync.Once
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{conn: conn, closedCh: make(chan struct{}), ready: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l == nil {
		return nil, net.ErrClosed
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !l.accepted {
		l.accepted = true
		conn := l.conn
		l.mu.Unlock()
		return conn, nil
	}
	l.readyOnce.Do(func() { close(l.ready) })
	closed := l.closedCh
	l.mu.Unlock()
	<-closed
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.closedCh)
	}
	l.mu.Unlock()
	return nil
}

func (l *singleConnListener) Ready() <-chan struct{} {
	if l == nil {
		return nil
	}
	return l.ready
}

func (l *singleConnListener) Registered() bool {
	if l == nil {
		return false
	}
	select {
	case <-l.ready:
		return true
	default:
		return false
	}
}

func (l *singleConnListener) Addr() net.Addr {
	if l == nil || l.conn == nil {
		return nil
	}
	return l.conn.LocalAddr()
}

type serveReadyPacketConn struct {
	net.PacketConn
	ready     chan struct{}
	readyOnce sync.Once
}

func newServeReadyPacketConn(conn net.PacketConn) *serveReadyPacketConn {
	return &serveReadyPacketConn{PacketConn: conn, ready: make(chan struct{})}
}

func (c *serveReadyPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	c.readyOnce.Do(func() { close(c.ready) })
	return c.PacketConn.ReadFrom(buf)
}

func (c *serveReadyPacketConn) Ready() <-chan struct{} {
	if c == nil {
		return nil
	}
	return c.ready
}

type serveReadyListener struct {
	net.Listener
	ready     chan struct{}
	readyOnce sync.Once
}

func newServeReadyListener(listener net.Listener) *serveReadyListener {
	return &serveReadyListener{Listener: listener, ready: make(chan struct{})}
}

func (l *serveReadyListener) Accept() (net.Conn, error) {
	l.readyOnce.Do(func() { close(l.ready) })
	return l.Listener.Accept()
}

func (l *serveReadyListener) Ready() <-chan struct{} {
	if l == nil {
		return nil
	}
	return l.ready
}
