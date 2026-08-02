package siptransport

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const sipCRLFCoalesceWindow = 20 * time.Millisecond

// stableSIPConn preserves both addresses after the underlying gVisor socket is
// closed. sipgo logs the addresses while its reader is unwinding, so returning
// a nil address here can panic inside sipgo's close path.
type stableSIPConn struct {
	net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
	closeOnce  sync.Once
	closeErr   error
}

func wrapStableSIPConn(conn net.Conn) (*sipFramingConn, error) {
	if conn == nil {
		return nil, errors.New("IMS SIP signaling connection unavailable")
	}
	if framed, ok := conn.(*sipFramingConn); ok {
		return framed, nil
	}
	localAddr := conn.LocalAddr()
	remoteAddr := conn.RemoteAddr()
	if localAddr == nil || remoteAddr == nil {
		return nil, errors.New("IMS SIP signaling connection addresses unavailable")
	}
	stable := &stableSIPConn{Conn: conn, localAddr: localAddr, remoteAddr: remoteAddr}
	return &sipFramingConn{Conn: stable}, nil
}

func (c *stableSIPConn) LocalAddr() net.Addr {
	if c.localAddr != nil {
		return c.localAddr
	}
	return c.Conn.LocalAddr()
}

func (c *stableSIPConn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return c.Conn.RemoteAddr()
}

func (c *stableSIPConn) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() { c.closeErr = c.Conn.Close() })
	return c.closeErr
}

// sipFramingConn coalesces short CR/LF fragments for sipgo, serializes SIP and
// keepalive writes, and publishes single-CRLF pongs to the active ping waiter.
type sipFramingConn struct {
	net.Conn
	readMu     sync.Mutex
	writeMu    sync.Mutex
	pingMu     sync.Mutex
	pongMu     sync.Mutex
	pongWaiter chan struct{}
	pending    []byte
	pendingErr error
	lastByte   byte
	haveLast   bool
}

func (c *sipFramingConn) Read(buf []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.pending) > 0 {
		n := copy(buf, c.pending)
		c.pending = c.pending[n:]
		return c.finishRead(buf[:n], nil)
	}
	if c.pendingErr != nil {
		err := c.pendingErr
		c.pendingErr = nil
		return 0, err
	}

	n, err := c.Conn.Read(buf)
	if n <= 0 || err != nil || !c.shouldCoalesceShortCRLF(buf[:n]) {
		return c.finishRead(buf[:n], err)
	}
	extra := buf[n:]
	if len(extra) == 0 {
		extra = make([]byte, 4096)
	}
	_ = c.Conn.SetReadDeadline(time.Now().Add(sipCRLFCoalesceWindow))
	m, nextErr := c.Conn.Read(extra)
	_ = c.Conn.SetReadDeadline(time.Time{})
	if m > 0 {
		if n+m <= len(buf) {
			n += m
		} else {
			c.pending = append(c.pending[:0], extra[:m]...)
		}
	}
	if nextErr != nil {
		var timeout net.Error
		if !errors.As(nextErr, &timeout) || !timeout.Timeout() {
			c.pendingErr = nextErr
		}
	}
	return c.finishRead(buf[:n], nil)
}

func (c *sipFramingConn) Write(buf []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.Conn.Write(buf)
}

func (c *sipFramingConn) SendCRLFKeepalive(ctx context.Context) error {
	if c == nil {
		return net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c.pingMu.Lock()
	defer c.pingMu.Unlock()

	pong := make(chan struct{}, 1)
	c.pongMu.Lock()
	c.pongWaiter = pong
	c.pongMu.Unlock()
	defer func() {
		c.pongMu.Lock()
		if c.pongWaiter == pong {
			c.pongWaiter = nil
		}
		c.pongMu.Unlock()
	}()

	if err := c.writeKeepalive(ctx, []byte("\r\n\r\n")); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-pong:
		return nil
	}
}

func (c *sipFramingConn) writeKeepalive(ctx context.Context, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if deadline, ok := ctx.Deadline(); ok {
		if err := c.Conn.SetWriteDeadline(deadline); err != nil {
			return err
		}
		defer c.Conn.SetWriteDeadline(time.Time{})
	}
	for len(payload) > 0 {
		n, err := c.Conn.Write(payload)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		payload = payload[n:]
	}
	return nil
}

func (c *sipFramingConn) finishRead(buf []byte, err error) (int, error) {
	c.observeKeepalive(buf)
	c.rememberLastByte(buf)
	return len(buf), err
}

func (c *sipFramingConn) observeKeepalive(buf []byte) {
	if len(buf) < 2 || buf[0] != '\r' || buf[1] != '\n' {
		return
	}
	// A double CRLF is a peer ping. sipgo answers it. A single leading CRLF
	// is the pong for the one outstanding client-flow ping.
	if len(buf) >= 4 && buf[2] == '\r' && buf[3] == '\n' {
		return
	}
	c.pongMu.Lock()
	pong := c.pongWaiter
	c.pongMu.Unlock()
	if pong != nil {
		select {
		case pong <- struct{}{}:
		default:
		}
	}
}

func (c *sipFramingConn) shouldCoalesceShortCRLF(buf []byte) bool {
	if len(buf) == 0 || len(buf) > 4 {
		return false
	}
	for _, b := range buf {
		if b != '\r' && b != '\n' {
			return false
		}
	}
	if len(buf) == 1 && buf[0] == '\n' {
		return c.haveLast && c.lastByte == '\r'
	}
	return true
}

func (c *sipFramingConn) rememberLastByte(buf []byte) {
	if len(buf) == 0 {
		return
	}
	c.lastByte = buf[len(buf)-1]
	c.haveLast = true
}
