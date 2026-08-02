package imscore

import (
	"errors"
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

func wrapStableSIPConn(conn net.Conn) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("IMS SIP signaling connection unavailable")
	}
	if _, ok := conn.(*sipFramingConn); ok {
		return conn, nil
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

// sipFramingConn joins a standalone TCP CR/LF keepalive fragment with a SIP
// message that follows immediately. This mirrors the original binary and keeps
// sipgo's stream parser from treating the keepalive fragment as a SIP frame.
type sipFramingConn struct {
	net.Conn
	mu         sync.Mutex
	pending    []byte
	pendingErr error
	lastByte   byte
	haveLast   bool
}

func (c *sipFramingConn) Read(buf []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.pending) > 0 {
		n := copy(buf, c.pending)
		c.pending = c.pending[n:]
		c.rememberLastByte(buf[:n])
		return n, nil
	}
	if c.pendingErr != nil {
		err := c.pendingErr
		c.pendingErr = nil
		return 0, err
	}

	n, err := c.Conn.Read(buf)
	if n <= 0 || err != nil || !c.shouldCoalesceShortCRLF(buf[:n]) {
		c.rememberLastByte(buf[:n])
		return n, err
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
	c.rememberLastByte(buf[:n])
	return n, nil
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
