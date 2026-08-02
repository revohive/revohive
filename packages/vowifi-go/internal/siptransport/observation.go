package siptransport

import (
	"errors"
	"net"
	"time"
)

type observedPacketConn struct {
	net.PacketConn
	observer func(sipPacketObservation)
}

func (c *observedPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, source, err := c.PacketConn.ReadFrom(buf)
	if err == nil {
		c.observe("INBOUND", source, c.LocalAddr(), buf[:n])
	}
	return n, source, err
}

func (c *observedPacketConn) WriteTo(buf []byte, destination net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(buf, destination)
	if err == nil {
		c.observe("OUTBOUND", c.LocalAddr(), destination, buf[:n])
	}
	return n, err
}

func (c *observedPacketConn) observe(direction string, source, destination net.Addr, payload []byte) {
	observeSIPPacket(c.observer, direction, "UDP", source, destination, payload)
}

type observedConn struct {
	net.Conn
	observer func(sipPacketObservation)
}

func (c *observedConn) Read(buf []byte) (int, error) {
	n, err := c.Conn.Read(buf)
	if n > 0 {
		observeSIPPacket(c.observer, "INBOUND", "TCP", c.RemoteAddr(), c.LocalAddr(), buf[:n])
	}
	return n, err
}

func (c *observedConn) Write(buf []byte) (int, error) {
	n, err := c.Conn.Write(buf)
	if n > 0 {
		observeSIPPacket(c.observer, "OUTBOUND", "TCP", c.LocalAddr(), c.RemoteAddr(), buf[:n])
	}
	return n, err
}

type observedListener struct {
	net.Listener
	observer func(sipPacketObservation)
	onAccept func(net.Conn) net.Conn
}

func (l *observedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	wrapped, err := wrapStableSIPConn(&observedConn{Conn: conn, observer: l.observer})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	conn = wrapped
	if l.onAccept != nil {
		conn = l.onAccept(conn)
		if conn == nil {
			return nil, errors.New("IMS SIP server flow observer rejected connection")
		}
	}
	return conn, nil
}

func observeSIPPacket(observer func(sipPacketObservation), direction, network string, source, destination net.Addr, payload []byte) {
	if observer == nil {
		return
	}
	observation := sipPacketObservation{
		Direction: direction,
		Network:   network,
		Payload:   append([]byte(nil), payload...),
		Timestamp: time.Now().UTC(),
	}
	if source != nil {
		observation.Source = source.String()
	}
	if destination != nil {
		observation.Destination = destination.String()
	}
	func() {
		defer func() { _ = recover() }()
		observer(observation)
	}()
}
