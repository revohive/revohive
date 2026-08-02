package siptransport

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestSIPFramingConnCoalescesShortCRLF(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	conn, err := wrapStableSIPConn(left)
	if err != nil {
		t.Fatalf("wrapStableSIPConn: %v", err)
	}
	defer conn.Close()
	want := "\r\nSIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"
	writeErr := make(chan error, 1)
	go func() {
		if _, err := right.Write([]byte("\r\n")); err != nil {
			writeErr <- err
			return
		}
		_, err := right.Write([]byte(want[2:]))
		writeErr <- err
	}()
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got := string(buf[:n]); got != want {
		t.Fatalf("framed read=%q want=%q", got, want)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("Write: %v", err)
	}
}

func TestSIPFramingConnCRLFKeepaliveRoundTrip(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	conn, err := wrapStableSIPConn(left)
	if err != nil {
		t.Fatalf("wrapStableSIPConn: %v", err)
	}
	defer conn.Close()

	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, err := conn.Read(buf)
		readDone <- err
	}()
	pingDone := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() { pingDone <- conn.SendCRLFKeepalive(ctx) }()

	ping := make([]byte, 4)
	if _, err := right.Read(ping); err != nil {
		t.Fatalf("read ping: %v", err)
	}
	if got := string(ping); got != "\r\n\r\n" {
		t.Fatalf("ping=%q", got)
	}
	if _, err := right.Write([]byte("\r\n")); err != nil {
		t.Fatalf("write pong: %v", err)
	}
	select {
	case err := <-pingDone:
		if err != nil {
			t.Fatalf("SendCRLFKeepalive: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("keepalive did not accept pong")
	}
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("Read pong: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("framing reader did not consume pong")
	}
}

func TestSIPFramingConnCRLFKeepaliveTimesOutWithoutPong(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	conn, err := wrapStableSIPConn(left)
	if err != nil {
		t.Fatalf("wrapStableSIPConn: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- conn.SendCRLFKeepalive(ctx) }()
	ping := make([]byte, 4)
	if _, err := right.Read(ping); err != nil {
		t.Fatalf("read ping: %v", err)
	}
	if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SendCRLFKeepalive error=%v", err)
	}
}

func TestStableSIPConnCachesAddressesAndClosesOnce(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	counted := &countingConn{Conn: left}
	conn, err := wrapStableSIPConn(counted)
	if err != nil {
		t.Fatalf("wrapStableSIPConn: %v", err)
	}
	local := conn.LocalAddr().String()
	remote := conn.RemoteAddr().String()
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if counted.closes.Load() != 1 {
		t.Fatalf("underlying closes=%d", counted.closes.Load())
	}
	if conn.LocalAddr() == nil || conn.LocalAddr().String() != local || conn.RemoteAddr() == nil || conn.RemoteAddr().String() != remote {
		t.Fatalf("addresses after close local=%v remote=%v", conn.LocalAddr(), conn.RemoteAddr())
	}
}

type countingConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *countingConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}
