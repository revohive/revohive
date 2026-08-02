package upstreamproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	proxytransport "github.com/iniwex5/vowifi-go/transport/socks5"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	probeServerSuccess      = "success"
	probeServerHandshakeEOF = "handshake_eof"
	probeServerAssociateEOF = "associate_eof"
	probeServerDropDNS      = "drop_dns"
)

func TestProbeSOCKS5ValidatesDNSOverUDPAssociation(t *testing.T) {
	server := startSOCKSDNSProbeServer(t, "tcp4", "127.0.0.1:0", probeServerSuccess)

	result, err := ProbeSOCKS5(context.Background(), ProbeConfig{
		ProxyAddr:  server.addr,
		DNSServers: []string{"192.0.2.53:53"},
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if !result.OK() || !result.DNSOK {
		t.Fatalf("expected success result, got %+v", result)
	}
	if result.Stage != ProbeStageOK || result.DNSServer != "192.0.2.53:53" || result.ResolvedIP != "203.0.113.9" {
		t.Fatalf("unexpected result: %+v", result)
	}
	server.wait(t)
}

func TestProbeSOCKS5HandshakeEOF(t *testing.T) {
	server := startSOCKSDNSProbeServer(t, "tcp4", "127.0.0.1:0", probeServerHandshakeEOF)

	result, err := ProbeSOCKS5(context.Background(), ProbeConfig{
		ProxyAddr: server.addr,
		Timeout:   2 * time.Second,
	})
	if err == nil {
		t.Fatalf("expected handshake error, got success: %+v", result)
	}
	if result.Stage != ProbeStageHandshake || result.HandshakeOK {
		t.Fatalf("unexpected handshake result: %+v", result)
	}
	server.wait(t)
}

func TestProbeSOCKS5UDPAssociateEOF(t *testing.T) {
	server := startSOCKSDNSProbeServer(t, "tcp4", "127.0.0.1:0", probeServerAssociateEOF)

	result, err := ProbeSOCKS5(context.Background(), ProbeConfig{
		ProxyAddr: server.addr,
		Timeout:   2 * time.Second,
	})
	if err == nil {
		t.Fatalf("expected UDP associate error, got success: %+v", result)
	}
	if result.Stage != ProbeStageUDPAssociate || !result.HandshakeOK || result.UDPAssociateOK {
		t.Fatalf("unexpected UDP associate result: %+v", result)
	}
	server.wait(t)
}

func TestProbeSOCKS5FailsWhenRelayCannotReachDNS(t *testing.T) {
	server := startSOCKSDNSProbeServer(t, "tcp4", "127.0.0.1:0", probeServerDropDNS)

	result, err := ProbeSOCKS5(context.Background(), ProbeConfig{
		ProxyAddr:  server.addr,
		DNSServers: []string{"192.0.2.53:53"},
		Timeout:    250 * time.Millisecond,
	})
	if err == nil {
		t.Fatalf("expected DNS path error, got success: %+v", result)
	}
	if result.Stage != ProbeStageDNS || !result.UDPAssociateOK || result.DNSOK {
		t.Fatalf("unexpected DNS failure result: %+v", result)
	}
	server.wait(t)
}

func TestProbeSOCKS5UsesIPv6UDPAssociation(t *testing.T) {
	server := startSOCKSDNSProbeServer(t, "tcp6", "[::1]:0", probeServerSuccess)

	result, err := ProbeSOCKS5(context.Background(), ProbeConfig{
		ProxyAddr:  server.addr,
		DNSServers: []string{"[2001:db8::53]:53"},
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if !result.OK() {
		t.Fatalf("expected success result, got %+v", result)
	}
	select {
	case atyp := <-server.associationATYP:
		if atyp != 0x04 {
			t.Fatalf("UDP ASSOCIATE ATYP = 0x%02x, want IPv6", atyp)
		}
	default:
		t.Fatal("missing UDP ASSOCIATE address type")
	}
	server.wait(t)
}

type socksDNSProbeServer struct {
	addr            string
	associationATYP chan byte
	done            chan error
}

func startSOCKSDNSProbeServer(t *testing.T, network, addr, mode string) *socksDNSProbeServer {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		if network == "tcp6" && (errors.Is(err, syscall.EADDRNOTAVAIL) ||
			errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)) {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		t.Fatalf("listen failed: %v", err)
	}

	udpNetwork := "udp4"
	udpIP := net.IPv4(127, 0, 0, 1)
	if network == "tcp6" {
		udpNetwork = "udp6"
		udpIP = net.IPv6loopback
	}
	relay, err := net.ListenUDP(udpNetwork, &net.UDPAddr{IP: udpIP, Port: 0})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("listen UDP relay failed: %v", err)
	}

	server := &socksDNSProbeServer{
		addr:            ln.Addr().String(),
		associationATYP: make(chan byte, 1),
		done:            make(chan error, 1),
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = relay.Close()
	})
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			server.done <- acceptErr
			return
		}
		defer conn.Close()
		server.done <- serveSOCKSDNSProbe(conn, relay, mode, server.associationATYP)
	}()
	return server
}

func (s *socksDNSProbeServer) wait(t *testing.T) {
	t.Helper()
	select {
	case err := <-s.done:
		if err != nil {
			t.Fatalf("fake SOCKS5 server failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for fake SOCKS5 server")
	}
}

func serveSOCKSDNSProbe(conn net.Conn, relay *net.UDPConn, mode string, associationATYP chan<- byte) error {
	if mode == probeServerHandshakeEOF {
		return nil
	}
	if err := readSOCKSMethodRequest(conn); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return err
	}
	atyp, err := readSOCKSUDPAssociate(conn)
	if err != nil {
		return err
	}
	associationATYP <- atyp
	if mode == probeServerAssociateEOF {
		return nil
	}
	if err := writeSOCKSAssociateSuccess(conn, relay.LocalAddr().(*net.UDPAddr)); err != nil {
		return err
	}

	if err := relay.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	buf := make([]byte, 65535)
	n, client, err := relay.ReadFromUDP(buf)
	if err != nil {
		return err
	}
	dnsServer, query, err := proxytransport.DecodeUDPDatagram(buf[:n])
	if err != nil {
		return err
	}
	if mode != probeServerDropDNS {
		response, err := buildProbeDNSResponse(query)
		if err != nil {
			return err
		}
		wire, err := proxytransport.EncodeUDPDatagram(dnsServer, response)
		if err != nil {
			return err
		}
		if _, err := relay.WriteToUDP(wire, client); err != nil {
			return err
		}
	}
	var one [1]byte
	_, err = conn.Read(one[:])
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func readSOCKSMethodRequest(conn net.Conn) error {
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	if header[0] != 0x05 || header[1] == 0 {
		return fmt.Errorf("invalid method request: %x", header)
	}
	methods := make([]byte, int(header[1]))
	_, err := io.ReadFull(conn, methods)
	return err
}

func readSOCKSUDPAssociate(conn net.Conn) (byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return 0, err
	}
	if header[0] != 0x05 || header[1] != 0x03 {
		return 0, fmt.Errorf("invalid UDP ASSOCIATE request: %x", header)
	}
	addressBytes := 0
	switch header[3] {
	case 0x01:
		addressBytes = net.IPv4len
	case 0x04:
		addressBytes = net.IPv6len
	default:
		return 0, fmt.Errorf("unexpected UDP ASSOCIATE ATYP: 0x%02x", header[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, addressBytes+2)); err != nil {
		return 0, err
	}
	return header[3], nil
}

func writeSOCKSAssociateSuccess(conn net.Conn, relay *net.UDPAddr) error {
	response := []byte{0x05, 0x00, 0x00}
	if ip4 := relay.IP.To4(); ip4 != nil {
		response = append(response, 0x01)
		response = append(response, ip4...)
	} else {
		response = append(response, 0x04)
		response = append(response, relay.IP.To16()...)
	}
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], uint16(relay.Port))
	response = append(response, port[:]...)
	_, err := conn.Write(response)
	return err
}

func buildProbeDNSResponse(query []byte) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	questions, err := parser.AllQuestions()
	if err != nil || len(questions) != 1 {
		return nil, fmt.Errorf("invalid DNS question: count=%d err=%v", len(questions), err)
	}
	question := questions[0]
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true})
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err := builder.Question(question); err != nil {
		return nil, err
	}
	if err := builder.StartAnswers(); err != nil {
		return nil, err
	}
	resource := dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}
	if err := builder.AResource(resource, dnsmessage.AResource{A: [4]byte{203, 0, 113, 9}}); err != nil {
		return nil, err
	}
	return builder.Finish()
}
