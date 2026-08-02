package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	proxytransport "github.com/iniwex5/vowifi-go/transport/socks5"
	"golang.org/x/net/dns/dnsmessage"
)

func TestSocks5TransportCarriesDNSIKEESPAndKeepalive(t *testing.T) {
	proxyAddr, serverDone := startIPsecSOCKS5Server(t)
	transport, err := NewSocks5Transport(Socks5Config{
		ID:         "proxy-test",
		Addr:       proxyAddr,
		DNSServers: []string{"192.0.2.53:53"},
	}, "epdg.example.test:500")
	if err != nil {
		t.Fatalf("NewSocks5Transport: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := transport.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer transport.Stop()
	if !transport.RemoteIP().Equal(net.IPv4(198, 51, 100, 77)) {
		t.Fatalf("RemoteIP = %v", transport.RemoteIP())
	}

	transport.SetRemotePort(4500)
	ike := makeFakeIKEHeader()
	if err := transport.SendIKE(ike); err != nil {
		t.Fatalf("SendIKE: %v", err)
	}
	inboundIKE, err := transport.ReceiveIKE(ctx)
	if err != nil || !bytes.Equal(inboundIKE.Data, ike) {
		t.Fatalf("ReceiveIKE = %x, %v", inboundIKE.Data, err)
	}

	esp := []byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4}
	if err := transport.SendESP(esp); err != nil {
		t.Fatalf("SendESP: %v", err)
	}
	inboundESP, err := transport.ReceiveESP(ctx)
	if err != nil || !bytes.Equal(inboundESP.Data, esp) {
		t.Fatalf("ReceiveESP = %x, %v", inboundESP.Data, err)
	}
	if err := transport.SendNATKeepalive(); err != nil {
		t.Fatalf("SendNATKeepalive: %v", err)
	}

	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatalf("fake SOCKS5 server: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("fake SOCKS5 server did not finish")
	}

	for transport.Err() == nil && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if stage := TransportErrorStage(transport.Err()); stage != string(proxytransport.StageControl) {
		t.Fatalf("terminal stage = %q, err=%v", stage, transport.Err())
	}
}

func TestSocks5TransportRotatesResolvedPeersUntilIKEReply(t *testing.T) {
	proxyAddr, serverDone := startRotatingIPsecSOCKS5Server(t)
	transport, err := NewSocks5Transport(Socks5Config{
		ID:         "proxy-rotate",
		Addr:       proxyAddr,
		DNSServers: []string{"192.0.2.53:53"},
	}, "epdg.example.test:500")
	if err != nil {
		t.Fatalf("NewSocks5Transport: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := transport.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer transport.Stop()

	ike := makeFakeIKEHeader()
	if err := transport.SendIKE(ike); err != nil {
		t.Fatalf("first SendIKE: %v", err)
	}
	if err := transport.SendIKE(ike); err != nil {
		t.Fatalf("second SendIKE: %v", err)
	}
	response, err := transport.ReceiveIKE(ctx)
	if err != nil || !bytes.Equal(response.Data, ike) {
		t.Fatalf("ReceiveIKE = %x, %v", response.Data, err)
	}
	if got := transport.RemoteIP(); !got.Equal(net.IPv4(198, 51, 100, 77)) {
		t.Fatalf("pinned RemoteIP = %v, want 198.51.100.77", got)
	}
	stats := transport.Stats()
	if pinned, ok := stats["remote_pinned"].(bool); !ok || !pinned {
		t.Fatalf("remote_pinned = %#v", stats["remote_pinned"])
	}
	if candidates, ok := stats["remote_candidates"].([]string); !ok || len(candidates) != 2 {
		t.Fatalf("remote_candidates = %#v", stats["remote_candidates"])
	}
	if err := transport.SendIKE(ike); err != nil {
		t.Fatalf("pinned SendIKE: %v", err)
	}

	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatalf("fake SOCKS5 server: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("fake SOCKS5 server did not finish")
	}
}

func startIPsecSOCKS5Server(t *testing.T) (string, <-chan error) {
	t.Helper()
	return startDualAssociationSOCKS5Server(t,
		[][4]byte{{198, 51, 100, 77}},
		serveIPsecDataSOCKS5,
	)
}

func startRotatingIPsecSOCKS5Server(t *testing.T) (string, <-chan error) {
	t.Helper()
	return startDualAssociationSOCKS5Server(t,
		[][4]byte{{198, 51, 100, 10}, {198, 51, 100, 77}},
		serveRotatingIPsecDataSOCKS5,
	)
}

func startDualAssociationSOCKS5Server(t *testing.T, dnsIPs [][4]byte, serveData func(net.Conn, *net.UDPConn) error) (string, <-chan error) {
	t.Helper()
	control, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = control.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = control.Close()
		_ = relay.Close()
	})
	done := make(chan error, 1)
	go func() {
		resolver, err := control.Accept()
		if err != nil {
			done <- err
			return
		}
		defer resolver.Close()
		err = serveIPsecDNSAssociation(resolver, relay, dnsIPs)
		if err != nil {
			done <- err
			return
		}

		data, err := control.Accept()
		if err != nil {
			done <- err
			return
		}
		defer data.Close()
		done <- serveData(data, relay)
	}()
	return control.Addr().String(), done
}

func serveIPsecDNSAssociation(control net.Conn, relay *net.UDPConn, ips [][4]byte) error {
	if err := acceptNoAuthSOCKS5(control); err != nil {
		return err
	}
	if err := acceptUDPAssociation(control, relay.LocalAddr().(*net.UDPAddr)); err != nil {
		return err
	}
	if err := relay.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}

	dnsSource, query, client, err := readSOCKS5UDP(relay)
	if err != nil {
		return err
	}
	if !dnsSource.Equal(proxytransport.Address{Host: "192.0.2.53", Port: 53}) {
		return fmt.Errorf("DNS destination = %v", dnsSource)
	}
	dnsResponse, err := buildIPsecDNSResponseWithIPs(query, ips...)
	if err != nil {
		return err
	}
	return writeSOCKS5UDP(relay, client, dnsSource, dnsResponse)
}

func serveRotatingIPsecDataSOCKS5(control net.Conn, relay *net.UDPConn) error {
	if err := acceptNoAuthSOCKS5(control); err != nil {
		return err
	}
	if err := acceptUDPAssociation(control, relay.LocalAddr().(*net.UDPAddr)); err != nil {
		return err
	}
	if err := relay.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	deadPeer, firstIKE, client, err := readSOCKS5UDP(relay)
	if err != nil {
		return err
	}
	if !deadPeer.Equal(proxytransport.Address{Host: "198.51.100.10", Port: 500}) {
		return fmt.Errorf("first IKE destination = %v", deadPeer)
	}
	livePeer, secondIKE, client, err := readSOCKS5UDP(relay)
	if err != nil {
		return err
	}
	if !livePeer.Equal(proxytransport.Address{Host: "198.51.100.77", Port: 500}) {
		return fmt.Errorf("second IKE destination = %v", livePeer)
	}
	if !bytes.Equal(firstIKE, secondIKE) {
		return fmt.Errorf("IKE retransmission changed")
	}
	if err := writeSOCKS5UDP(relay, client, livePeer, secondIKE); err != nil {
		return err
	}
	pinnedPeer, _, _, err := readSOCKS5UDP(relay)
	if err != nil {
		return err
	}
	if !pinnedPeer.Equal(livePeer) {
		return fmt.Errorf("pinned IKE destination = %v, want %v", pinnedPeer, livePeer)
	}
	return nil
}

func serveIPsecDataSOCKS5(control net.Conn, relay *net.UDPConn) error {
	if err := acceptNoAuthSOCKS5(control); err != nil {
		return err
	}
	if err := acceptUDPAssociation(control, relay.LocalAddr().(*net.UDPAddr)); err != nil {
		return err
	}
	if err := relay.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}

	peer, ikeWire, client, err := readSOCKS5UDP(relay)
	if err != nil {
		return err
	}
	if !peer.Equal(proxytransport.Address{Host: "198.51.100.77", Port: 4500}) {
		return fmt.Errorf("IKE destination = %v", peer)
	}
	if len(ikeWire) < NonESPMarkerSize || !bytes.Equal(ikeWire[:NonESPMarkerSize], []byte{0, 0, 0, 0}) || !bytes.Equal(ikeWire[NonESPMarkerSize:], makeFakeIKEHeader()) {
		return fmt.Errorf("invalid NAT-T IKE payload: %x", ikeWire)
	}
	if err := writeSOCKS5UDP(relay, client, peer, ikeWire); err != nil {
		return err
	}

	peer, esp, client, err := readSOCKS5UDP(relay)
	if err != nil {
		return err
	}
	if !bytes.Equal(esp, []byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4}) {
		return fmt.Errorf("invalid ESP payload: %x", esp)
	}
	if err := writeSOCKS5UDP(relay, client, peer, esp); err != nil {
		return err
	}

	_, keepalive, _, err := readSOCKS5UDP(relay)
	if err != nil {
		return err
	}
	if !bytes.Equal(keepalive, []byte{NATKeepaliveByte}) {
		return fmt.Errorf("invalid NAT keepalive: %x", keepalive)
	}
	return nil
}

func acceptNoAuthSOCKS5(conn net.Conn) error {
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	if header[0] != 5 || header[1] == 0 {
		return fmt.Errorf("invalid SOCKS5 methods header: %x", header)
	}
	if _, err := io.ReadFull(conn, make([]byte, int(header[1]))); err != nil {
		return err
	}
	_, err := conn.Write([]byte{5, 0})
	return err
}

func acceptUDPAssociation(conn net.Conn, relay *net.UDPAddr) error {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	if header[0] != 5 || header[1] != 3 || header[3] != 1 {
		return fmt.Errorf("invalid UDP ASSOCIATE header: %x", header)
	}
	if _, err := io.ReadFull(conn, make([]byte, net.IPv4len+2)); err != nil {
		return err
	}
	response := []byte{5, 0, 0, 1}
	response = append(response, relay.IP.To4()...)
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], uint16(relay.Port))
	response = append(response, port[:]...)
	_, err := conn.Write(response)
	return err
}

func readSOCKS5UDP(relay *net.UDPConn) (proxytransport.Address, []byte, *net.UDPAddr, error) {
	buf := make([]byte, 65535)
	n, client, err := relay.ReadFromUDP(buf)
	if err != nil {
		return proxytransport.Address{}, nil, nil, err
	}
	destination, payload, err := proxytransport.DecodeUDPDatagram(buf[:n])
	return destination, payload, client, err
}

func writeSOCKS5UDP(relay *net.UDPConn, client *net.UDPAddr, source proxytransport.Address, payload []byte) error {
	wire, err := proxytransport.EncodeUDPDatagram(source, payload)
	if err != nil {
		return err
	}
	_, err = relay.WriteToUDP(wire, client)
	return err
}

func buildIPsecDNSResponseWithIPs(query []byte, ips ...[4]byte) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	questions, err := parser.AllQuestions()
	if err != nil || len(questions) != 1 {
		return nil, fmt.Errorf("invalid DNS query: questions=%d err=%v", len(questions), err)
	}
	question := questions[0]
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true})
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err := builder.Question(question); err != nil {
		return nil, err
	}
	if err := builder.StartAnswers(); err != nil {
		return nil, err
	}
	for _, ip := range ips {
		resource := dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}
		if err := builder.AResource(resource, dnsmessage.AResource{A: ip}); err != nil {
			return nil, err
		}
	}
	return builder.Finish()
}
