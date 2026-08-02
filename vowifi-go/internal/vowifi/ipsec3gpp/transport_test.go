package ipsec3gpp

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func TestTransportTransformOutboundInboundUDP(t *testing.T) {
	clientPolicy := testIPSec3GPPPolicy(t, "192.0.2.10", 5060, "198.51.100.20", 5070, 0x22222222, 0x11111111, "hmac-sha-1-96", "aes-cbc")
	serverPolicy := testIPSec3GPPPolicy(t, "198.51.100.20", 5070, "192.0.2.10", 5060, 0x11111111, 0x22222222, "hmac-sha-1-96", "aes-cbc")
	client, err := NewTransport(clientPolicy)
	if err != nil {
		t.Fatalf("NewTransport client: %v", err)
	}
	server, err := NewTransport(serverPolicy)
	if err != nil {
		t.Fatalf("NewTransport server: %v", err)
	}

	plain, err := buildUDPPacket(
		&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5060},
		&net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 5070},
		[]byte("REGISTER sip:ims.example SIP/2.0\r\n\r\n"),
	)
	if err != nil {
		t.Fatalf("buildUDPPacket: %v", err)
	}
	out, transformed, err := client.TransformOutbound(plain)
	if err != nil {
		t.Fatalf("TransformOutbound: %v", err)
	}
	if !transformed {
		t.Fatal("TransformOutbound did not transform matching UDP packet")
	}
	info, err := parseIPPacket(out)
	if err != nil {
		t.Fatalf("parse transformed packet: %v", err)
	}
	if info.nextHeader != ipProtoESP {
		t.Fatalf("next header = %d, want ESP", info.nextHeader)
	}

	gotPlain, transformed, err := server.TransformInbound(out)
	if err != nil {
		t.Fatalf("TransformInbound: %v", err)
	}
	if !transformed {
		t.Fatal("TransformInbound did not transform ESP packet")
	}
	payload, src, dst, ok := udpPayloadFromIPPacket(gotPlain)
	if !ok {
		t.Fatal("decoded inbound packet is not UDP")
	}
	if string(payload) != "REGISTER sip:ims.example SIP/2.0\r\n\r\n" {
		t.Fatalf("payload = %q", string(payload))
	}
	if src.Port != 5060 || dst.Port != 5070 || !src.IP.Equal(net.ParseIP("192.0.2.10")) || !dst.IP.Equal(net.ParseIP("198.51.100.20")) {
		t.Fatalf("src=%v dst=%v", src, dst)
	}
}

func TestTransportPassthroughAndReplay(t *testing.T) {
	clientPolicy := testIPSec3GPPPolicy(t, "192.0.2.10", 5060, "198.51.100.20", 5070, 0x22222222, 0x11111111, "hmac-sha-1-96", "aes-cbc")
	serverPolicy := testIPSec3GPPPolicy(t, "198.51.100.20", 5070, "192.0.2.10", 5060, 0x11111111, 0x22222222, "hmac-sha-1-96", "aes-cbc")
	client, err := NewTransport(clientPolicy)
	if err != nil {
		t.Fatalf("NewTransport client: %v", err)
	}
	server, err := NewTransport(serverPolicy)
	if err != nil {
		t.Fatalf("NewTransport server: %v", err)
	}

	nonMatching, err := buildUDPPacket(
		&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 9999},
		&net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 5070},
		[]byte("plain"),
	)
	if err != nil {
		t.Fatalf("buildUDPPacket nonmatching: %v", err)
	}
	passthrough, transformed, err := client.TransformOutbound(nonMatching)
	if err != nil {
		t.Fatalf("TransformOutbound passthrough: %v", err)
	}
	if transformed || !bytes.Equal(passthrough, nonMatching) {
		t.Fatal("nonmatching packet was not passed through unchanged")
	}

	reply, err := buildUDPPacket(
		&net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 5070},
		&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5060},
		[]byte("SIP/2.0 200 OK\r\n\r\n"),
	)
	if err != nil {
		t.Fatalf("buildUDPPacket reply: %v", err)
	}
	espReply, transformed, err := server.TransformOutbound(reply)
	if err != nil {
		t.Fatalf("server TransformOutbound: %v", err)
	}
	if !transformed {
		t.Fatal("server reply was not transformed")
	}
	if _, transformed, err := client.TransformInbound(espReply); err != nil || !transformed {
		t.Fatalf("client TransformInbound first err=%v transformed=%v", err, transformed)
	}
	if _, _, err := client.TransformInbound(espReply); err == nil {
		t.Fatal("duplicate inbound ESP was accepted")
	}
}

func TestTransportNullEncryptionMD5(t *testing.T) {
	clientPolicy := testIPSec3GPPPolicy(t, "192.0.2.10", 5060, "198.51.100.20", 5070, 0x22222222, 0x11111111, "hmac-md5-96", "null")
	serverPolicy := testIPSec3GPPPolicy(t, "198.51.100.20", 5070, "192.0.2.10", 5060, 0x11111111, 0x22222222, "hmac-md5-96", "null")
	client, err := NewTransport(clientPolicy)
	if err != nil {
		t.Fatalf("NewTransport client: %v", err)
	}
	server, err := NewTransport(serverPolicy)
	if err != nil {
		t.Fatalf("NewTransport server: %v", err)
	}
	plain, err := buildUDPPacket(
		&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5060},
		&net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 5070},
		[]byte("null-md5"),
	)
	if err != nil {
		t.Fatalf("buildUDPPacket: %v", err)
	}
	espPacket, transformed, err := client.TransformOutbound(plain)
	if err != nil || !transformed {
		t.Fatalf("TransformOutbound err=%v transformed=%v", err, transformed)
	}
	gotPlain, transformed, err := server.TransformInbound(espPacket)
	if err != nil || !transformed {
		t.Fatalf("TransformInbound err=%v transformed=%v", err, transformed)
	}
	payload, _, _, ok := udpPayloadFromIPPacket(gotPlain)
	if !ok || string(payload) != "null-md5" {
		t.Fatalf("payload=%q ok=%v", string(payload), ok)
	}
}

func TestPacketConnRoundTripOverEndpoint(t *testing.T) {
	clientEndpoint, serverEndpoint := newMemoryEndpointPair()
	clientPolicy := testIPSec3GPPPolicy(t, "192.0.2.10", 5060, "198.51.100.20", 5070, 0x22222222, 0x11111111, "hmac-sha-1-96", "aes-cbc")
	serverPolicy := testIPSec3GPPPolicy(t, "198.51.100.20", 5070, "192.0.2.10", 5060, 0x11111111, 0x22222222, "hmac-sha-1-96", "aes-cbc")
	clientTransport, err := NewTransport(clientPolicy)
	if err != nil {
		t.Fatalf("NewTransport client: %v", err)
	}
	serverTransport, err := NewTransport(serverPolicy)
	if err != nil {
		t.Fatalf("NewTransport server: %v", err)
	}
	clientConn, err := NewPacketConn(PacketConnConfig{
		Endpoint:   clientEndpoint,
		LocalIP:    net.ParseIP("192.0.2.10"),
		LocalPort:  5060,
		RemoteIP:   net.ParseIP("198.51.100.20"),
		RemotePort: 5070,
		Transport:  clientTransport,
	})
	if err != nil {
		t.Fatalf("NewPacketConn client: %v", err)
	}
	serverConn, err := NewPacketConn(PacketConnConfig{
		Endpoint:   serverEndpoint,
		LocalIP:    net.ParseIP("198.51.100.20"),
		LocalPort:  5070,
		RemoteIP:   net.ParseIP("192.0.2.10"),
		RemotePort: 5060,
		Transport:  serverTransport,
	})
	if err != nil {
		t.Fatalf("NewPacketConn server: %v", err)
	}
	defer clientConn.Close()
	defer serverConn.Close()

	if err := serverConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("server SetReadDeadline: %v", err)
	}
	if _, err := clientConn.WriteTo([]byte("REGISTER"), &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 5070}); err != nil {
		t.Fatalf("client WriteTo: %v", err)
	}
	buf := make([]byte, 1024)
	n, addr, err := serverConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("server ReadFrom: %v", err)
	}
	if string(buf[:n]) != "REGISTER" {
		t.Fatalf("server payload=%q", string(buf[:n]))
	}
	if got := addr.(*net.UDPAddr); got.Port != 5060 || !got.IP.Equal(net.ParseIP("192.0.2.10")) {
		t.Fatalf("server source=%v", got)
	}

	if err := clientConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("client SetReadDeadline: %v", err)
	}
	if _, err := serverConn.WriteTo([]byte("SIP/2.0 200 OK"), addr); err != nil {
		t.Fatalf("server WriteTo: %v", err)
	}
	n, addr, err = clientConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client ReadFrom: %v", err)
	}
	if string(buf[:n]) != "SIP/2.0 200 OK" {
		t.Fatalf("client payload=%q", string(buf[:n]))
	}
	if got := addr.(*net.UDPAddr); got.Port != 5070 || !got.IP.Equal(net.ParseIP("198.51.100.20")) {
		t.Fatalf("client source=%v", got)
	}
}

func TestPacketConnFragmentsLargeIPv4UDPWrite(t *testing.T) {
	clientEndpoint, serverEndpoint := newMemoryEndpointPair()
	clientPolicy := testIPSec3GPPPolicy(t, "192.0.2.10", 5060, "198.51.100.20", 5070, 0x22222222, 0x11111111, "hmac-sha-1-96", "aes-cbc")
	serverPolicy := testIPSec3GPPPolicy(t, "198.51.100.20", 5070, "192.0.2.10", 5060, 0x11111111, 0x22222222, "hmac-sha-1-96", "aes-cbc")
	clientTransport, err := NewTransport(clientPolicy)
	if err != nil {
		t.Fatalf("NewTransport client: %v", err)
	}
	serverTransport, err := NewTransport(serverPolicy)
	if err != nil {
		t.Fatalf("NewTransport server: %v", err)
	}
	clientConn, err := NewPacketConn(PacketConnConfig{
		Endpoint:   clientEndpoint,
		LocalIP:    net.ParseIP("192.0.2.10"),
		LocalPort:  5060,
		RemoteIP:   net.ParseIP("198.51.100.20"),
		RemotePort: 5070,
		Transport:  clientTransport,
	})
	if err != nil {
		t.Fatalf("NewPacketConn client: %v", err)
	}
	serverConn, err := NewPacketConn(PacketConnConfig{
		Endpoint:   serverEndpoint,
		LocalIP:    net.ParseIP("198.51.100.20"),
		LocalPort:  5070,
		RemoteIP:   net.ParseIP("192.0.2.10"),
		RemotePort: 5060,
		Transport:  serverTransport,
	})
	if err != nil {
		t.Fatalf("NewPacketConn server: %v", err)
	}
	defer clientConn.Close()
	defer serverConn.Close()

	payload := bytes.Repeat([]byte("R"), 3000)
	if _, err := clientConn.WriteTo(payload, &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 5070}); err != nil {
		t.Fatalf("client WriteTo: %v", err)
	}
	if got := len(serverEndpoint.in); got < 2 {
		t.Fatalf("fragment count = %d, want multiple endpoint packets", got)
	}
	if err := serverConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("server SetReadDeadline: %v", err)
	}
	buf := make([]byte, len(payload)+128)
	n, addr, err := serverConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("server ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("reassembled payload mismatch len=%d want=%d", n, len(payload))
	}
	if got := addr.(*net.UDPAddr); got.Port != 5060 || !got.IP.Equal(net.ParseIP("192.0.2.10")) {
		t.Fatalf("server source=%v", got)
	}
}

func TestPacketConnFragmentsLargeIPv6UDPWrite(t *testing.T) {
	clientEndpoint, serverEndpoint := newMemoryEndpointPair()
	clientPolicy := testIPSec3GPPPolicy(t, "2001:db8::10", 5060, "2001:db8::20", 5070, 0x22222222, 0x11111111, "hmac-sha-1-96", "aes-cbc")
	serverPolicy := testIPSec3GPPPolicy(t, "2001:db8::20", 5070, "2001:db8::10", 5060, 0x11111111, 0x22222222, "hmac-sha-1-96", "aes-cbc")
	clientTransport, err := NewTransport(clientPolicy)
	if err != nil {
		t.Fatalf("NewTransport client: %v", err)
	}
	serverTransport, err := NewTransport(serverPolicy)
	if err != nil {
		t.Fatalf("NewTransport server: %v", err)
	}
	clientConn, err := NewPacketConn(PacketConnConfig{
		Endpoint:   clientEndpoint,
		LocalIP:    net.ParseIP("2001:db8::10"),
		LocalPort:  5060,
		RemoteIP:   net.ParseIP("2001:db8::20"),
		RemotePort: 5070,
		Transport:  clientTransport,
	})
	if err != nil {
		t.Fatalf("NewPacketConn client: %v", err)
	}
	serverConn, err := NewPacketConn(PacketConnConfig{
		Endpoint:   serverEndpoint,
		LocalIP:    net.ParseIP("2001:db8::20"),
		LocalPort:  5070,
		RemoteIP:   net.ParseIP("2001:db8::10"),
		RemotePort: 5060,
		Transport:  serverTransport,
	})
	if err != nil {
		t.Fatalf("NewPacketConn server: %v", err)
	}
	defer clientConn.Close()
	defer serverConn.Close()

	payload := bytes.Repeat([]byte("V"), 3000)
	if _, err := clientConn.WriteTo(payload, &net.UDPAddr{IP: net.ParseIP("2001:db8::20"), Port: 5070}); err != nil {
		t.Fatalf("client WriteTo: %v", err)
	}
	fragmentCount := len(serverEndpoint.in)
	if fragmentCount < 2 {
		t.Fatalf("fragment count = %d, want multiple endpoint packets", fragmentCount)
	}
	captured := make([][]byte, 0, fragmentCount)
	for i := 0; i < fragmentCount; i++ {
		packet := <-serverEndpoint.in
		captured = append(captured, packet)
		if len(packet) > defaultPacketConnMTU {
			t.Fatalf("endpoint packet #%d len=%d, want <= %d", i+1, len(packet), defaultPacketConnMTU)
		}
		if len(packet) < 48 || packet[0]>>4 != 6 || packet[6] != ipv6FragmentNextHeader {
			t.Fatalf("endpoint packet #%d is not IPv6 fragment: % X", i+1, packet[:min(len(packet), 64)])
		}
	}
	for _, packet := range captured {
		serverEndpoint.in <- packet
	}
	if err := serverConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("server SetReadDeadline: %v", err)
	}
	buf := make([]byte, len(payload)+128)
	n, addr, err := serverConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("server ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("reassembled payload mismatch len=%d want=%d", n, len(payload))
	}
	if got := addr.(*net.UDPAddr); got.Port != 5060 || !got.IP.Equal(net.ParseIP("2001:db8::10")) {
		t.Fatalf("server source=%v", got)
	}
}

func testIPSec3GPPPolicy(t *testing.T, localIP string, localPort int, remoteIP string, remotePort int, outboundSPI uint32, inboundSPI uint32, authAlg string, encAlg string) Policy {
	t.Helper()
	policy, err := NewPolicy(PolicyConfig{
		LocalIP:    net.ParseIP(localIP),
		RemoteIP:   net.ParseIP(remoteIP),
		LocalPort:  localPort,
		RemotePort: remotePort,
		ClientOffer: SecurityMechanism{
			Alg:   authAlg,
			EAlg:  encAlg,
			Prot:  "esp",
			Mode:  "trans",
			SPIc:  inboundSPI,
			PortC: localPort,
		},
		ServerOffer: SecurityMechanism{
			Alg:   authAlg,
			EAlg:  encAlg,
			Prot:  "esp",
			Mode:  "trans",
			SPIc:  inboundSPI,
			SPIs:  outboundSPI,
			PortC: localPort,
			PortS: remotePort,
		},
		CK:     []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f},
		IK:     []byte{0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f},
		Replay: 32,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	return policy
}

type memoryEndpoint struct {
	in   chan []byte
	peer *memoryEndpoint
}

func newMemoryEndpointPair() (*memoryEndpoint, *memoryEndpoint) {
	a := &memoryEndpoint{in: make(chan []byte, 16)}
	b := &memoryEndpoint{in: make(chan []byte, 16)}
	a.peer = b
	b.peer = a
	return a, b
}

func (e *memoryEndpoint) WritePacket(ctx context.Context, packet []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	out := cloneBytes(packet)
	select {
	case e.peer.in <- out:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *memoryEndpoint) ReadPacket(ctx context.Context) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case packet := <-e.in:
		return cloneBytes(packet), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
