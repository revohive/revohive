package netstack

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/internal/vowifi/ipsec3gpp"
)

func TestNetworkUDPAndTCPSharePacketBridge(t *testing.T) {
	clientEndpoint, serverEndpoint := newMemoryEndpointPair()
	clientIP := net.ParseIP("192.0.2.10")
	serverIP := net.ParseIP("198.51.100.20")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	clientNetwork, err := NewNetwork(ctx, Config{Endpoint: clientEndpoint, LocalIPv4: clientIP})
	if err != nil {
		t.Fatalf("NewNetwork client: %v", err)
	}
	defer clientNetwork.Close()
	serverNetwork, err := NewNetwork(ctx, Config{Endpoint: serverEndpoint, LocalIPv4: serverIP})
	if err != nil {
		t.Fatalf("NewNetwork server: %v", err)
	}
	defer serverNetwork.Close()

	clientUDP, err := clientNetwork.ListenPacket(ctx, "udp4", &net.UDPAddr{IP: clientIP, Port: 5060})
	if err != nil {
		t.Fatalf("client ListenPacket: %v", err)
	}
	defer clientUDP.Close()
	serverUDP, err := serverNetwork.ListenPacket(ctx, "udp4", &net.UDPAddr{IP: serverIP, Port: 5060})
	if err != nil {
		t.Fatalf("server ListenPacket: %v", err)
	}
	defer serverUDP.Close()
	if err := serverUDP.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("server UDP deadline: %v", err)
	}
	if _, err := clientUDP.WriteTo([]byte("REGISTER bootstrap"), &net.UDPAddr{IP: serverIP, Port: 5060}); err != nil {
		t.Fatalf("client UDP write: %v", err)
	}
	buf := make([]byte, 256)
	n, source, err := serverUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("server UDP read: %v", err)
	}
	if string(buf[:n]) != "REGISTER bootstrap" {
		t.Fatalf("UDP payload=%q", string(buf[:n]))
	}
	if got := source.(*net.UDPAddr); got.Port != 5060 || !got.IP.Equal(clientIP) {
		t.Fatalf("UDP source=%v", got)
	}

	listener, err := serverNetwork.ListenTCP(ctx, &net.TCPAddr{IP: serverIP, Port: 6000})
	if err != nil {
		t.Fatalf("server ListenTCP: %v", err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	clientTCP, err := clientNetwork.DialContext(ctx, "tcp4",
		&net.TCPAddr{IP: clientIP, Port: 50961},
		&net.TCPAddr{IP: serverIP, Port: 6000},
	)
	if err != nil {
		t.Fatalf("client DialContext: %v", err)
	}
	defer clientTCP.Close()
	var serverTCP net.Conn
	select {
	case serverTCP = <-accepted:
	case err := <-acceptErr:
		t.Fatalf("server Accept: %v", err)
	case <-ctx.Done():
		t.Fatalf("server Accept timeout: %v", ctx.Err())
	}
	defer serverTCP.Close()

	if got := clientTCP.LocalAddr().(*net.TCPAddr); got.Port != 50961 || !got.IP.Equal(clientIP) {
		t.Fatalf("TCP client local=%v", got)
	}
	if got := serverTCP.RemoteAddr().(*net.TCPAddr); got.Port != 50961 || !got.IP.Equal(clientIP) {
		t.Fatalf("TCP server remote=%v", got)
	}
	if _, err := clientTCP.Write([]byte("REGISTER authenticated")); err != nil {
		t.Fatalf("client TCP write: %v", err)
	}
	gotRequest := make([]byte, len("REGISTER authenticated"))
	if _, err := io.ReadFull(serverTCP, gotRequest); err != nil {
		t.Fatalf("server TCP read: %v", err)
	}
	if string(gotRequest) != "REGISTER authenticated" {
		t.Fatalf("TCP request=%q", string(gotRequest))
	}
	if _, err := serverTCP.Write([]byte("SIP/2.0 200 OK")); err != nil {
		t.Fatalf("server TCP write: %v", err)
	}
	gotResponse := make([]byte, len("SIP/2.0 200 OK"))
	if _, err := io.ReadFull(clientTCP, gotResponse); err != nil {
		t.Fatalf("client TCP read: %v", err)
	}
	if string(gotResponse) != "SIP/2.0 200 OK" {
		t.Fatalf("TCP response=%q", string(gotResponse))
	}

	clientStats := clientNetwork.Stats()
	serverStats := serverNetwork.Stats()
	if clientStats.OutboundPackets == 0 || clientStats.InboundPackets == 0 || serverStats.OutboundPackets == 0 || serverStats.InboundPackets == 0 {
		t.Fatalf("bridge stats client=%+v server=%+v", clientStats, serverStats)
	}
}

func TestNetworkDialContextSupportsConnectedUDP(t *testing.T) {
	clientEndpoint, serverEndpoint := newMemoryEndpointPair()
	clientIP := net.ParseIP("192.0.2.10")
	serverIP := net.ParseIP("198.51.100.53")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	clientNetwork, err := NewNetwork(ctx, Config{Endpoint: clientEndpoint, LocalIPv4: clientIP})
	if err != nil {
		t.Fatalf("NewNetwork client: %v", err)
	}
	defer clientNetwork.Close()
	serverNetwork, err := NewNetwork(ctx, Config{Endpoint: serverEndpoint, LocalIPv4: serverIP})
	if err != nil {
		t.Fatalf("NewNetwork server: %v", err)
	}
	defer serverNetwork.Close()

	server, err := serverNetwork.ListenPacket(ctx, "udp4", &net.UDPAddr{IP: serverIP, Port: 53})
	if err != nil {
		t.Fatalf("server ListenPacket: %v", err)
	}
	defer server.Close()
	client, err := clientNetwork.DialContext(ctx, "udp4", nil, &net.UDPAddr{IP: serverIP, Port: 53})
	if err != nil {
		t.Fatalf("client DialContext: %v", err)
	}
	defer client.Close()

	if _, err := client.Write([]byte("dns query")); err != nil {
		t.Fatalf("client Write: %v", err)
	}
	buf := make([]byte, 64)
	n, source, err := server.ReadFrom(buf)
	if err != nil {
		t.Fatalf("server ReadFrom: %v", err)
	}
	if string(buf[:n]) != "dns query" {
		t.Fatalf("server payload=%q", buf[:n])
	}
	if _, err := server.WriteTo([]byte("dns answer"), source); err != nil {
		t.Fatalf("server WriteTo: %v", err)
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("client SetReadDeadline: %v", err)
	}
	n, err = client.Read(buf)
	if err != nil {
		t.Fatalf("client Read: %v", err)
	}
	if string(buf[:n]) != "dns answer" {
		t.Fatalf("client payload=%q", buf[:n])
	}
}

func TestNetworkIPv6LargeUDPUses1400ByteLinkFragments(t *testing.T) {
	clientEndpoint, serverEndpoint := newMemoryEndpointPair()
	clientIP := net.ParseIP("2001:db8::10")
	serverIP := net.ParseIP("2001:db8::20")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	clientNetwork, err := NewNetwork(ctx, Config{Endpoint: clientEndpoint, LocalIPv6: clientIP})
	if err != nil {
		t.Fatalf("NewNetwork client: %v", err)
	}
	defer clientNetwork.Close()
	serverNetwork, err := NewNetwork(ctx, Config{Endpoint: serverEndpoint, LocalIPv6: serverIP})
	if err != nil {
		t.Fatalf("NewNetwork server: %v", err)
	}
	defer serverNetwork.Close()

	client, err := clientNetwork.ListenPacket(ctx, "udp6", &net.UDPAddr{IP: clientIP, Port: 53520})
	if err != nil {
		t.Fatalf("client ListenPacket: %v", err)
	}
	defer client.Close()
	server, err := serverNetwork.ListenPacket(ctx, "udp6", &net.UDPAddr{IP: serverIP, Port: 5060})
	if err != nil {
		t.Fatalf("server ListenPacket: %v", err)
	}
	defer server.Close()
	if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("server UDP deadline: %v", err)
	}

	payload := bytes.Repeat([]byte{'R'}, 1903)
	if _, err := client.WriteTo(payload, &net.UDPAddr{IP: serverIP, Port: 5060}); err != nil {
		t.Fatalf("client UDP write: %v", err)
	}
	got := make([]byte, len(payload)+1)
	n, source, err := server.ReadFrom(got)
	if err != nil {
		t.Fatalf("server UDP read: %v", err)
	}
	if n != len(payload) || !bytes.Equal(got[:n], payload) {
		t.Fatalf("UDP payload length=%d want=%d", n, len(payload))
	}
	if gotSource := source.(*net.UDPAddr); gotSource.Port != 53520 || !gotSource.IP.Equal(clientIP) {
		t.Fatalf("UDP source=%v", gotSource)
	}

	lengths := clientEndpoint.writtenPacketLengths()
	if len(lengths) < 2 {
		t.Fatalf("outbound IP packets=%v, want fragmented datagram", lengths)
	}
	foundMTU := false
	for _, length := range lengths {
		if length > defaultMTU {
			t.Fatalf("outbound IP packet length=%d exceeds link MTU=%d", length, defaultMTU)
		}
		if length == defaultMTU {
			foundMTU = true
		}
	}
	if !foundMTU {
		t.Fatalf("outbound IP packet lengths=%v, want one %d-byte fragment", lengths, defaultMTU)
	}
}

func TestNetworkIPv6IPSec3GPPDualTCPFlows(t *testing.T) {
	clientEndpoint, serverEndpoint := newMemoryEndpointPair()
	clientIP := net.ParseIP("2001:db8::10")
	serverIP := net.ParseIP("2001:db8::20")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	clientNetwork, err := NewNetwork(ctx, Config{Endpoint: clientEndpoint, LocalIPv6: clientIP})
	if err != nil {
		t.Fatalf("NewNetwork client: %v", err)
	}
	defer clientNetwork.Close()
	serverNetwork, err := NewNetwork(ctx, Config{Endpoint: serverEndpoint, LocalIPv6: serverIP})
	if err != nil {
		t.Fatalf("NewNetwork server: %v", err)
	}
	defer serverNetwork.Close()

	clientPolicy, serverPolicy := testDualFlowPolicies(clientIP, serverIP)
	clientCleanup, err := clientNetwork.InstallIPSec3GPP(ctx, clientPolicy)
	if err != nil {
		t.Fatalf("client InstallIPSec3GPP: %v", err)
	}
	defer clientCleanup()
	if _, err := clientNetwork.InstallIPSec3GPP(ctx, clientPolicy); err == nil {
		t.Fatal("duplicate client InstallIPSec3GPP unexpectedly succeeded")
	}
	serverCleanup, err := serverNetwork.InstallIPSec3GPP(ctx, serverPolicy)
	if err != nil {
		t.Fatalf("server InstallIPSec3GPP: %v", err)
	}
	defer serverCleanup()

	serverListenerAddr := &net.TCPAddr{IP: serverIP, Port: 6000}
	serverListener, err := serverNetwork.ListenTCP(ctx, serverListenerAddr)
	if err != nil {
		t.Fatalf("server ListenTCP: %v", err)
	}
	defer serverListener.Close()
	clientListenerAddr := &net.TCPAddr{IP: clientIP, Port: 50366}
	clientListener, err := clientNetwork.ListenTCP(ctx, clientListenerAddr)
	if err != nil {
		t.Fatalf("client ListenTCP: %v", err)
	}
	defer clientListener.Close()
	assertTCPFlowToListener(t, ctx, serverListener, serverListenerAddr,
		clientNetwork, &net.TCPAddr{IP: clientIP, Port: 50961}, []byte("REGISTER authenticated"))
	assertTCPFlowToListener(t, ctx, clientListener, clientListenerAddr,
		serverNetwork, &net.TCPAddr{IP: serverIP, Port: 32909}, []byte("NOTIFY inbound"))

	rekeyClientPolicy, rekeyServerPolicy := testRekeyDualFlowPolicies(clientIP, serverIP)
	rekeyClientCleanup, err := clientNetwork.InstallIPSec3GPP(ctx, rekeyClientPolicy)
	if err != nil {
		t.Fatalf("client rekey InstallIPSec3GPP: %v", err)
	}
	defer rekeyClientCleanup()
	rekeyServerCleanup, err := serverNetwork.InstallIPSec3GPP(ctx, rekeyServerPolicy)
	if err != nil {
		t.Fatalf("server rekey InstallIPSec3GPP: %v", err)
	}
	defer rekeyServerCleanup()
	assertTCPFlowToListener(t, ctx, serverListener, serverListenerAddr,
		clientNetwork, &net.TCPAddr{IP: clientIP, Port: 50962}, []byte("REGISTER authenticated rekey"))
	assertTCPFlowToListener(t, ctx, clientListener, clientListenerAddr,
		serverNetwork, &net.TCPAddr{IP: serverIP, Port: 32910}, []byte("NOTIFY on new SA"))
	if err := clientCleanup(); err != nil {
		t.Fatalf("remove old client policy: %v", err)
	}
	if err := serverCleanup(); err != nil {
		t.Fatalf("remove old server policy: %v", err)
	}
	if got := len(clientNetwork.bridge.currentTransformers()); got != 1 {
		t.Fatalf("client transformers after old SA removal=%d want 1", got)
	}
	if got := len(serverNetwork.bridge.currentTransformers()); got != 1 {
		t.Fatalf("server transformers after old SA removal=%d want 1", got)
	}

	clientStats := clientNetwork.Stats()
	serverStats := serverNetwork.Stats()
	if clientStats.OutboundErrors != 0 || clientStats.InboundErrors != 0 || serverStats.OutboundErrors != 0 || serverStats.InboundErrors != 0 {
		t.Fatalf("protected bridge stats client=%+v server=%+v", clientStats, serverStats)
	}
}

func assertTCPFlow(t *testing.T, ctx context.Context, listenerNetwork *Network, listenerAddr *net.TCPAddr, dialNetwork *Network, dialAddr *net.TCPAddr, payload []byte) {
	t.Helper()
	listener, err := listenerNetwork.ListenTCP(ctx, listenerAddr)
	if err != nil {
		t.Fatalf("ListenTCP %v: %v", listenerAddr, err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	conn, err := dialNetwork.DialContext(ctx, "tcp6", dialAddr, listenerAddr)
	if err != nil {
		t.Fatalf("DialContext %v -> %v: %v", dialAddr, listenerAddr, err)
	}
	defer conn.Close()
	var acceptedConn net.Conn
	select {
	case acceptedConn = <-accepted:
	case err := <-acceptErr:
		t.Fatalf("Accept %v: %v", listenerAddr, err)
	case <-ctx.Done():
		t.Fatalf("Accept %v timeout: %v", listenerAddr, ctx.Err())
	}
	defer acceptedConn.Close()
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write %v -> %v: %v", dialAddr, listenerAddr, err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(acceptedConn, got); err != nil {
		t.Fatalf("Read %v: %v", listenerAddr, err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload=%q want=%q", got, payload)
	}
}

func assertTCPFlowToListener(t *testing.T, ctx context.Context, listener net.Listener, listenerAddr *net.TCPAddr, dialNetwork *Network, dialAddr *net.TCPAddr, payload []byte) {
	t.Helper()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()
	conn, err := dialNetwork.DialContext(ctx, "tcp6", dialAddr, listenerAddr)
	if err != nil {
		t.Fatalf("DialContext %v -> %v: %v", dialAddr, listenerAddr, err)
	}
	defer conn.Close()
	var acceptedConn net.Conn
	select {
	case acceptedConn = <-accepted:
	case err := <-acceptErr:
		t.Fatalf("Accept %v: %v", listenerAddr, err)
	case <-ctx.Done():
		t.Fatalf("Accept %v timeout: %v", listenerAddr, ctx.Err())
	}
	defer acceptedConn.Close()
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write %v -> %v: %v", dialAddr, listenerAddr, err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(acceptedConn, got); err != nil {
		t.Fatalf("Read %v: %v", listenerAddr, err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload=%q want=%q", got, payload)
	}
}

func testDualFlowPolicies(clientIP, serverIP net.IP) (ipsec3gpp.Policy, ipsec3gpp.Policy) {
	ck := bytes.Repeat([]byte{0xa1}, 16)
	ik := bytes.Repeat([]byte{0xb2}, 16)
	flow := func(localPort, remotePort int, outboundSPI, inboundSPI uint32) ipsec3gpp.FlowPolicy {
		return ipsec3gpp.FlowPolicy{
			LocalPort: localPort, RemotePort: remotePort,
			OutboundSPI: outboundSPI, InboundSPI: inboundSPI,
			AuthAlg: "hmac-sha-1-96", EncAlg: "aes-cbc",
			CK: append([]byte(nil), ck...), IK: append([]byte(nil), ik...),
		}
	}
	client := ipsec3gpp.Policy{
		LocalIP: clientIP, RemoteIP: serverIP,
		LocalPortC: 50961, LocalPortS: 50366, RemotePortC: 32909, RemotePortS: 6000,
		FlowC:  flow(50961, 6000, 0x01000002, 0x02000001),
		FlowS:  flow(50366, 32909, 0x01000001, 0x02000002),
		Replay: 32,
	}
	server := ipsec3gpp.Policy{
		LocalIP: serverIP, RemoteIP: clientIP,
		LocalPortC: 6000, LocalPortS: 32909, RemotePortC: 50366, RemotePortS: 50961,
		FlowC:  flow(6000, 50961, 0x02000001, 0x01000002),
		FlowS:  flow(32909, 50366, 0x02000002, 0x01000001),
		Replay: 32,
	}
	return client, server
}

func testRekeyDualFlowPolicies(clientIP, serverIP net.IP) (ipsec3gpp.Policy, ipsec3gpp.Policy) {
	client, server := testDualFlowPolicies(clientIP, serverIP)
	client.LocalPortC = 50962
	client.RemotePortC = 32910
	client.FlowC.LocalPort = 50962
	client.FlowC.OutboundSPI = 0x03000002
	client.FlowC.InboundSPI = 0x04000001
	client.FlowS.RemotePort = 32910
	client.FlowS.OutboundSPI = 0x03000001
	client.FlowS.InboundSPI = 0x04000002
	server.LocalPortS = 32910
	server.RemotePortS = 50962
	server.FlowC.RemotePort = 50962
	server.FlowC.OutboundSPI = 0x04000001
	server.FlowC.InboundSPI = 0x03000002
	server.FlowS.LocalPort = 32910
	server.FlowS.OutboundSPI = 0x04000002
	server.FlowS.InboundSPI = 0x03000001
	return client, server
}

type memoryEndpoint struct {
	in   chan []byte
	peer *memoryEndpoint

	mu             sync.Mutex
	writtenLengths []int
}

func newMemoryEndpointPair() (*memoryEndpoint, *memoryEndpoint) {
	a := &memoryEndpoint{in: make(chan []byte, 256)}
	b := &memoryEndpoint{in: make(chan []byte, 256)}
	a.peer = b
	b.peer = a
	return a, b
}

func (e *memoryEndpoint) WritePacket(ctx context.Context, packet []byte) error {
	out := append([]byte(nil), packet...)
	e.mu.Lock()
	e.writtenLengths = append(e.writtenLengths, len(packet))
	e.mu.Unlock()
	select {
	case e.peer.in <- out:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *memoryEndpoint) writtenPacketLengths() []int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]int(nil), e.writtenLengths...)
}

func (e *memoryEndpoint) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case packet := <-e.in:
		return append([]byte(nil), packet...), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
