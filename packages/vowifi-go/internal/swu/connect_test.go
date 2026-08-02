package swu

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"github.com/iniwex5/vowifi-go/internal/ipsec"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
	"github.com/iniwex5/vowifi-go/simauth"
)

func TestConnectRunsIKEAuthLoopAndInstallsChildSA(t *testing.T) {
	identity := "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	akaResult := simauth.AKAResult{
		RES: bytes.Repeat([]byte{0x30}, 8),
		CK:  bytes.Repeat([]byte{0x40}, 16),
		IK:  bytes.Repeat([]byte{0x50}, 16),
	}
	s := NewSession(&Config{
		Identity:     identity,
		ChildSPIi:    0x01020304,
		DHGroup:      ikev2.DH_MODP2048,
		IKEProposals: []string{"aes256-sha256-prfsha256-modp2048"},
		ESPProposals: []string{"aes256-sha256-prfsha256-modp2048"},
		AKAProvider:  fakeAKAProvider{result: akaResult},
	}, nil)
	transport := newScriptedIKETransport(t, s, identity, akaResult)
	if err := s.Connect(context.Background(), transport); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if len(transport.sent) != 5 {
		t.Fatalf("sent packet count = %d, want 5", len(transport.sent))
	}
	if s.childSAOut == nil || s.childSAIn == nil {
		t.Fatalf("Child SAs not installed: out=%#v in=%#v", s.childSAOut, s.childSAIn)
	}
	if s.childSAOut.SPI != 0xaabbccdd || s.childSAIn.SPI != 0x01020304 {
		t.Fatalf("Child SA SPIs out=%#x in=%#x", s.childSAOut.SPI, s.childSAIn.SPI)
	}
	if !s.cpConfig.HasIPv4() || len(s.tsi) == 0 || len(s.tsr) == 0 {
		t.Fatalf("final state missing CP/TS: cp=%#v tsi=%#v tsr=%#v", s.cpConfig, s.tsi, s.tsr)
	}
}

func TestProxyTransportRequiresNATTraversalBeforeDataPlane(t *testing.T) {
	s := NewSession(&Config{Transport: swutransport.TransportConfig{Mode: swutransport.TransportModeSOCKS5}}, nil)
	if err := s.bringUpEstablished(context.Background()); err == nil {
		t.Fatal("proxy data plane started without IKE NAT traversal")
	}
}

func TestConnectUDPUsesSocketManagerAndInstallsChildSA(t *testing.T) {
	serverAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	serverConn, err := net.ListenUDP("udp", serverAddr)
	if err != nil {
		t.Fatalf("ListenUDP server: %v", err)
	}
	defer serverConn.Close()

	identity := "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	akaResult := simauth.AKAResult{
		RES: bytes.Repeat([]byte{0x30}, 8),
		CK:  bytes.Repeat([]byte{0x40}, 16),
		IK:  bytes.Repeat([]byte{0x50}, 16),
	}
	s := NewSession(&Config{
		LocalAddr:    "127.0.0.1:0",
		RemoteAddr:   serverConn.LocalAddr().String(),
		Identity:     identity,
		ChildSPIi:    0x01020304,
		DHGroup:      ikev2.DH_MODP2048,
		IKEProposals: []string{"aes256-sha256-prfsha256-modp2048"},
		ESPProposals: []string{"aes256-sha256-prfsha256-modp2048"},
		AKAProvider:  fakeAKAProvider{result: akaResult},
	}, nil)
	defer s.Close()

	serverErr := make(chan error, 1)
	go runScriptedIKEServer(serverConn, newScriptedIKETransport(t, s, identity, akaResult), serverErr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.ConnectUDP(ctx); err != nil {
		t.Fatalf("ConnectUDP: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("scripted UDP server: %v", err)
	}
	if !s.Established() {
		t.Fatal("session not marked established")
	}
	if s.Socket() == nil || s.Socket().LocalPort() == 0 {
		t.Fatalf("socket not retained after ConnectUDP: %#v", s.Socket())
	}
	if s.childSAOut == nil || s.childSAIn == nil {
		t.Fatalf("Child SAs not installed: out=%#v in=%#v", s.childSAOut, s.childSAIn)
	}
	endpoint := s.InnerPacketEndpoint()
	if endpoint == nil {
		t.Fatal("InnerPacketEndpoint not started after ConnectUDP")
	}

	ipv4Packet := append([]byte{0x45, 0x00, 0x00, 0x14}, []byte("phase3-uplink")...)
	if err := endpoint.WritePacket(ctx, ipv4Packet); err != nil {
		t.Fatalf("phase3 WritePacket: %v", err)
	}
	buf := make([]byte, 4096)
	if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline outbound ESP: %v", err)
	}
	n, clientAddr, err := serverConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("server ReadFromUDP outbound ESP after ConnectUDP: %v", err)
	}
	plain, next, err := ipsec.DecapsulateWithNextHeader(s.childSAOut, clone(buf[:n]))
	if err != nil {
		t.Fatalf("Decapsulate outbound ESP after ConnectUDP: %v", err)
	}
	if !bytes.Equal(plain, ipv4Packet) || next != ipsec.NextHeaderIPv4 {
		t.Fatalf("outbound inner packet = % X next=%d, want % X next=%d", plain, next, ipv4Packet, ipsec.NextHeaderIPv4)
	}

	ipv6Packet := append([]byte{0x60, 0x00, 0x00, 0x00}, []byte("phase3-downlink")...)
	inboundESP, err := ipsec.EncapsulateWithNextHeader(s.childSAIn, ipv6Packet, ipsec.NextHeaderIPv6)
	if err != nil {
		t.Fatalf("build inbound ESP after ConnectUDP: %v", err)
	}
	if _, err := serverConn.WriteToUDP(inboundESP, clientAddr); err != nil {
		t.Fatalf("server WriteToUDP inbound ESP after ConnectUDP: %v", err)
	}
	got, err := endpoint.ReadPacket(ctx)
	if err != nil {
		t.Fatalf("phase3 ReadPacket: %v", err)
	}
	if !bytes.Equal(got, ipv6Packet) {
		t.Fatalf("inbound inner packet = % X, want % X", got, ipv6Packet)
	}
	snap := endpoint.Snapshot()
	if snap.OutboundPackets == 0 || snap.InboundPackets == 0 {
		t.Fatalf("phase3 data plane snapshot missing packets: %#v", snap)
	}
}

func TestReauthenticateTriggersFullIKEAuthOverSocket(t *testing.T) {
	serverAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	serverConn, err := net.ListenUDP("udp", serverAddr)
	if err != nil {
		t.Fatalf("ListenUDP server: %v", err)
	}
	defer serverConn.Close()

	identity := "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	akaResult := simauth.AKAResult{
		RES: bytes.Repeat([]byte{0x30}, 8),
		CK:  bytes.Repeat([]byte{0x40}, 16),
		IK:  bytes.Repeat([]byte{0x50}, 16),
	}
	networkChanged := make(chan InnerNetworkChange, 1)
	sessionDown := make(chan struct{}, 1)
	s := NewSession(&Config{
		LocalAddr:    "127.0.0.1:0",
		RemoteAddr:   serverConn.LocalAddr().String(),
		Identity:     identity,
		ChildSPIi:    0x01020304,
		DHGroup:      ikev2.DH_MODP2048,
		IKEProposals: []string{"aes256-sha256-prfsha256-modp2048"},
		ESPProposals: []string{"aes256-sha256-prfsha256-modp2048"},
		AKAProvider:  fakeAKAProvider{result: akaResult},
		OnInnerNetworkChange: func(_ context.Context, change InnerNetworkChange) error {
			networkChanged <- change
			return nil
		},
		OnSessionDown: func() { sessionDown <- struct{}{} },
	}, nil)
	defer s.Close()

	initialErr := make(chan error, 1)
	go runScriptedIKEServer(serverConn, newScriptedIKETransport(t, s, identity, akaResult), initialErr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.ConnectUDP(ctx); err != nil {
		t.Fatalf("ConnectUDP: %v", err)
	}
	if err := <-initialErr; err != nil {
		t.Fatalf("initial scripted server: %v", err)
	}
	endpoint := s.InnerPacketEndpoint()
	if endpoint == nil {
		t.Fatal("initial inner-packet endpoint unavailable")
	}
	// O2 assigns a different internal address during full IKE
	// reauthentication. Make the currently bound upper-layer address differ
	// from the scripted reauth reply to exercise the rebind callback.
	s.mu.Lock()
	s.cpConfig.IPv4Addrs = []net.IP{net.IPv4(10, 20, 30, 41)}
	s.mu.Unlock()
	oldSPIi, oldSPIr := s.spii, s.spir
	oldKeys := cloneIKESAKeys(s.keys)

	reauthErr := make(chan error, 1)
	go runScriptedIKEReauthServer(t, serverConn, s, identity, akaResult, oldSPIi, oldSPIr, oldKeys, reauthErr)
	s.Reauthenticate()
	if err := <-reauthErr; err != nil {
		t.Fatalf("reauth scripted server: %v", err)
	}
	waitForCondition(t, 2*time.Second, func() bool {
		return s.Established() && s.childSAOut != nil && s.childSAIn != nil
	})
	if !s.Established() || s.childSAOut == nil || s.childSAIn == nil {
		t.Fatalf("session not re-established: established=%v out=%#v in=%#v", s.Established(), s.childSAOut, s.childSAIn)
	}
	if s.spii == oldSPIi {
		t.Fatalf("SPIi was not refreshed by reauth: %#x", s.spii)
	}
	select {
	case change := <-networkChanged:
		if len(change.Previous.IPv4Addrs) != 1 || !change.Previous.IPv4Addrs[0].Equal(net.IPv4(10, 20, 30, 41)) ||
			len(change.Current.IPv4Addrs) != 1 || !change.Current.IPv4Addrs[0].Equal(net.IPv4(10, 20, 30, 40)) {
			t.Fatalf("inner network change = %#v", change)
		}
	case <-time.After(time.Second):
		t.Fatal("reauth did not request an upper-layer network rebind")
	}
	select {
	case <-sessionDown:
		t.Fatal("successful upper-layer rebind signalled the SWu session down")
	default:
	}
	if got := s.InnerPacketEndpoint(); got != endpoint {
		t.Fatalf("reauth replaced the session inner-packet endpoint: before=%p after=%p", endpoint, got)
	}

	dataCtx, dataCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dataCancel()
	outboundInner := append([]byte{0x45, 0x00, 0x00, 0x14}, []byte("post-reauth-uplink")...)
	if err := endpoint.WritePacket(dataCtx, outboundInner); err != nil {
		t.Fatalf("old endpoint WritePacket after reauth: %v", err)
	}
	buf := make([]byte, 4096)
	if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline post-reauth ESP: %v", err)
	}
	n, clientAddr, err := serverConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("server ReadFromUDP post-reauth ESP: %v", err)
	}
	plain, next, err := ipsec.DecapsulateWithNextHeader(s.childSAOut, clone(buf[:n]))
	if err != nil {
		t.Fatalf("decapsulate post-reauth outbound ESP: %v", err)
	}
	if !bytes.Equal(plain, outboundInner) || next != ipsec.NextHeaderIPv4 {
		t.Fatalf("post-reauth outbound inner packet = % X next=%d, want % X next=%d", plain, next, outboundInner, ipsec.NextHeaderIPv4)
	}

	inboundInner := append([]byte{0x60, 0x00, 0x00, 0x00}, []byte("post-reauth-downlink")...)
	inboundESP, err := ipsec.EncapsulateWithNextHeader(s.childSAIn, inboundInner, ipsec.NextHeaderIPv6)
	if err != nil {
		t.Fatalf("build post-reauth inbound ESP: %v", err)
	}
	if _, err := serverConn.WriteToUDP(inboundESP, clientAddr); err != nil {
		t.Fatalf("server WriteToUDP post-reauth ESP: %v", err)
	}
	got, err := endpoint.ReadPacket(dataCtx)
	if err != nil {
		t.Fatalf("old endpoint ReadPacket after reauth: %v", err)
	}
	if !bytes.Equal(got, inboundInner) {
		t.Fatalf("post-reauth inbound inner packet = % X, want % X", got, inboundInner)
	}
}
