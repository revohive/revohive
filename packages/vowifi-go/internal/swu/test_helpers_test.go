package swu

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/internal/eapaka"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
)

// mustIKE builds an IKE SA payload for test fixtures, failing the test on a
// malformed label.
func mustIKE(t *testing.T, algs ...string) *ikev2.EncryptedPayloadSA {
	t.Helper()
	sa, err := ikev2.CreateMultiProposalIKE(algs...)
	if err != nil {
		t.Fatalf("CreateMultiProposalIKE(%v): %v", algs, err)
	}
	return sa
}

func swuProposalTransform(p ikev2.Proposal, typ uint8) *ikev2.Transform {
	for i := range p.Transforms {
		if p.Transforms[i].Type == typ {
			return &p.Transforms[i]
		}
	}
	return nil
}

func swuTransformKeyLength(t ikev2.Transform) uint16 {
	for _, a := range t.Attributes {
		if a.Type == ikev2.AttrKeyLength {
			return a.Value
		}
	}
	return 0
}

func firstKEPayload(packet *ikev2.IKEPacket) *ikev2.EncryptedPayloadKE {
	if packet == nil {
		return nil
	}
	for _, payload := range packet.Payloads {
		if ke, ok := payload.(*ikev2.EncryptedPayloadKE); ok {
			return ke
		}
	}
	return nil
}

func newSWUTestIPv4Packet(t *testing.T, payloadLen int) []byte {
	t.Helper()
	totalLen := 20 + payloadLen
	if totalLen > 0xffff {
		t.Fatalf("test IPv4 packet too large: %d", totalLen)
	}
	packet := make([]byte, totalLen)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(packet[4:6], 0x4567)
	packet[8] = 64
	packet[9] = 17
	copy(packet[12:16], net.IPv4(10, 0, 0, 1).To4())
	copy(packet[16:20], net.IPv4(10, 0, 0, 2).To4())
	for i := range packet[20:] {
		packet[20+i] = byte(i)
	}
	binary.BigEndian.PutUint16(packet[10:12], swuTestIPv4HeaderChecksum(packet[:20]))
	return packet
}

func swuTestIPv4HeaderChecksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	if len(header)%2 != 0 {
		sum += uint32(header[len(header)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func newSWUTestIPv6Packet(t *testing.T, payloadLen int) []byte {
	t.Helper()
	if payloadLen > 0xffff {
		t.Fatalf("test IPv6 payload too large: %d", payloadLen)
	}
	packet := make([]byte, 40+payloadLen)
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(payloadLen))
	packet[6] = 17
	packet[7] = 64
	copy(packet[8:24], net.ParseIP("2001:db8::1").To16())
	copy(packet[24:40], net.ParseIP("2001:db8::2").To16())
	for i := range packet[40:] {
		packet[40+i] = byte(i)
	}
	return packet
}

func newEncryptedPacketTestSession() *Session {
	s := NewSession(&Config{SPIr: 0x1112131415161718}, nil)
	s.keys = &ikev2.IKESAKeys{
		SKD:  bytes.Repeat([]byte{0xD1}, 32),
		SKAi: bytes.Repeat([]byte{0xA1}, 32),
		SKAr: bytes.Repeat([]byte{0xA1}, 32),
		SKEi: bytes.Repeat([]byte{0xE1}, 32),
		SKEr: bytes.Repeat([]byte{0xE1}, 32),
		SKPi: bytes.Repeat([]byte{0xC1}, 32),
		SKPr: bytes.Repeat([]byte{0xC2}, 32),
	}
	return s
}

func newIKEAuthFinalTestSession() *Session {
	s := newEncryptedPacketTestSession()
	// A realistic established initial IKE SA has already used message IDs 0
	// (IKE_SA_INIT) and 1 (the first IKE_AUTH request).
	s.nextMessageID = 2
	s.cfg.Identity = "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	s.msgBuffer = []byte("ike-sa-init-request")
	s.respMsgBuffer = []byte("ike-sa-init-response")
	s.childSPIi = 0x01020304
	s.ni = bytes.Repeat([]byte{0x11}, 32)
	s.nr = bytes.Repeat([]byte{0x22}, 32)
	s.eapKeys = eapaka.Keys{MSK: bytes.Repeat([]byte{0x44}, 64)}
	s.eapKeySet = true
	return s
}

func newChildSADataPlaneTestSession(t *testing.T) *Session {
	t.Helper()
	s := newIKEAuthFinalTestSession()
	sa := ikev2.CreateMultiProposalESP("aes256-sha256-prfsha256-modp2048")
	sa.Proposals[0].SPI = []byte{0xaa, 0xbb, 0xcc, 0xdd}
	if err := s.installChildSAs(sa, 0xaabbccdd, nil); err != nil {
		t.Fatalf("installChildSAs: %v", err)
	}
	return s
}

func attachSocketManagerToTestServer(t *testing.T, s *Session) (*swutransport.SocketManager, *net.UDPConn) {
	t.Helper()
	serverAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	serverConn, err := net.ListenUDP("udp", serverAddr)
	if err != nil {
		t.Fatalf("ListenUDP server: %v", err)
	}
	socket, err := swutransport.NewSocketManager("127.0.0.1:0", serverConn.LocalAddr().String())
	if err != nil {
		_ = serverConn.Close()
		t.Fatalf("NewSocketManager: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := socket.Start(ctx); err != nil {
		_ = serverConn.Close()
		t.Fatalf("socket Start: %v", err)
	}
	s.mu.Lock()
	s.socket = socket
	s.mu.Unlock()
	return socket, serverConn
}

// attachIKETransportToTestServer is attachSocketManagerToTestServer plus the IKE
// control-plane runtime (resident dispatcher + TaskManager + ikeControlAlive),
// for tests that actually drive IKE exchanges (rekey, DPD, unsolicited). Pure
// data-plane tests use attachSocketManagerToTestServer instead, so they don't
// spawn dispatcher/TaskManager goroutines that add scheduler and GC pressure.
func attachIKETransportToTestServer(t *testing.T, s *Session) (*swutransport.SocketManager, *net.UDPConn) {
	t.Helper()
	socket, serverConn := attachSocketManagerToTestServer(t, s)
	if err := s.startSessionRuntime(socket); err != nil {
		_ = serverConn.Close()
		_ = socket.Stop()
		t.Fatalf("startSessionRuntime: %v", err)
	}
	s.ikeMu.Lock()
	s.ikeControlAlive = true
	s.ikeMu.Unlock()
	t.Cleanup(func() { s.stopSessionRuntime() })
	return socket, serverConn
}
