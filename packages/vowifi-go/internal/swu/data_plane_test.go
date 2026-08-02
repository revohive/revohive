package swu

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"github.com/iniwex5/vowifi-go/internal/ipsec"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
)

func TestESPDataPlaneEncapsulateDecapsulate(t *testing.T) {
	s := newChildSADataPlaneTestSession(t)

	outbound, err := s.EncapsulateESP([]byte("uplink"), ipsec.NextHeaderIPv4)
	if err != nil {
		t.Fatalf("EncapsulateESP: %v", err)
	}
	if got := binary.BigEndian.Uint32(outbound[:4]); got != s.childSPIr {
		t.Fatalf("outbound SPI = %#x, want responder SPI %#x", got, s.childSPIr)
	}
	plain, next, err := ipsec.DecapsulateWithNextHeader(s.childSAOut, outbound)
	if err != nil {
		t.Fatalf("Decapsulate outbound with outbound SA: %v", err)
	}
	if string(plain) != "uplink" || next != ipsec.NextHeaderIPv4 {
		t.Fatalf("outbound plain=%q next=%d", plain, next)
	}

	inbound, err := ipsec.EncapsulateWithNextHeader(s.childSAIn, []byte("downlink"), ipsec.NextHeaderIPv6)
	if err != nil {
		t.Fatalf("build inbound ESP: %v", err)
	}
	plain, next, err = s.DecapsulateESP(inbound)
	if err != nil {
		t.Fatalf("DecapsulateESP: %v", err)
	}
	if string(plain) != "downlink" || next != ipsec.NextHeaderIPv6 {
		t.Fatalf("inbound plain=%q next=%d", plain, next)
	}
}

func TestESPDataPlaneAEADGCM(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	sa := ikev2.CreateMultiProposalESP("aes128gcm16")
	sa.Proposals[0].SPI = []byte{0xaa, 0xbb, 0xcc, 0xdd}
	if err := s.installChildSAs(sa, 0xaabbccdd, nil); err != nil {
		t.Fatalf("installChildSAs: %v", err)
	}
	if s.childSAOut == nil || !s.childSAOut.IsAEAD {
		t.Fatalf("outbound Child SA is not AEAD: %#v", s.childSAOut)
	}
	if s.childSAIn == nil || !s.childSAIn.IsAEAD {
		t.Fatalf("inbound Child SA is not AEAD: %#v", s.childSAIn)
	}
	if len(s.childSAOut.EncryptionKey) != 20 || len(s.childSAOut.IntegrityKey) != 0 {
		t.Fatalf("outbound GCM key lengths enc=%d integ=%d", len(s.childSAOut.EncryptionKey), len(s.childSAOut.IntegrityKey))
	}
	if len(s.childSAIn.EncryptionKey) != 20 || len(s.childSAIn.IntegrityKey) != 0 {
		t.Fatalf("inbound GCM key lengths enc=%d integ=%d", len(s.childSAIn.EncryptionKey), len(s.childSAIn.IntegrityKey))
	}

	outbound, err := s.EncapsulateESP([]byte("uplink-gcm"), ipsec.NextHeaderIPv6)
	if err != nil {
		t.Fatalf("EncapsulateESP: %v", err)
	}
	plain, next, err := ipsec.DecapsulateWithNextHeader(s.childSAOut, outbound)
	if err != nil {
		t.Fatalf("Decapsulate outbound with outbound SA: %v", err)
	}
	if string(plain) != "uplink-gcm" || next != ipsec.NextHeaderIPv6 {
		t.Fatalf("outbound plain=%q next=%d", plain, next)
	}

	inbound, err := ipsec.EncapsulateWithNextHeader(s.childSAIn, []byte("downlink-gcm"), ipsec.NextHeaderIPv4)
	if err != nil {
		t.Fatalf("build inbound ESP: %v", err)
	}
	plain, next, err = s.DecapsulateESP(inbound)
	if err != nil {
		t.Fatalf("DecapsulateESP: %v", err)
	}
	if string(plain) != "downlink-gcm" || next != ipsec.NextHeaderIPv4 {
		t.Fatalf("inbound plain=%q next=%d", plain, next)
	}
}

func TestESPDataPlaneUsesSocketManager(t *testing.T) {
	s := newChildSADataPlaneTestSession(t)

	serverAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	serverConn, err := net.ListenUDP("udp", serverAddr)
	if err != nil {
		t.Fatalf("ListenUDP server: %v", err)
	}
	defer serverConn.Close()

	socket, err := swutransport.NewSocketManager("127.0.0.1:0", serverConn.LocalAddr().String())
	if err != nil {
		t.Fatalf("NewSocketManager: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := socket.Start(ctx); err != nil {
		t.Fatalf("socket Start: %v", err)
	}
	defer socket.Stop()
	s.mu.Lock()
	s.socket = socket
	s.mu.Unlock()

	serverErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			serverErr <- err
			return
		}
		n, addr, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		plain, next, err := ipsec.DecapsulateWithNextHeader(s.childSAOut, clone(buf[:n]))
		if err != nil {
			serverErr <- err
			return
		}
		if string(plain) != "uplink" || next != ipsec.NextHeaderIPv4 {
			serverErr <- errors.New("unexpected uplink ESP plaintext")
			return
		}
		inbound, err := ipsec.EncapsulateWithNextHeader(s.childSAIn, []byte("downlink"), ipsec.NextHeaderIPv6)
		if err != nil {
			serverErr <- err
			return
		}
		_, err = serverConn.WriteToUDP(inbound, addr)
		serverErr <- err
	}()

	if err := s.SendESP([]byte("uplink"), ipsec.NextHeaderIPv4); err != nil {
		t.Fatalf("SendESP: %v", err)
	}
	plain, next, err := s.ReceiveESP(ctx)
	if err != nil {
		t.Fatalf("ReceiveESP: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
	if string(plain) != "downlink" || next != ipsec.NextHeaderIPv6 {
		t.Fatalf("received plain=%q next=%d", plain, next)
	}
}

func TestUserspaceInnerPacketEndpointUsesSocketManager(t *testing.T) {
	s := newChildSADataPlaneTestSession(t)
	socket, serverConn := attachSocketManagerToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.startDataPlane(ctx); err != nil {
		t.Fatalf("startDataPlane: %v", err)
	}
	endpoint := s.InnerPacketEndpoint()
	if endpoint == nil {
		t.Fatal("InnerPacketEndpoint is nil")
	}

	ipv4Packet := append([]byte{0x45, 0x00, 0x00, 0x14}, []byte("uplink-inner")...)
	if err := endpoint.WritePacket(ctx, ipv4Packet); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	buf := make([]byte, 4096)
	if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	n, clientAddr, err := serverConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("server ReadFromUDP outbound ESP: %v", err)
	}
	plain, next, err := ipsec.DecapsulateWithNextHeader(s.childSAOut, clone(buf[:n]))
	if err != nil {
		t.Fatalf("Decapsulate outbound endpoint ESP: %v", err)
	}
	if !bytes.Equal(plain, ipv4Packet) || next != ipsec.NextHeaderIPv4 {
		t.Fatalf("outbound endpoint plain=% X next=%d", plain, next)
	}

	ipv6Packet := append([]byte{0x60, 0x00, 0x00, 0x00}, []byte("downlink-inner")...)
	inbound, err := ipsec.EncapsulateWithNextHeader(s.childSAIn, ipv6Packet, ipsec.NextHeaderIPv6)
	if err != nil {
		t.Fatalf("build inbound ESP: %v", err)
	}
	if _, err := serverConn.WriteToUDP(inbound, clientAddr); err != nil {
		t.Fatalf("server WriteToUDP inbound ESP: %v", err)
	}
	got, err := endpoint.ReadPacket(ctx)
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if !bytes.Equal(got, ipv6Packet) {
		t.Fatalf("ReadPacket = % X, want % X", got, ipv6Packet)
	}
	snap := endpoint.Snapshot()
	if snap.OutboundPackets != 1 || snap.InboundPackets != 1 {
		t.Fatalf("snapshot packets = out %d in %d", snap.OutboundPackets, snap.InboundPackets)
	}
	if snap.LastOutboundLen != uint64(len(ipv4Packet)) || snap.LastInboundLen != uint64(len(ipv6Packet)) {
		t.Fatalf("snapshot lens = out %d in %d", snap.LastOutboundLen, snap.LastInboundLen)
	}
	if err := endpoint.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := endpoint.WritePacket(ctx, ipv4Packet); !errors.Is(err, context.Canceled) {
		t.Fatalf("WritePacket after Close = %v, want context.Canceled", err)
	}
	if _, err := endpoint.ReadPacket(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadPacket after Close = %v, want context.Canceled", err)
	}
}

func TestUserspaceInnerPacketEndpointEncapsulates1400ByteIPv6PacketOnce(t *testing.T) {
	s := newChildSADataPlaneTestSession(t)
	socket, serverConn := attachSocketManagerToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.startDataPlane(ctx); err != nil {
		t.Fatalf("startDataPlane: %v", err)
	}
	endpoint := s.InnerPacketEndpoint()
	if endpoint == nil {
		t.Fatal("InnerPacketEndpoint is nil")
	}

	packet := newSWUTestIPv6Packet(t, 1360)
	if len(packet) != 1400 {
		t.Fatalf("test packet length = %d, want 1400", len(packet))
	}
	if err := endpoint.WritePacket(ctx, packet); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}

	buf := make([]byte, 2048)
	if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	n, _, err := serverConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("server ReadFromUDP outbound ESP: %v", err)
	}
	plain, next, err := ipsec.DecapsulateWithNextHeader(s.childSAOut, clone(buf[:n]))
	if err != nil {
		t.Fatalf("Decapsulate outbound endpoint ESP: %v", err)
	}
	if next != ipsec.NextHeaderIPv6 {
		t.Fatalf("next header = %d, want IPv6", next)
	}
	if !bytes.Equal(plain, packet) {
		t.Fatalf("decapsulated packet mismatch\n got: % X\nwant: % X", plain[:60], packet[:60])
	}
	if err := serverConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline second packet: %v", err)
	}
	if _, _, err := serverConn.ReadFromUDP(buf); err == nil {
		t.Fatal("received an unexpected second ESP packet")
	} else if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("second ReadFromUDP error = %v, want timeout", err)
	}
	snap := endpoint.Snapshot()
	if snap.OutboundPackets != 1 || snap.LastOutboundLen != uint64(len(packet)) {
		t.Fatalf("snapshot outbound = packets %d len %d", snap.OutboundPackets, snap.LastOutboundLen)
	}
}
