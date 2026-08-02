package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// TestParseIKEPayload verifies the port-agnostic receive demux (the binary's
// parseIKEPayload 0x12f17e0): a valid IKEv2 header, with or without the 4-byte
// non-ESP marker, is IKE; everything else is ESP. Crucially, ESP whose ciphertext
// happens to carry 0x20 at the version offset is still rejected because the
// exchange-type byte is not an IKE exchange type — this is why no port-based
// special-casing is needed and the ~1/16 false positive of a version-only
// heuristic is gone.
func TestParseIKEPayload(t *testing.T) {
	ike := makeFakeIKEHeader()
	ikeWithMarker := append([]byte{0, 0, 0, 0}, ike...)
	espNoMarker := bytes.Repeat([]byte{0xAB}, 64) // byte 17 = 0xAB != 0x20

	if p, ok := parseIKEPayload(ike); !ok || !bytes.Equal(p, ike) {
		t.Fatal("IKE without marker (port 500/loopback) not classified as IKE")
	}
	if p, ok := parseIKEPayload(ikeWithMarker); !ok || !bytes.Equal(p, ike) {
		t.Fatal("IKE with non-ESP marker not classified/stripped as IKE")
	}
	if _, ok := parseIKEPayload(espNoMarker); ok {
		t.Fatal("random ESP misclassified as IKE")
	}

	// ESP that coincidentally has the IKEv2 version byte at offset 17 but a
	// non-IKE exchange-type byte at offset 18 must NOT be misclassified.
	espVersionOnly := bytes.Repeat([]byte{0xAB}, 64)
	espVersionOnly[17] = 0x20 // version nibble matches
	// offset 18 stays 0xAB (not in 34..37)
	if _, ok := parseIKEPayload(espVersionOnly); ok {
		t.Fatal("ESP with version byte 0x20 but invalid exchange type misclassified as IKE")
	}

	// ESP that has both the version byte and a valid exchange type byte is the
	// only residual false positive (~1/16384); confirm it is at least gated on
	// BOTH fields by checking that flipping the exchange byte back to non-IKE
	// rejects it.
	espBoth := bytes.Repeat([]byte{0xAB}, 64)
	espBoth[17] = 0x20
	espBoth[18] = 36 // valid IKE exchange type
	if _, ok := parseIKEPayload(espBoth); !ok {
		t.Fatal("ESP with version+exchange bytes matching IKE should classify as IKE (residual ~1/16384 FP)")
	}
	espBoth[18] = 0xAB
	if _, ok := parseIKEPayload(espBoth); ok {
		t.Fatal("ESP with valid version but invalid exchange type misclassified as IKE")
	}
}

func TestSocketManagerTracksRemoteNATPortChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	oldRemote, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("ListenUDP old remote: %v", err)
	}
	defer oldRemote.Close()
	oldPort := oldRemote.LocalAddr().(*net.UDPAddr).Port

	socket, err := NewSocketManager("127.0.0.1:0", oldRemote.LocalAddr().String())
	if err != nil {
		t.Fatalf("NewSocketManager: %v", err)
	}
	if err := socket.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer socket.Stop()

	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer sender.Close()
	senderPort := sender.LocalAddr().(*net.UDPAddr).Port
	if senderPort == oldPort {
		t.Fatalf("test sender unexpectedly used original remote port %d", oldPort)
	}

	local, err := net.ResolveUDPAddr("udp", socket.LocalAddrString())
	if err != nil {
		t.Fatalf("ResolveUDPAddr local: %v", err)
	}
	if _, err := sender.WriteToUDP(makeFakeIKEHeader(), local); err != nil {
		t.Fatalf("WriteToUDP: %v", err)
	}

	pkt, err := socket.ReceiveIKE(ctx)
	if err != nil {
		t.Fatalf("ReceiveIKE: %v", err)
	}
	if pkt.Addr == nil || pkt.Addr.Port != senderPort {
		t.Fatalf("packet addr = %v, want source port %d", pkt.Addr, senderPort)
	}
	if got := socket.RemotePort(); got != senderPort {
		t.Fatalf("RemotePort = %d, want %d", got, senderPort)
	}
	select {
	case ev := <-socket.NetEventsChan():
		if ev.Type != "nat_port_changed" || ev.OldPort != oldPort || ev.NewPort != senderPort || ev.Addr == nil || ev.Addr.Port != senderPort {
			t.Fatalf("event = %+v, want NAT port change %d -> %d", ev, oldPort, senderPort)
		}
	case <-ctx.Done():
		t.Fatal("timeout waiting for NAT port change event")
	}
}

// makeFakeIKEHeader builds a minimal 28-byte IKEv2 header: version 0x20 at
// offset 17 and a valid exchange type (IKE_SA_INIT) at offset 18, so the demux
// classifies it as IKE.
func makeFakeIKEHeader() []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint64(b[0:], 0x1111111111111111) // SPIi
	binary.BigEndian.PutUint64(b[8:], 0x2222222222222222) // SPIr
	b[16] = 33                                            // NextPayload (SA)
	b[17] = 0x20                                          // Version 2.0
	b[18] = 34                                            // ExchangeType (IKE_SA_INIT)
	b[19] = 0x08                                          // Flags
	binary.BigEndian.PutUint32(b[20:], 0)                 // MessageID
	binary.BigEndian.PutUint32(b[24:], 28)                // Length
	return b
}
