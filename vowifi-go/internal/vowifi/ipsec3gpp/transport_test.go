package ipsec3gpp

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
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

func testIPSec3GPPPolicy(t *testing.T, localIP string, localPort int, remoteIP string, remotePort int, outboundSPI uint32, inboundSPI uint32, authAlg string, encAlg string) Policy {
	t.Helper()
	ck := []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	ik := []byte{0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f}
	return Policy{
		LocalIP:     net.ParseIP(localIP),
		RemoteIP:    net.ParseIP(remoteIP),
		LocalPortC:  localPort,
		LocalPortS:  localPort + 100,
		RemotePortC: remotePort + 100,
		RemotePortS: remotePort,
		FlowC: FlowPolicy{
			LocalPort: localPort, RemotePort: remotePort,
			OutboundSPI: outboundSPI, InboundSPI: inboundSPI,
			AuthAlg: authAlg, EncAlg: encAlg, CK: cloneBytes(ck), IK: cloneBytes(ik),
		},
		FlowS: FlowPolicy{
			LocalPort: localPort + 100, RemotePort: remotePort + 100,
			OutboundSPI: outboundSPI + 1, InboundSPI: inboundSPI + 1,
			AuthAlg: authAlg, EncAlg: encAlg, CK: cloneBytes(ck), IK: cloneBytes(ik),
		},
		Replay: 32,
	}
}

func buildUDPPacket(local, remote *net.UDPAddr, payload []byte) ([]byte, error) {
	src := local.IP.To4()
	dst := remote.IP.To4()
	if src == nil || dst == nil {
		return nil, &net.AddrError{Err: "test requires IPv4", Addr: local.String()}
	}
	packet := make([]byte, 20+8+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = ipProtoUDP
	copy(packet[12:16], src)
	copy(packet[16:20], dst)
	binary.BigEndian.PutUint16(packet[20:22], uint16(local.Port))
	binary.BigEndian.PutUint16(packet[22:24], uint16(remote.Port))
	binary.BigEndian.PutUint16(packet[24:26], uint16(8+len(payload)))
	copy(packet[28:], payload)
	return packet, nil
}

func udpPayloadFromIPPacket(packet []byte) ([]byte, *net.UDPAddr, *net.UDPAddr, bool) {
	info, err := parseIPPacket(packet)
	if err != nil || info.nextHeader != ipProtoUDP || len(info.payload) < 8 {
		return nil, nil, nil, false
	}
	length := int(binary.BigEndian.Uint16(info.payload[4:6]))
	if length < 8 || length > len(info.payload) {
		return nil, nil, nil, false
	}
	src := &net.UDPAddr{IP: info.srcIP, Port: int(binary.BigEndian.Uint16(info.payload[0:2]))}
	dst := &net.UDPAddr{IP: info.dstIP, Port: int(binary.BigEndian.Uint16(info.payload[2:4]))}
	return info.payload[8:length], src, dst, true
}
