package swu

import (
	"bytes"
	"encoding/binary"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"testing"
)

func TestEncryptedPacketRoundTripSK(t *testing.T) {
	s := newEncryptedPacketTestSession()
	inner := []ikev2.Payload{
		&ikev2.EncryptedPayloadID{PayloadType: ikev2.PayloadIDi, IDType: 1, Data: []byte("user@example.com")},
		&ikev2.EncryptedPayloadCP{ConfigType: ikev2.CP_CFG_REQUEST, Attributes: []ikev2.CPAttribute{
			{Type: ikev2.CPAttrInternalIPv4Address},
			{Type: ikev2.CPAttrInternalIPv4DNS},
		}},
	}
	packetBytes, err := s.buildEncryptedPacket(ikev2.ExchangeIKE_AUTH, 1, inner)
	if err != nil {
		t.Fatalf("buildEncryptedPacket: %v", err)
	}
	if packetBytes[16] != ikev2.PayloadSK {
		t.Fatalf("outer payload = %d, want SK", packetBytes[16])
	}
	if packetBytes[28] != ikev2.PayloadIDi {
		t.Fatalf("SK next payload = %d, want IDi", packetBytes[28])
	}
	decoded, err := s.decryptEncryptedPacket(packetBytes)
	if err != nil {
		t.Fatalf("decryptEncryptedPacket: %v", err)
	}
	if decoded.Packet.Header.ExchangeType != ikev2.ExchangeIKE_AUTH || decoded.Packet.Header.MessageID != 1 {
		t.Fatalf("unexpected decrypted header: %+v", decoded.Packet.Header)
	}
	if len(decoded.Packet.Payloads) != 2 {
		t.Fatalf("payload count = %d", len(decoded.Packet.Payloads))
	}
	id, ok := decoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadID)
	if !ok || id.IDType != 1 || !bytes.Equal(id.Data, []byte("user@example.com")) {
		t.Fatalf("decoded ID payload = %#v", decoded.Packet.Payloads[0])
	}
	cp, ok := decoded.Packet.Payloads[1].(*ikev2.EncryptedPayloadCP)
	if !ok || cp.ConfigType != ikev2.CP_CFG_REQUEST || len(cp.Attributes) != 2 {
		t.Fatalf("decoded CP payload = %#v", decoded.Packet.Payloads[1])
	}
}

func TestEncryptedPacketRoundTripSKF(t *testing.T) {
	s := newEncryptedPacketTestSession()
	packetBytes, err := s.buildSKFPacket(ikev2.ExchangeINFORMATIONAL, 3, 1, 1, []ikev2.Payload{
		&ikev2.EncryptedPayloadNotify{ProtocolID: ikev2.ProtocolIKE, NotifyType: ikev2.NotifyEAPOnlyAuthentication, Data: []byte{1, 2, 3}},
	})
	if err != nil {
		t.Fatalf("buildSKFPacket: %v", err)
	}
	if packetBytes[16] != ikev2.PayloadSKF {
		t.Fatalf("outer payload = %d, want SKF", packetBytes[16])
	}
	if packetBytes[28] != ikev2.PayloadNotify {
		t.Fatalf("SKF next payload = %d, want Notify", packetBytes[28])
	}
	if got := binary.BigEndian.Uint16(packetBytes[32:34]); got != 1 {
		t.Fatalf("fragment number = %d", got)
	}
	decoded, err := s.decryptEncryptedPacket(packetBytes)
	if err != nil {
		t.Fatalf("decryptEncryptedPacket: %v", err)
	}
	if decoded.FragmentNumber != 1 || decoded.FragmentTotal != 1 {
		t.Fatalf("fragment metadata = %d/%d", decoded.FragmentNumber, decoded.FragmentTotal)
	}
	notify, ok := decoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadNotify)
	if !ok || notify.NotifyType != ikev2.NotifyEAPOnlyAuthentication || !bytes.Equal(notify.Data, []byte{1, 2, 3}) {
		t.Fatalf("decoded notify = %#v", decoded.Packet.Payloads[0])
	}
}

func TestEncryptedInformationalAllowsEmptyPayload(t *testing.T) {
	s := newEncryptedPacketTestSession()
	packetBytes, err := s.buildEncryptedPacket(ikev2.ExchangeINFORMATIONAL, 7, nil)
	if err != nil {
		t.Fatalf("buildEncryptedPacket empty informational: %v", err)
	}
	if packetBytes[16] != ikev2.PayloadSK || packetBytes[28] != ikev2.PayloadNone {
		t.Fatalf("unexpected outer/inner payload: outer=%d inner=%d", packetBytes[16], packetBytes[28])
	}
	decoded, err := s.decryptEncryptedPacketFrom(packetBytes, true)
	if err != nil {
		t.Fatalf("decryptEncryptedPacketFrom: %v", err)
	}
	if decoded.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL || decoded.Packet.Header.MessageID != 7 {
		t.Fatalf("unexpected decoded header: %+v", decoded.Packet.Header)
	}
	if decoded.FirstPayload != ikev2.PayloadNone || len(decoded.Packet.Payloads) != 0 || len(decoded.Plaintext) != 0 {
		t.Fatalf("decoded empty informational = first %d payloads %d plain %x", decoded.FirstPayload, len(decoded.Packet.Payloads), decoded.Plaintext)
	}
}

func TestDecryptAndParseReassemblesSKFOutOfOrder(t *testing.T) {
	s := newEncryptedPacketTestSession()
	payloads := []ikev2.Payload{
		&ikev2.EncryptedPayloadNotify{ProtocolID: ikev2.ProtocolIKE, NotifyType: ikev2.NotifyEAPOnlyAuthentication, Data: bytes.Repeat([]byte{0xAB}, 48)},
		&ikev2.EncryptedPayloadCP{ConfigType: ikev2.CP_CFG_REPLY, Attributes: []ikev2.CPAttribute{
			{Type: ikev2.CPAttrInternalIPv4Address, Value: []byte{10, 20, 30, 40}},
		}},
	}
	plain, err := ikev2.EncodePayloadChain(payloads)
	if err != nil {
		t.Fatalf("EncodePayloadChain: %v", err)
	}
	split := len(plain) / 2
	frag2, err := buildRawSKFPacketForTest(s, ikev2.ExchangeIKE_AUTH, 12, 2, 2, ikev2.PayloadNone, plain[split:])
	if err != nil {
		t.Fatalf("build raw SKF fragment 2: %v", err)
	}
	packet, err := s.decryptAndParse(frag2)
	if err != nil {
		t.Fatalf("decryptAndParse fragment 2: %v", err)
	}
	if packet != nil {
		t.Fatalf("fragment 2 should be buffered, got %#v", packet)
	}

	frag1, err := buildRawSKFPacketForTest(s, ikev2.ExchangeIKE_AUTH, 12, 1, 2, ikev2.PayloadNotify, plain[:split])
	if err != nil {
		t.Fatalf("build raw SKF fragment 1: %v", err)
	}
	packet, err = s.decryptAndParse(frag1)
	if err != nil {
		t.Fatalf("decryptAndParse fragment 1: %v", err)
	}
	if packet == nil || packet.Header == nil {
		t.Fatal("reassembled packet nil")
	}
	if packet.Header.NextPayload != ikev2.PayloadNotify || packet.Header.MessageID != 12 {
		t.Fatalf("unexpected reassembled header: %+v", packet.Header)
	}
	if len(packet.Payloads) != 2 {
		t.Fatalf("payload count = %d", len(packet.Payloads))
	}
	notify, ok := packet.Payloads[0].(*ikev2.EncryptedPayloadNotify)
	if !ok || notify.NotifyType != ikev2.NotifyEAPOnlyAuthentication || !bytes.Equal(notify.Data, bytes.Repeat([]byte{0xAB}, 48)) {
		t.Fatalf("notify = %#v", packet.Payloads[0])
	}
	cp, ok := packet.Payloads[1].(*ikev2.EncryptedPayloadCP)
	if !ok || cp.ConfigType != ikev2.CP_CFG_REPLY || len(cp.Attributes) != 1 ||
		!bytes.Equal(cp.Attributes[0].Value, []byte{10, 20, 30, 40}) {
		t.Fatalf("CP = %#v", packet.Payloads[1])
	}
}

func TestEncryptedPacketIntegrityFailure(t *testing.T) {
	s := newEncryptedPacketTestSession()
	packetBytes, err := s.buildEncryptedPacket(ikev2.ExchangeIKE_AUTH, 1, []ikev2.Payload{
		&ikev2.EncryptedPayloadEAP{Data: []byte{1, 2, 3, 4}},
	})
	if err != nil {
		t.Fatalf("buildEncryptedPacket: %v", err)
	}
	packetBytes[len(packetBytes)-1] ^= 0xff
	if _, err := s.decryptEncryptedPacket(packetBytes); err == nil {
		t.Fatal("decryptEncryptedPacket succeeded after ICV tamper")
	}
}
