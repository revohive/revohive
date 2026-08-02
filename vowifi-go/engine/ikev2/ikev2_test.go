package ikev2

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"net"
	"testing"
)

func TestCalculateNATDetectionHash(t *testing.T) {
	spii := uint64(0x0102030405060708)
	spir := uint64(0x1112131415161718)
	ip := net.ParseIP("192.0.2.10").To4()
	port := uint16(4500)

	var material [18]byte
	binary.BigEndian.PutUint64(material[0:8], spii)
	binary.BigEndian.PutUint64(material[8:16], spir)
	h := sha1.New()
	h.Write(material[:16])
	h.Write(ip)
	binary.BigEndian.PutUint16(material[:2], port)
	h.Write(material[:2])
	want := h.Sum(nil)

	if got := CalculateNATDetectionHash(spii, spir, ip, port); !bytes.Equal(got, want) {
		t.Fatalf("CalculateNATDetectionHash = % X, want % X", got, want)
	}
}

func TestIKEPacketEncodeDecode(t *testing.T) {
	packet := &IKEPacket{
		Header: &IKEHeader{
			SPIi:         0x0102030405060708,
			SPIr:         0,
			Version:      VersionIKEv2,
			ExchangeType: ExchangeIKE_SA_INIT,
			Flags:        FlagInitiator,
		},
		Payloads: []Payload{
			CreateMultiProposalIKE("aes256-sha256-prfsha256-modp2048"),
			&EncryptedPayloadKE{Group: DH_MODP2048, Data: bytes.Repeat([]byte{0xAA}, 256)},
			&EncryptedPayloadNonce{Data: []byte{1, 2, 3, 4}},
		},
	}
	encoded, err := packet.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if encoded[16] != PayloadSA {
		t.Fatalf("header next payload = %d, want SA", encoded[16])
	}
	decoded, err := DecodePacket(encoded)
	if err != nil {
		t.Fatalf("DecodePacket: %v", err)
	}
	if decoded.Header.SPIi != packet.Header.SPIi || len(decoded.Payloads) != 3 {
		t.Fatalf("decoded = %+v payloads=%d", decoded.Header, len(decoded.Payloads))
	}
	if _, ok := decoded.Payloads[0].(*EncryptedPayloadSA); !ok {
		t.Fatalf("payload[0] = %T, want SA", decoded.Payloads[0])
	}
	if ke, ok := decoded.Payloads[1].(*EncryptedPayloadKE); !ok || ke.Group != DH_MODP2048 || len(ke.Data) != 256 {
		t.Fatalf("payload[1] = %#v", decoded.Payloads[1])
	}
}

func TestCPConfigHasFamilies(t *testing.T) {
	cp := &EncryptedPayloadCP{
		ConfigType: CP_CFG_REPLY,
		Attributes: []CPAttribute{
			{Type: CPAttrInternalIPv4Address, Value: net.ParseIP("10.0.0.5").To4()},
			{Type: CPAttrInternalIPv6Address, Value: net.ParseIP("2001:db8::5").To16()},
		},
	}
	cfg := ParseCPConfig(cp)
	if !cfg.HasIPv4() || !cfg.HasIPv6() {
		t.Fatalf("families = ipv4:%v ipv6:%v", cfg.HasIPv4(), cfg.HasIPv6())
	}
}
