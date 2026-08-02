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
	sa, err := CreateMultiProposalIKE("aes256-sha256-prfsha256-modp2048")
	if err != nil {
		t.Fatalf("CreateMultiProposalIKE: %v", err)
	}
	packet := &IKEPacket{
		Header: &IKEHeader{
			SPIi:         0x0102030405060708,
			SPIr:         0,
			Version:      VersionIKEv2,
			ExchangeType: ExchangeIKE_SA_INIT,
			Flags:        FlagInitiator,
		},
		Payloads: []Payload{
			sa,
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

// TestCreateMultiProposalIKELabelParsing locks in the real label parser so it
// can't regress to the old single-default-collapse behaviour. The four default
// labels must decode to the exact on-wire proposals the official binary sends
// (verified against docs/vowifi-official.pcap frame 51), and preset labels must
// honor each token independently — including INTEG != PRF.
func TestCreateMultiProposalIKELabelParsing(t *testing.T) {
	cases := []struct {
		label         string
		encrID        uint16
		encrKeyBits   uint16
		integID       uint16
		prfID         uint16
		dhID          uint16
		expectNoInteg bool
	}{
		// Binary default proposal set (rodata 0x2547293 / 0x254208d).
		{"aes128-sha256-modp2048", ENCR_AES_CBC, 128, AUTH_HMAC_SHA2_256_128, PRF_HMAC_SHA2_256, DH_MODP2048, false},
		{"aes128-sha256-modp1024", ENCR_AES_CBC, 128, AUTH_HMAC_SHA2_256_128, PRF_HMAC_SHA2_256, DH_MODP1024, false},
		{"aes128-sha1-modp1024", ENCR_AES_CBC, 128, AUTH_HMAC_SHA1_96, PRF_HMAC_SHA1, DH_MODP1024, false},
		{"aes256-sha1-modp1024", ENCR_AES_CBC, 256, AUTH_HMAC_SHA1_96, PRF_HMAC_SHA1, DH_MODP1024, false},
		// Preset labels: PRF is an independent token (not the integ hash).
		{"aes256-sha256-prfsha1-modp2048", ENCR_AES_CBC, 256, AUTH_HMAC_SHA2_256_128, PRF_HMAC_SHA1, DH_MODP2048, false},       // O2_de
		{"aes256-sha512-prfsha512-modp1024", ENCR_AES_CBC, 256, AUTH_HMAC_SHA2_512_256, PRF_HMAC_SHA2_512, DH_MODP1024, false}, // 2degrees_nz
		{"aes256-sha256-prfsha256-modp2048", ENCR_AES_CBC, 256, AUTH_HMAC_SHA2_256_128, PRF_HMAC_SHA2_256, DH_MODP2048, false}, // reimpl default
		// AEAD IKE: combined-mode cipher omits the separate INTEG transform.
		{"aes128gcm16-prfsha256-modp2048", ENCR_AES_GCM_16, 128, 0, PRF_HMAC_SHA2_256, DH_MODP2048, true},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			sa, err := CreateMultiProposalIKE(tc.label)
			if err != nil {
				t.Fatalf("CreateMultiProposalIKE: %v", err)
			}
			if len(sa.Proposals) != 1 {
				t.Fatalf("proposal count = %d, want 1", len(sa.Proposals))
			}
			p := sa.Proposals[0]
			encr := findTransform(p.Transforms, TransformEncryption)
			if encr == nil || encr.ID != tc.encrID {
				t.Fatalf("ENCR = %+v, want id %d", encr, tc.encrID)
			}
			if kb := keyLengthBits(*encr); kb != tc.encrKeyBits {
				t.Fatalf("ENCR key bits = %d, want %d", kb, tc.encrKeyBits)
			}
			integ := findTransform(p.Transforms, TransformIntegrity)
			if tc.expectNoInteg {
				if integ != nil {
					t.Fatalf("expected no INTEG transform, got %+v", integ)
				}
			} else if integ == nil || integ.ID != tc.integID {
				t.Fatalf("INTEG = %+v, want id %d", integ, tc.integID)
			}
			prf := findTransform(p.Transforms, TransformPRF)
			if prf == nil || prf.ID != tc.prfID {
				t.Fatalf("PRF = %+v, want id %d", prf, tc.prfID)
			}
			dh := findTransform(p.Transforms, TransformDiffieHellman)
			if dh == nil || dh.ID != tc.dhID {
				t.Fatalf("DH = %+v, want id %d", dh, tc.dhID)
			}
		})
	}
}

// TestCreateMultiProposalIKERejectsUnknownToken ensures a misconfigured preset
// fails loudly instead of silently emitting the wrong crypto.
func TestCreateMultiProposalIKERejectsUnknownToken(t *testing.T) {
	if _, err := CreateMultiProposalIKE("aes256-sha256-prfsha256-modp9999"); err == nil {
		t.Fatal("expected error for unknown dh token modp9999")
	}
	if _, err := CreateMultiProposalIKE("aes999-sha256-prfsha256-modp2048"); err == nil {
		t.Fatal("expected error for unknown encr token aes999")
	}
	if _, err := CreateMultiProposalIKE("aes256-sha256"); err == nil {
		t.Fatal("expected error for IKE label missing DH")
	}
}

func findTransform(ts []Transform, typ uint8) *Transform {
	for i := range ts {
		if ts[i].Type == typ {
			return &ts[i]
		}
	}
	return nil
}

func keyLengthBits(t Transform) uint16 {
	for _, a := range t.Attributes {
		if a.Type == AttrKeyLength {
			return a.Value
		}
	}
	return 0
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
