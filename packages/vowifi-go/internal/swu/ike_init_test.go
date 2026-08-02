package swu

import (
	"bytes"
	"net"
	"testing"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
)

func TestGenerateIKESAKeysRFC7296Section214KAT(t *testing.T) {
	// Expected bytes were generated independently with OpenSSL HMAC-SHA256.
	s := NewSession(&Config{
		SPIr:         0x1112131415161718,
		IKEProposals: []string{"aes128-sha256-prfsha256-modp2048"},
	}, nil)
	s.spii = 0x0102030405060708
	ni := ikev2.DecodeHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	nr := ikev2.DecodeHex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	shared := ikev2.DecodeHex(
		"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" +
			"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
	)
	s.SetNonces(ni, nil)
	s.setDHForTest(&ikev2.DiffieHellman{Group: ikev2.DH_MODP2048, SharedKey: shared})
	if err := s.GenerateIKESAKeys(nr); err != nil {
		t.Fatalf("GenerateIKESAKeys: %v", err)
	}

	if got, want := s.prf.Compute(append(clone(ni), nr...), shared), ikev2.DecodeHex("75f3ac8b5afcce9871da3a5d84d0248ecbbd22bf70390b3c000dbda8738199d7"); !bytes.Equal(got, want) {
		t.Fatalf("SKEYSEED = %x, want %x", got, want)
	}
	keys := s.Keys()
	if keys == nil {
		t.Fatal("keys nil")
	}
	for _, check := range []struct {
		name string
		got  []byte
		want string
	}{
		{name: "SK_d", got: keys.SKD, want: "38a9688e4fa53379d9708f124497c0fb8e947eb0507b018ec706d534f9e346e1"},
		{name: "SK_ai", got: keys.SKAi, want: "4c2b11c55a8637526b8053a76f1081b22c8434e0ace51bfc66d98de42b630098"},
		{name: "SK_ar", got: keys.SKAr, want: "b06ac9e8ef0c81d7607c2fb75a3008a7c80042a1f717dedc1fc72378790fecb4"},
		{name: "SK_ei", got: keys.SKEi, want: "69b84422e54e263747246ef8cf52063a"},
		{name: "SK_er", got: keys.SKEr, want: "d9233c350664eac97539146dec5b6aa5"},
		{name: "SK_pi", got: keys.SKPi, want: "e52b4f4eecc35dbfc871862186b9ef1d7a16233d20d3120d9acaa80c33ff0447"},
		{name: "SK_pr", got: keys.SKPr, want: "a3527d7ec36d4253a78f38362fe7a2aa7eeb7c6d801c6a316d6db4ecc73b87b0"},
	} {
		want := ikev2.DecodeHex(check.want)
		if !bytes.Equal(check.got, want) {
			t.Errorf("%s = %x, want %x", check.name, check.got, want)
		}
	}
}

func TestBuildIKESAInitPacket(t *testing.T) {
	s := NewSession(&Config{
		LocalAddr:    "192.0.2.10:500",
		RemoteAddr:   "198.51.100.20:500",
		DHGroup:      ikev2.DH_MODP2048,
		IKEProposals: []string{"aes256-sha256-prfsha256-modp2048"},
	}, nil)
	packetBytes, err := s.buildIKESAInitPacket()
	if err != nil {
		t.Fatalf("buildIKESAInitPacket: %v", err)
	}
	packet, err := ikev2.DecodePacket(packetBytes)
	if err != nil {
		t.Fatalf("DecodePacket: %v", err)
	}
	if packet.Header.ExchangeType != ikev2.ExchangeIKE_SA_INIT || packet.Header.Flags != ikev2.FlagInitiator {
		t.Fatalf("unexpected header: %+v", packet.Header)
	}
	if len(packet.Payloads) != 6 {
		t.Fatalf("payload count = %d, want SA/KE/Nonce/NAT-D-src/NAT-D-dest/Frag", len(packet.Payloads))
	}
	if _, ok := packet.Payloads[0].(*ikev2.EncryptedPayloadSA); !ok {
		t.Fatalf("payload[0] = %T", packet.Payloads[0])
	}
	if ke, ok := packet.Payloads[1].(*ikev2.EncryptedPayloadKE); !ok || ke.Group != ikev2.DH_MODP2048 || len(ke.Data) != 256 {
		t.Fatalf("payload[1] = %#v", packet.Payloads[1])
	}
	if nonce, ok := packet.Payloads[2].(*ikev2.EncryptedPayloadNonce); !ok || len(nonce.Data) != 32 {
		t.Fatalf("payload[2] = %#v", packet.Payloads[2])
	}
	if notify, ok := packet.Payloads[3].(*ikev2.EncryptedPayloadNotify); !ok || notify.NotifyType != ikev2.NotifyNATDetectionSourceIP || len(notify.Data) != 20 {
		t.Fatalf("payload[3] = %#v", packet.Payloads[3])
	}
	if notify, ok := packet.Payloads[4].(*ikev2.EncryptedPayloadNotify); !ok || notify.NotifyType != ikev2.NotifyNATDetectionDestinationIP || len(notify.Data) != 20 {
		t.Fatalf("payload[4] = %#v", packet.Payloads[4])
	}
	if notify, ok := packet.Payloads[5].(*ikev2.EncryptedPayloadNotify); !ok || notify.NotifyType != ikev2.NotifyFragmentationSupported {
		t.Fatalf("payload[5] = %#v", packet.Payloads[5])
	}
}

// TestDefaultIKEProposalsMatchBinary locks in the no-preset default proposal set
// to the exact 4 proposals the official binary emits (docs/vowifi-official.pcap
// frame 51): DH groups 14, 2, 2, 2 — i.e. group 2 (modp1024) is offered, which a
// Telekom-class ePDG mandates. Regression guard for the connection failure.
func TestDefaultIKEProposalsMatchBinary(t *testing.T) {
	sa, err := ikev2.CreateMultiProposalIKE(DefaultIKEProposals...)
	if err != nil {
		t.Fatalf("CreateMultiProposalIKE: %v", err)
	}
	if len(sa.Proposals) != 4 {
		t.Fatalf("default proposals = %d, want 4", len(sa.Proposals))
	}
	wantDH := []uint16{ikev2.DH_MODP2048, ikev2.DH_MODP1024, ikev2.DH_MODP1024, ikev2.DH_MODP1024}
	for i, p := range sa.Proposals {
		var dh uint16
		for _, tr := range p.Transforms {
			if tr.Type == ikev2.TransformDiffieHellman {
				dh = tr.ID
			}
		}
		if dh != wantDH[i] {
			t.Fatalf("proposal #%d DH = %d, want %d", i+1, dh, wantDH[i])
		}
	}
}

// TestDefaultESPProposalsMatchBinary locks in the no-preset Child SA proposal
// set from the binary's CreateMultiProposalESP default branch (0x12ee760). The
// real Telekom/O2 ePDG rejected the old single ESP-CBC/SHA256 proposal with
// NO_PROPOSAL_CHOSEN before EAP.
func TestDefaultESPProposalsMatchBinary(t *testing.T) {
	sa, err := buildESPProposalsWithSPI(0x01020304, DefaultESPProposals)
	if err != nil {
		t.Fatalf("buildESPProposalsWithSPI: %v", err)
	}
	if len(sa.Proposals) != 4 {
		t.Fatalf("default ESP proposals = %d, want 4", len(sa.Proposals))
	}
	tests := []struct {
		encrID  uint16
		keyBits uint16
		integID uint16
	}{
		{ikev2.ENCR_AES_GCM_16, 256, 0},
		{ikev2.ENCR_AES_GCM_16, 128, 0},
		{ikev2.ENCR_AES_CBC, 128, ikev2.AUTH_HMAC_SHA2_256_128},
		{ikev2.ENCR_AES_CBC, 128, ikev2.AUTH_HMAC_SHA1_96},
	}
	for i, tt := range tests {
		p := sa.Proposals[i]
		if p.ProtocolID != ikev2.ProtocolESP {
			t.Fatalf("proposal #%d ProtocolID = %d, want ESP", i+1, p.ProtocolID)
		}
		if !bytes.Equal(p.SPI, []byte{1, 2, 3, 4}) {
			t.Fatalf("proposal #%d SPI = %x, want 01020304", i+1, p.SPI)
		}
		encr := swuProposalTransform(p, ikev2.TransformEncryption)
		if encr == nil || encr.ID != tt.encrID || swuTransformKeyLength(*encr) != tt.keyBits {
			t.Fatalf("proposal #%d ENCR = %#v, want id=%d key=%d", i+1, encr, tt.encrID, tt.keyBits)
		}
		integ := swuProposalTransform(p, ikev2.TransformIntegrity)
		if tt.integID == 0 {
			if integ != nil {
				t.Fatalf("proposal #%d INTEG = %#v, want omitted", i+1, integ)
			}
		} else if integ == nil || integ.ID != tt.integID {
			t.Fatalf("proposal #%d INTEG = %#v, want id=%d", i+1, integ, tt.integID)
		}
		esn := swuProposalTransform(p, ikev2.TransformExtendedSequence)
		if esn == nil || esn.ID != ikev2.ESNNo {
			t.Fatalf("proposal #%d ESN = %#v, want ESNNo", i+1, esn)
		}
	}
}

func TestHandleIKESAInitRespGeneratesKeys(t *testing.T) {
	s := NewSession(&Config{
		LocalAddr:    "192.0.2.10:500",
		RemoteAddr:   "198.51.100.20:500",
		DHGroup:      ikev2.DH_MODP2048,
		IKEProposals: []string{"aes256-sha256-prfsha256-modp2048"},
	}, nil)
	initBytes, err := s.buildIKESAInitPacket()
	if err != nil {
		t.Fatalf("buildIKESAInitPacket: %v", err)
	}
	initPacket, err := ikev2.DecodePacket(initBytes)
	if err != nil {
		t.Fatalf("DecodePacket(init): %v", err)
	}
	var initKE *ikev2.EncryptedPayloadKE
	for _, payload := range initPacket.Payloads {
		if ke, ok := payload.(*ikev2.EncryptedPayloadKE); ok {
			initKE = ke
			break
		}
	}
	if initKE == nil {
		t.Fatal("init KE missing")
	}
	responderDH, err := ikev2.NewDiffieHellman(ikev2.DH_MODP2048)
	if err != nil {
		t.Fatalf("NewDiffieHellman: %v", err)
	}
	if err := responderDH.GenerateKey(); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := responderDH.ComputeSharedSecret(initKE.Data); err != nil {
		t.Fatalf("responder ComputeSharedSecret: %v", err)
	}
	resp := &ikev2.IKEPacket{
		Header: &ikev2.IKEHeader{
			SPIi:         initPacket.Header.SPIi,
			SPIr:         0x1112131415161718,
			Version:      ikev2.VersionIKEv2,
			ExchangeType: ikev2.ExchangeIKE_SA_INIT,
			Flags:        ikev2.FlagResponse,
		},
		Payloads: []ikev2.Payload{
			mustIKE(t, "aes256-sha256-prfsha256-modp2048"),
			&ikev2.EncryptedPayloadKE{Group: ikev2.DH_MODP2048, Data: responderDH.PublicKeyBytes()},
			&ikev2.EncryptedPayloadNonce{Data: bytes.Repeat([]byte{0x42}, 32)},
		},
	}
	respBytes, err := resp.Encode()
	if err != nil {
		t.Fatalf("resp Encode: %v", err)
	}
	if err := s.handleIKESAInitResp(respBytes); err != nil {
		t.Fatalf("handleIKESAInitResp: %v", err)
	}
	keys := s.Keys()
	if keys == nil || len(keys.SKD) != 32 || len(keys.SKEi) != 32 || len(keys.SKPr) != 32 {
		t.Fatalf("unexpected keys: %+v", keys)
	}
	if s.spir != 0x1112131415161718 {
		t.Fatalf("SPIr = %#x", s.spir)
	}
	if got := s.nextIKEMessageID(); got != 1 {
		t.Fatalf("first IKE_AUTH message ID = %d, want 1", got)
	}
}

func TestHandleIKESAInitRespNATDetectionSwitchesToUDP4500(t *testing.T) {
	socket, err := swutransport.NewSocketManager("192.0.2.10:45000", "198.51.100.20:500")
	if err != nil {
		t.Fatalf("NewSocketManager: %v", err)
	}
	s := NewSession(&Config{
		LocalAddr:    "192.0.2.10:45000",
		RemoteAddr:   "198.51.100.20:500",
		DHGroup:      ikev2.DH_MODP2048,
		IKEProposals: []string{"aes256-sha256-prfsha256-modp2048"},
	}, nil)
	s.socket = socket
	initBytes, err := s.buildIKESAInitPacket()
	if err != nil {
		t.Fatalf("buildIKESAInitPacket: %v", err)
	}
	initPacket, err := ikev2.DecodePacket(initBytes)
	if err != nil {
		t.Fatalf("DecodePacket(init): %v", err)
	}
	initKE := firstKEPayload(initPacket)
	if initKE == nil {
		t.Fatal("init KE missing")
	}
	responderDH, err := ikev2.NewDiffieHellman(ikev2.DH_MODP2048)
	if err != nil {
		t.Fatalf("NewDiffieHellman: %v", err)
	}
	if err := responderDH.GenerateKey(); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := responderDH.ComputeSharedSecret(initKE.Data); err != nil {
		t.Fatalf("responder ComputeSharedSecret: %v", err)
	}
	spir := uint64(0x1112131415161718)
	resp := &ikev2.IKEPacket{
		Header: &ikev2.IKEHeader{
			SPIi:         initPacket.Header.SPIi,
			SPIr:         spir,
			Version:      ikev2.VersionIKEv2,
			ExchangeType: ikev2.ExchangeIKE_SA_INIT,
			Flags:        ikev2.FlagResponse,
		},
		Payloads: []ikev2.Payload{
			mustIKE(t, "aes256-sha256-prfsha256-modp2048"),
			&ikev2.EncryptedPayloadKE{Group: ikev2.DH_MODP2048, Data: responderDH.PublicKeyBytes()},
			&ikev2.EncryptedPayloadNonce{Data: bytes.Repeat([]byte{0x42}, 32)},
			&ikev2.EncryptedPayloadNotify{
				ProtocolID: ikev2.ProtocolIKE,
				NotifyType: ikev2.NotifyNATDetectionSourceIP,
				Data:       ikev2.CalculateNATDetectionHash(initPacket.Header.SPIi, spir, net.ParseIP("198.51.100.20").To4(), 500),
			},
			&ikev2.EncryptedPayloadNotify{
				ProtocolID: ikev2.ProtocolIKE,
				NotifyType: ikev2.NotifyNATDetectionDestinationIP,
				Data:       bytes.Repeat([]byte{0x00}, 20),
			},
		},
	}
	respBytes, err := resp.Encode()
	if err != nil {
		t.Fatalf("resp Encode: %v", err)
	}
	if err := s.handleIKESAInitResp(respBytes); err != nil {
		t.Fatalf("handleIKESAInitResp: %v", err)
	}
	if got := socket.RemotePort(); got != 4500 {
		t.Fatalf("RemotePort = %d, want 4500 after NAT detection", got)
	}
	if !s.natDetected {
		t.Fatal("session natDetected = false")
	}
}

func TestHandleIKESAInitRespInvalidKESwitchesGroup(t *testing.T) {
	// RFC 7296 §2.7: an INVALID_KE_PAYLOAD response tells us the DH group the
	// responder wants; the next IKE_SA_INIT must be rebuilt with that group.
	s := newEncryptedPacketTestSession()
	resp := &ikev2.IKEPacket{
		Header: &ikev2.IKEHeader{
			SPIi:         s.spii,
			SPIr:         0x1112131415161718,
			Version:      ikev2.VersionIKEv2,
			ExchangeType: ikev2.ExchangeIKE_SA_INIT,
			Flags:        ikev2.FlagResponse,
		},
		Payloads: []ikev2.Payload{
			&ikev2.EncryptedPayloadNotify{
				ProtocolID: ikev2.ProtocolIKE,
				NotifyType: ikev2.NotifyInvalidKEPayload,
				Data:       []byte{0x00, byte(ikev2.DH_MODP1024)},
			},
		},
	}
	respBytes, err := resp.Encode()
	if err != nil {
		t.Fatalf("encode response: %v", err)
	}
	err = s.handleIKESAInitResp(respBytes)
	ne, ok := err.(*NegotiationError)
	if !ok || !ne.Retryable {
		t.Fatalf("expected retryable NegotiationError, got %v", err)
	}
	if s.forcedDHGroup != ikev2.DH_MODP1024 {
		t.Fatalf("forcedDHGroup = %d, want %d", s.forcedDHGroup, ikev2.DH_MODP1024)
	}
	if s.dh != nil {
		t.Fatal("dh should be reset so the retry regenerates the KE")
	}
	if _, err := s.buildIKESAInitPacket(); err != nil {
		t.Fatalf("rebuild IKE_SA_INIT: %v", err)
	}
	if s.dh == nil || s.dh.Group != ikev2.DH_MODP1024 {
		t.Fatalf("rebuilt DH group = %+v, want %d", s.dh, ikev2.DH_MODP1024)
	}
}
