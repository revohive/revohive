package swu

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	enginecrypto "github.com/iniwex5/vowifi-go/engine/crypto"
	"github.com/iniwex5/vowifi-go/engine/eap"
	"github.com/iniwex5/vowifi-go/engine/ikev2"
	"github.com/iniwex5/vowifi-go/engine/ipsec"
	"github.com/iniwex5/vowifi-go/engine/sim"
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

func TestNewSessionSeedsFastReauth(t *testing.T) {
	cfg := &Config{
		FastReauthID:    "fast-id",
		FastReauthMK:    []byte{1, 2, 3},
		FastReauthKEncr: []byte{4, 5},
		FastReauthKAut:  []byte{6, 7},
	}
	s := NewSession(cfg, nil)
	if s == nil || s.fastReauthCtx == nil || !s.fastReauthCtx.CanUseReauth() {
		t.Fatalf("NewSession fast reauth not initialized: %#v", s)
	}
	if s.spii == 0 {
		t.Fatal("SPIi not initialized")
	}
}

func TestBuildAlgorithmPlan(t *testing.T) {
	plan := buildAlgorithmPlan(&Config{
		AllowEncryption: true,
		IKEProposals:    []string{"ike-aes256-sha256"},
		ESPProposals:    []string{"esp-aes256-sha256"},
	})
	if !plan.allowsEncryption("ike") || !plan.allowsEncryption("esp") {
		t.Fatalf("plan should allow ike and esp: %#v", plan)
	}
	if plan.effectiveAlgSetLabel() != "ike+esp" {
		t.Fatalf("label = %q", plan.effectiveAlgSetLabel())
	}

	plain := buildAlgorithmPlan(&Config{AllowEncryption: true, AlgorithmPolicy: "plain"})
	if plain.allowsEncryption("ike") {
		t.Fatal("plain policy should disable encryption")
	}
}

func TestNegotiatedAuthLifetimeDrivesRekeyAndReauthIntervals(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	s.cfg.ChildSARekeyIntervalSeconds = 111
	s.cfg.IKESARekeyIntervalSeconds = 222
	s.cfg.ReauthIntervalSeconds = 2000

	if err := s.applyAuthLifetime(1000, "test", false); err != nil {
		t.Fatalf("applyAuthLifetime: %v", err)
	}
	if got := s.authLifetimeIntervalSeconds(); got != 1000 {
		t.Fatalf("authLifetime = %d, want 1000", got)
	}
	if got := s.childSARekeyIntervalSeconds(); got != 800 {
		t.Fatalf("childSARekeyIntervalSeconds = %d, want 800", got)
	}
	if got := s.ikeSARekeyIntervalSeconds(); got != 875 {
		t.Fatalf("ikeSARekeyIntervalSeconds = %d, want 875", got)
	}
	if got := s.reauthIntervalSeconds(); got != 900 {
		t.Fatalf("reauthIntervalSeconds = %d, want 900", got)
	}

	s.cfg.ReauthIntervalSeconds = 120
	if got := s.reauthIntervalSeconds(); got != 120 {
		t.Fatalf("short configured reauthIntervalSeconds = %d, want 120", got)
	}
}

func TestDefaultSALifetimeArmsRekeyAndReauthIntervals(t *testing.T) {
	s := NewSession(&Config{}, nil)
	if got, want := s.childSARekeyIntervalSeconds(), 23040; got != want {
		t.Fatalf("childSARekeyIntervalSeconds = %d, want %d", got, want)
	}
	if got, want := s.ikeSARekeyIntervalSeconds(), 25200; got != want {
		t.Fatalf("ikeSARekeyIntervalSeconds = %d, want %d", got, want)
	}
	if got, want := s.reauthIntervalSeconds(), 25920; got != want {
		t.Fatalf("reauthIntervalSeconds = %d, want %d", got, want)
	}
}

func TestAuthLifetimeSecondsFromNotify(t *testing.T) {
	data := make([]byte, 4)
	binary.BigEndian.PutUint32(data, 28800)
	notify := &ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyAuthLifetime, Data: data}
	if got, err := authLifetimeSecondsFromNotify(notify); err != nil || got != 28800 {
		t.Fatalf("authLifetimeSecondsFromNotify = %d, %v; want 28800, nil", got, err)
	}

	zero := &ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyAuthLifetime, Data: []byte{0, 0, 0, 0}}
	if got, err := authLifetimeSecondsFromNotify(zero); err != nil || got != 1 {
		t.Fatalf("zero AUTH_LIFETIME = %d, %v; want 1, nil", got, err)
	}

	invalid := &ikev2.EncryptedPayloadNotify{
		ProtocolID: ikev2.ProtocolIKE,
		NotifyType: ikev2.NotifyAuthLifetime,
		Data:       data,
	}
	if _, err := authLifetimeSecondsFromNotify(invalid); err == nil {
		t.Fatal("AUTH_LIFETIME with IKE protocol ID was accepted")
	}
	invalid = &ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyAuthLifetime, Data: data[:3]}
	if _, err := authLifetimeSecondsFromNotify(invalid); err == nil {
		t.Fatal("short AUTH_LIFETIME was accepted")
	}
}

func TestSameCPNetworkConfigComparesAddressSets(t *testing.T) {
	left := ikev2.CPConfig{
		IPv4Addrs: []net.IP{net.ParseIP("192.0.2.10")},
		IPv6Addrs: []net.IP{net.ParseIP("2001:db8::10"), net.ParseIP("2001:db8::11")},
		DNS:       []net.IP{net.ParseIP("2001:db8::53"), net.ParseIP("192.0.2.53")},
		Raw:       []ikev2.CPAttribute{{Type: 999, Value: []byte{1}}},
	}
	right := ikev2.CPConfig{
		IPv4Addrs: []net.IP{net.IPv4(192, 0, 2, 10)},
		IPv6Addrs: []net.IP{net.ParseIP("2001:db8::11"), net.ParseIP("2001:db8::10")},
		DNS:       []net.IP{net.IPv4(192, 0, 2, 53), net.ParseIP("2001:db8::53")},
		Raw:       []ikev2.CPAttribute{{Type: 1000, Value: []byte{2}}},
	}
	if !sameCPNetworkConfig(left, right) {
		t.Fatal("semantically equal CP network configurations did not match")
	}

	right.IPv6Addrs[0] = net.ParseIP("2001:db8::12")
	if sameCPNetworkConfig(left, right) {
		t.Fatal("changed internal address was accepted for in-place reauthentication")
	}
	right.IPv6Addrs[0] = net.ParseIP("2001:db8::11")
	right.DNS = right.DNS[:1]
	if sameCPNetworkConfig(left, right) {
		t.Fatal("changed DNS configuration was accepted for in-place reauthentication")
	}
}

func TestIKEReauthFailureSignalsSessionDown(t *testing.T) {
	down := make(chan struct{}, 1)
	s := NewSession(&Config{OnSessionDown: func() { down <- struct{}{} }}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.runIKEReauthLoop(ctx, 0)
	s.Reauthenticate()
	select {
	case <-down:
		// A failed full reauthentication must escape to the runtime recovery loop.
	case <-time.After(time.Second):
		t.Fatal("failed IKE reauthentication did not signal session down")
	}
}

func TestSessionDownCallbackRunsOnce(t *testing.T) {
	down := make(chan struct{}, 2)
	s := NewSession(&Config{OnSessionDown: func() { down <- struct{}{} }}, nil)
	s.triggerSessionDown()
	s.triggerSessionDown()
	select {
	case <-down:
	case <-time.After(time.Second):
		t.Fatal("session-down callback was not invoked")
	}
	select {
	case <-down:
		t.Fatal("session-down callback was invoked more than once")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestCurrentEAPIdentityBuildsNAIFromIMSI(t *testing.T) {
	s := NewSession(&Config{IMSI: "001010123456789", MCC: "001", MNC: "01"}, nil)
	if got, want := s.currentEAPIdentity(), "0001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"; got != want {
		t.Fatalf("currentEAPIdentity() = %q, want %q", got, want)
	}

	s = NewSession(&Config{
		IMSI:         "001010123456789",
		MCC:          "001",
		MNC:          "01",
		FastReauthID: "fast@example.test",
	}, nil)
	if got := s.currentEAPIdentity(); got != "fast@example.test" {
		t.Fatalf("currentEAPIdentity() = %q, want fast reauth ID", got)
	}
}

func TestGenerateIKESAKeysRFC7296Section214KAT(t *testing.T) {
	// Expected bytes were generated independently with OpenSSL HMAC-SHA256.
	s := NewSession(&Config{
		SPIr:         0x1112131415161718,
		IKEProposals: []string{"aes128-sha256-prfsha256-modp2048"},
	}, nil)
	s.spii = 0x0102030405060708
	ni := enginecrypto.DecodeHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	nr := enginecrypto.DecodeHex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	shared := enginecrypto.DecodeHex(
		"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" +
			"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
	)
	s.SetNonces(ni, nil)
	s.setDHForTest(&enginecrypto.DiffieHellman{Group: ikev2.DH_MODP2048, SharedKey: shared})
	if err := s.GenerateIKESAKeys(nr); err != nil {
		t.Fatalf("GenerateIKESAKeys: %v", err)
	}

	if got, want := s.prf.Compute(append(clone(ni), nr...), shared), enginecrypto.DecodeHex("75f3ac8b5afcce9871da3a5d84d0248ecbbd22bf70390b3c000dbda8738199d7"); !bytes.Equal(got, want) {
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
		want := enginecrypto.DecodeHex(check.want)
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
	responderDH, err := enginecrypto.NewDiffieHellman(ikev2.DH_MODP2048)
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
	socket, err := ipsec.NewSocketManager("192.0.2.10:45000", "198.51.100.20:500")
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
	responderDH, err := enginecrypto.NewDiffieHellman(ikev2.DH_MODP2048)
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

func TestBuildIKEAuthInitPayloads(t *testing.T) {
	identity := "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	s := NewSession(&Config{
		Identity:     identity,
		ChildSPIi:    0x01020304,
		ESPProposals: []string{"aes256-sha256-prfsha256-modp2048"},
	}, nil)
	payloads, err := s.buildIKEAuthInitPayloads()
	if err != nil {
		t.Fatalf("buildIKEAuthInitPayloads: %v", err)
	}
	if len(payloads) != 10 {
		t.Fatalf("payload count = %d", len(payloads))
	}
	id, ok := payloads[0].(*ikev2.EncryptedPayloadID)
	if !ok || id.PayloadType != ikev2.PayloadIDi || id.IDType != ikev2.IDTypeRFC822Addr || string(id.Data) != identity {
		t.Fatalf("IDi payload = %#v", payloads[0])
	}
	idr, ok := payloads[1].(*ikev2.EncryptedPayloadID)
	if !ok || idr.PayloadType != ikev2.PayloadIDr || idr.IDType != ikev2.IDTypeFQDN || string(idr.Data) != "ims" {
		t.Fatalf("IDr payload = %#v", payloads[1])
	}
	cp, ok := payloads[2].(*ikev2.EncryptedPayloadCP)
	if !ok || cp.ConfigType != ikev2.CP_CFG_REQUEST {
		t.Fatalf("CP payload = %#v", payloads[2])
	}
	if got, want := cpAttributeTypes(cp), []uint16{
		ikev2.CPAttrInternalIPv4Address,
		ikev2.CPAttrInternalIPv4DNS,
		cpAttrInternalIPv4PCSCF,
		ikev2.CPAttrInternalIPv6Address,
		ikev2.CPAttrInternalIPv6DNS,
		cpAttrInternalIPv6PCSCF,
		cpAttr3GPPIPv6Prefix,
	}; !equalUint16s(got, want) {
		t.Fatalf("CP attrs = %v, want %v", got, want)
	}
	if len(cp.Attributes[3].Value) != 17 || cp.Attributes[3].Value[16] != 64 {
		t.Fatalf("IPv6 CP prefix attr = %x", cp.Attributes[3].Value)
	}
	sa, ok := payloads[3].(*ikev2.EncryptedPayloadSA)
	if !ok || len(sa.Proposals) != 1 || sa.Proposals[0].ProtocolID != ikev2.ProtocolESP ||
		!bytes.Equal(sa.Proposals[0].SPI, []byte{1, 2, 3, 4}) {
		t.Fatalf("SA payload = %#v", payloads[3])
	}
	tsi, ok := payloads[4].(*ikev2.EncryptedPayloadTS)
	if !ok || tsi.PayloadType != ikev2.PayloadTSi || len(tsi.Selectors) != 2 ||
		tsi.Selectors[0].Type != ikev2.TSIPv4AddrRange || tsi.Selectors[1].Type != ikev2.TSIPv6AddrRange {
		t.Fatalf("TSi payload = %#v", payloads[4])
	}
	tsr, ok := payloads[5].(*ikev2.EncryptedPayloadTS)
	if !ok || tsr.PayloadType != ikev2.PayloadTSr || len(tsr.Selectors) != 2 {
		t.Fatalf("TSr payload = %#v", payloads[5])
	}
	notify, ok := payloads[6].(*ikev2.EncryptedPayloadNotify)
	if !ok || notify.ProtocolID != ikev2.ProtocolIKE || notify.NotifyType != ikev2.NotifyEAPOnlyAuthentication {
		t.Fatalf("EAP_ONLY notify = %#v", payloads[6])
	}
	if n, ok := payloads[7].(*ikev2.EncryptedPayloadNotify); !ok || n.NotifyType != ikev2.NotifyMOBIKESupported {
		t.Fatalf("MOBIKE notify = %#v", payloads[7])
	}
	if n, ok := payloads[8].(*ikev2.EncryptedPayloadNotify); !ok || n.NotifyType != ikev2.NotifyVendorStatus16410 {
		t.Fatalf("vendor 16410 notify = %#v", payloads[8])
	}
	if n, ok := payloads[9].(*ikev2.EncryptedPayloadNotify); !ok || n.NotifyType != ikev2.NotifyInitialContact {
		t.Fatalf("INITIAL_CONTACT notify = %#v", payloads[9])
	}
}

func TestIKEAuthInitIPStackBranches(t *testing.T) {
	tests := []struct {
		name    string
		ipStack string
		cpTypes []uint16
		tsTypes []byte
	}{
		{
			name:    "ipv4",
			ipStack: "ipv4",
			cpTypes: []uint16{ikev2.CPAttrInternalIPv4Address, ikev2.CPAttrInternalIPv4DNS, cpAttrInternalIPv4PCSCF},
			tsTypes: []byte{ikev2.TSIPv4AddrRange},
		},
		{
			name:    "ipv6",
			ipStack: "ipv6",
			cpTypes: []uint16{ikev2.CPAttrInternalIPv6Address, ikev2.CPAttrInternalIPv6DNS, cpAttrInternalIPv6PCSCF, cpAttr3GPPIPv6Prefix},
			tsTypes: []byte{ikev2.TSIPv6AddrRange},
		},
		{
			name:    "dual default",
			ipStack: "",
			cpTypes: []uint16{ikev2.CPAttrInternalIPv4Address, ikev2.CPAttrInternalIPv4DNS, cpAttrInternalIPv4PCSCF, ikev2.CPAttrInternalIPv6Address, ikev2.CPAttrInternalIPv6DNS, cpAttrInternalIPv6PCSCF, cpAttr3GPPIPv6Prefix},
			tsTypes: []byte{ikev2.TSIPv4AddrRange, ikev2.TSIPv6AddrRange},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewSession(&Config{
				Identity:  "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org",
				IPStack:   tt.ipStack,
				ChildSPIi: 0x01020304,
			}, nil)
			payloads, err := s.buildIKEAuthInitPayloads()
			if err != nil {
				t.Fatalf("buildIKEAuthInitPayloads: %v", err)
			}
			cp := payloads[2].(*ikev2.EncryptedPayloadCP)
			if got := cpAttributeTypes(cp); !equalUint16s(got, tt.cpTypes) {
				t.Fatalf("CP attrs = %v, want %v", got, tt.cpTypes)
			}
			tsi := payloads[4].(*ikev2.EncryptedPayloadTS)
			if got := trafficSelectorTypes(tsi); !equalBytes(got, tt.tsTypes) {
				t.Fatalf("TS types = %v, want %v", got, tt.tsTypes)
			}
		})
	}
}

func TestBuildIKEAuthInitPacketEncryptsPayloads(t *testing.T) {
	s := newEncryptedPacketTestSession()
	s.cfg.Identity = "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	s.cfg.IPStack = "ipv4"
	s.childSPIi = 0x0a0b0c0d
	s.msgBuffer = []byte("ike-sa-init-request")
	packetBytes, err := s.buildIKEAuthInitPacket()
	if err != nil {
		t.Fatalf("buildIKEAuthInitPacket: %v", err)
	}
	if !bytes.Equal(s.msgBuffer, []byte("ike-sa-init-request")) {
		t.Fatalf("IKE_SA_INIT msgBuffer was overwritten: %x", s.msgBuffer)
	}
	if packetBytes[16] != ikev2.PayloadSK || packetBytes[28] != ikev2.PayloadIDi {
		t.Fatalf("unexpected encrypted headers: outer=%d inner=%d", packetBytes[16], packetBytes[28])
	}
	decoded, err := s.decryptEncryptedPacketFrom(packetBytes, true)
	if err != nil {
		t.Fatalf("decrypt outbound: %v", err)
	}
	if decoded.Packet.Header.ExchangeType != ikev2.ExchangeIKE_AUTH ||
		decoded.Packet.Header.MessageID != 1 ||
		decoded.Packet.Header.Flags != ikev2.FlagInitiator {
		t.Fatalf("unexpected header: %+v", decoded.Packet.Header)
	}
	if len(decoded.Packet.Payloads) != 10 {
		t.Fatalf("payload count = %d", len(decoded.Packet.Payloads))
	}
	cp, ok := decoded.Packet.Payloads[2].(*ikev2.EncryptedPayloadCP)
	if !ok || !equalUint16s(cpAttributeTypes(cp), []uint16{ikev2.CPAttrInternalIPv4Address, ikev2.CPAttrInternalIPv4DNS, cpAttrInternalIPv4PCSCF}) {
		t.Fatalf("decoded CP = %#v", decoded.Packet.Payloads[2])
	}
	sa, ok := decoded.Packet.Payloads[3].(*ikev2.EncryptedPayloadSA)
	if !ok || len(sa.Proposals) != len(DefaultESPProposals) {
		t.Fatalf("decoded SA = %#v", decoded.Packet.Payloads[3])
	}
	for i, p := range sa.Proposals {
		if !bytes.Equal(p.SPI, []byte{0x0a, 0x0b, 0x0c, 0x0d}) {
			t.Fatalf("decoded SA proposal #%d SPI = %x, want 0a0b0c0d", i+1, p.SPI)
		}
	}
}

func TestBuildIKEAuthFinalPayloadsMatchesBinaryFormula(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	payloads, err := s.buildIKEAuthFinalPayloads()
	if err != nil {
		t.Fatalf("buildIKEAuthFinalPayloads: %v", err)
	}
	if len(payloads) != 1 {
		t.Fatalf("payload count = %d", len(payloads))
	}
	auth, ok := payloads[0].(*ikev2.EncryptedPayloadAuth)
	if !ok || auth.Method != ikev2.AuthMethodSharedKeyMIC {
		t.Fatalf("AUTH payload = %#v", payloads[0])
	}
	idBody := encodeIDPayloadBody(ikev2.IDTypeRFC822Addr, []byte(s.cfg.Identity))
	expected := expectedIKEAuthData(s.prf, s.eapKeys.MSK, s.keys.SKPi, s.msgBuffer, s.nr, idBody)
	if !bytes.Equal(auth.Data, expected) {
		t.Fatalf("AUTH data mismatch\ngot  %x\nwant %x", auth.Data, expected)
	}
}

func TestComputeIKEAuthDataRFC7296Section215KAT(t *testing.T) {
	// Expected bytes were generated independently with OpenSSL HMAC-SHA256.
	prf, err := enginecrypto.GetPRF(ikev2.PRF_HMAC_SHA2_256)
	if err != nil {
		t.Fatalf("GetPRF: %v", err)
	}
	s := &Session{
		prf: prf,
		ni:  enginecrypto.DecodeHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
		nr:  enginecrypto.DecodeHex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"),
		keys: &ikev2.IKESAKeys{
			SKPi: enginecrypto.DecodeHex("e52b4f4eecc35dbfc871862186b9ef1d7a16233d20d3120d9acaa80c33ff0447"),
			SKPr: enginecrypto.DecodeHex("a3527d7ec36d4253a78f38362fe7a2aa7eeb7c6d801c6a316d6db4ecc73b87b0"),
		},
		msgBuffer:     enginecrypto.DecodeHex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"),
		respMsgBuffer: enginecrypto.DecodeHex("e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
		eapKeys: eap.Keys{MSK: enginecrypto.DecodeHex(
			"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f" +
				"a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
		)},
		eapKeySet: true,
	}

	for _, tc := range []struct {
		name      string
		initiator bool
		idBody    []byte
		want      string
	}{
		{
			name:      "initiator",
			initiator: true,
			idBody:    encodeIDPayloadBody(ikev2.IDTypeRFC822Addr, []byte("0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org")),
			want:      "c97a198151bbb5961d04617f7e36a05d4836ff50470ff05fd8a3aca40c1eada2",
		},
		{
			name:   "responder",
			idBody: encodeIDPayloadBody(ikev2.IDTypeFQDN, []byte("ims")),
			want:   "1baac295acaf9ec14167d46ade1b957180ff692329650a107d4a657d19e166c2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.computeIKEAuthData(tc.initiator, tc.idBody)
			if err != nil {
				t.Fatalf("computeIKEAuthData: %v", err)
			}
			want := enginecrypto.DecodeHex(tc.want)
			if !bytes.Equal(got, want) {
				t.Fatalf("AUTH = %x, want %x", got, want)
			}
		})
	}
}

func TestVerifyResponderAuth(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	idr := &ikev2.EncryptedPayloadID{PayloadType: ikev2.PayloadIDr, IDType: ikev2.IDTypeRFC822Addr, Data: []byte("epdg.example.test")}
	idBody, err := idr.Encode()
	if err != nil {
		t.Fatalf("IDr Encode: %v", err)
	}
	auth := &ikev2.EncryptedPayloadAuth{
		Method: ikev2.AuthMethodSharedKeyMIC,
		Data:   expectedIKEAuthData(s.prf, s.eapKeys.MSK, s.keys.SKPr, s.respMsgBuffer, s.ni, idBody),
	}
	if err := s.verifyResponderAuth(auth, idr); err != nil {
		t.Fatalf("verifyResponderAuth: %v", err)
	}
	auth.Data[0] ^= 0xff
	if err := s.verifyResponderAuth(auth, idr); err == nil {
		t.Fatal("verifyResponderAuth succeeded after AUTH tamper")
	}
}

func TestHandleIKEAuthEAPSuccessBuildsFinalAuth(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	eapSuccess := (&eap.EAPPacket{Code: eap.CodeSuccess, Identifier: 13}).Encode()
	inbound, err := s.buildEncryptedResponsePacket(ikev2.ExchangeIKE_AUTH, 8, []ikev2.Payload{
		&ikev2.EncryptedPayloadEAP{Data: eapSuccess},
	})
	if err != nil {
		t.Fatalf("buildEncryptedResponsePacket: %v", err)
	}
	outbound, err := s.handleIKEAuthEAPResponse(inbound)
	if err != nil {
		t.Fatalf("handleIKEAuthEAPResponse: %v", err)
	}
	decoded, err := s.decryptEncryptedPacketFrom(outbound, true)
	if err != nil {
		t.Fatalf("decrypt outbound: %v", err)
	}
	if decoded.Packet.Header.ExchangeType != ikev2.ExchangeIKE_AUTH || decoded.Packet.Header.MessageID != 9 {
		t.Fatalf("unexpected final AUTH header: %+v", decoded.Packet.Header)
	}
	auth, ok := decoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadAuth)
	if !ok || auth.Method != ikev2.AuthMethodSharedKeyMIC {
		t.Fatalf("decoded final AUTH = %#v", decoded.Packet.Payloads[0])
	}
	idBody := encodeIDPayloadBody(ikev2.IDTypeRFC822Addr, []byte(s.cfg.Identity))
	expected := expectedIKEAuthData(s.prf, s.eapKeys.MSK, s.keys.SKPi, s.msgBuffer, s.nr, idBody)
	if !bytes.Equal(auth.Data, expected) {
		t.Fatalf("final AUTH data mismatch\ngot  %x\nwant %x", auth.Data, expected)
	}
}

func TestHandleIKEAuthEAPResponseCachesResponderIDr(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	idr := &ikev2.EncryptedPayloadID{PayloadType: ikev2.PayloadIDr, IDType: ikev2.IDTypeFQDN, Data: []byte("ims")}
	eapSuccess := (&eap.EAPPacket{Code: eap.CodeSuccess, Identifier: 13}).Encode()
	inbound, err := s.buildEncryptedResponsePacket(ikev2.ExchangeIKE_AUTH, 8, []ikev2.Payload{
		idr,
		&ikev2.EncryptedPayloadEAP{Data: eapSuccess},
	})
	if err != nil {
		t.Fatalf("buildEncryptedResponsePacket: %v", err)
	}
	if _, err := s.handleIKEAuthEAPResponse(inbound); err != nil {
		t.Fatalf("handleIKEAuthEAPResponse: %v", err)
	}
	cached := s.cachedResponderIDr()
	if cached == nil || cached.PayloadType != ikev2.PayloadIDr || cached.IDType != ikev2.IDTypeFQDN || string(cached.Data) != "ims" {
		t.Fatalf("cached responder IDr = %#v", cached)
	}
}

func TestHandleIKEAuthFinalRespVerifiesAndStoresChildState(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	idr := &ikev2.EncryptedPayloadID{PayloadType: ikev2.PayloadIDr, IDType: ikev2.IDTypeRFC822Addr, Data: []byte("epdg.example.test")}
	idBody, err := idr.Encode()
	if err != nil {
		t.Fatalf("IDr Encode: %v", err)
	}
	auth := &ikev2.EncryptedPayloadAuth{
		Method: ikev2.AuthMethodSharedKeyMIC,
		Data:   expectedIKEAuthData(s.prf, s.eapKeys.MSK, s.keys.SKPr, s.respMsgBuffer, s.ni, idBody),
	}
	cp := &ikev2.EncryptedPayloadCP{ConfigType: ikev2.CP_CFG_REPLY, Attributes: []ikev2.CPAttribute{
		{Type: ikev2.CPAttrInternalIPv4Address, Value: []byte{10, 20, 30, 40}},
		{Type: ikev2.CPAttrInternalIPv4DNS, Value: []byte{8, 8, 8, 8}},
	}}
	sa := ikev2.CreateMultiProposalESP("aes256-sha256-prfsha256-modp2048")
	sa.Proposals[0].SPI = []byte{0xaa, 0xbb, 0xcc, 0xdd}
	authLifetime := make([]byte, 4)
	binary.BigEndian.PutUint32(authLifetime, 28800)
	selectors := buildTrafficSelectorsForIPStack("ipv4")
	packetBytes, err := s.buildEncryptedResponsePacket(ikev2.ExchangeIKE_AUTH, 9, []ikev2.Payload{
		idr,
		auth,
		&ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyAuthLifetime, Data: authLifetime},
		cp,
		sa,
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSi, Selectors: selectors},
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSr, Selectors: selectors},
	})
	if err != nil {
		t.Fatalf("buildEncryptedResponsePacket: %v", err)
	}
	if err := s.handleIKEAuthFinalResp(packetBytes); err != nil {
		t.Fatalf("handleIKEAuthFinalResp: %v", err)
	}
	if s.childSPIr != 0xaabbccdd {
		t.Fatalf("childSPIr = %#x", s.childSPIr)
	}
	if got := s.authLifetimeIntervalSeconds(); got != 28800 {
		t.Fatalf("authLifetime = %d, want 28800", got)
	}
	if !s.cpConfig.HasIPv4() || len(s.cpConfig.DNS) != 1 {
		t.Fatalf("cpConfig = %#v", s.cpConfig)
	}
	if len(s.tsi) != 1 || s.tsi[0].Type != ikev2.TSIPv4AddrRange ||
		len(s.tsr) != 1 || s.tsr[0].Type != ikev2.TSIPv4AddrRange {
		t.Fatalf("traffic selectors tsi=%#v tsr=%#v", s.tsi, s.tsr)
	}
	if s.childSAOut == nil || s.childSAIn == nil {
		t.Fatalf("Child SAs not installed: out=%#v in=%#v", s.childSAOut, s.childSAIn)
	}
	if s.childSAOut.SPI != 0xaabbccdd || s.childSAIn.SPI != s.childSPIi {
		t.Fatalf("Child SA SPIs out=%#x in=%#x childSPIi=%#x", s.childSAOut.SPI, s.childSAIn.SPI, s.childSPIi)
	}
	seed := append(append([]byte{}, s.ni...), s.nr...)
	keymat, err := enginecrypto.PrfPlus(s.prf, s.keys.SKD, seed, 128)
	if err != nil {
		t.Fatalf("PrfPlus Child SA: %v", err)
	}
	if !bytes.Equal(s.childSAOut.EncryptionKey, keymat[0:32]) ||
		!bytes.Equal(s.childSAOut.IntegrityKey, keymat[32:64]) ||
		!bytes.Equal(s.childSAIn.EncryptionKey, keymat[64:96]) ||
		!bytes.Equal(s.childSAIn.IntegrityKey, keymat[96:128]) {
		t.Fatalf("Child SA KEYMAT split mismatch\nout enc %x\nout int %x\nin enc  %x\nin int  %x",
			s.childSAOut.EncryptionKey, s.childSAOut.IntegrityKey, s.childSAIn.EncryptionKey, s.childSAIn.IntegrityKey)
	}
}

func TestHandleIKEAuthFinalRespUsesCachedResponderIDr(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	idr := &ikev2.EncryptedPayloadID{PayloadType: ikev2.PayloadIDr, IDType: ikev2.IDTypeFQDN, Data: []byte("ims")}
	s.rememberResponderIDr(idr)
	idBody, err := idr.Encode()
	if err != nil {
		t.Fatalf("IDr Encode: %v", err)
	}
	auth := &ikev2.EncryptedPayloadAuth{
		Method: ikev2.AuthMethodSharedKeyMIC,
		Data:   expectedIKEAuthData(s.prf, s.eapKeys.MSK, s.keys.SKPr, s.respMsgBuffer, s.ni, idBody),
	}
	cp := &ikev2.EncryptedPayloadCP{ConfigType: ikev2.CP_CFG_REPLY, Attributes: []ikev2.CPAttribute{
		{Type: ikev2.CPAttrInternalIPv4Address, Value: []byte{10, 20, 30, 40}},
		{Type: ikev2.CPAttrInternalIPv4DNS, Value: []byte{8, 8, 8, 8}},
	}}
	sa := ikev2.CreateMultiProposalESP("aes256-sha256-prfsha256-modp2048")
	sa.Proposals[0].SPI = []byte{0xaa, 0xbb, 0xcc, 0xdd}
	selectors := buildTrafficSelectorsForIPStack("ipv4")
	packetBytes, err := s.buildEncryptedResponsePacket(ikev2.ExchangeIKE_AUTH, 9, []ikev2.Payload{
		auth,
		cp,
		sa,
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSi, Selectors: selectors},
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSr, Selectors: selectors},
	})
	if err != nil {
		t.Fatalf("buildEncryptedResponsePacket: %v", err)
	}
	if err := s.handleIKEAuthFinalResp(packetBytes); err != nil {
		t.Fatalf("handleIKEAuthFinalResp: %v", err)
	}
	if s.childSPIr != 0xaabbccdd || s.childSAOut == nil || s.childSAIn == nil {
		t.Fatalf("Child SA not installed: childSPIr=%#x out=%#v in=%#v", s.childSPIr, s.childSAOut, s.childSAIn)
	}
}

func TestConnectRunsIKEAuthLoopAndInstallsChildSA(t *testing.T) {
	identity := "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	akaResult := sim.AKAResult{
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
	s := NewSession(&Config{Transport: ipsec.TransportConfig{Mode: ipsec.TransportModeSOCKS5}}, nil)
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
	akaResult := sim.AKAResult{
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
	akaResult := sim.AKAResult{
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

	socket, err := ipsec.NewSocketManager("127.0.0.1:0", serverConn.LocalAddr().String())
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

func TestDPDProbeSendsEncryptedInformational(t *testing.T) {
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	serverErr := make(chan error, 1)
	go func() {
		if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			serverErr <- err
			return
		}
		buf := make([]byte, 4096)
		n, addr, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		data := clone(buf[:n])
		if len(data) >= 4 && bytes.Equal(data[:4], []byte{0, 0, 0, 0}) {
			data = data[4:]
		}
		header, err := ikev2.DecodeHeader(data)
		if err != nil {
			serverErr <- err
			return
		}
		if header.ExchangeType != ikev2.ExchangeINFORMATIONAL || header.NextPayload != ikev2.PayloadSK || header.Flags != ikev2.FlagInitiator {
			serverErr <- fmt.Errorf("unexpected DPD header: %+v", header)
			return
		}
		decoded, err := s.decryptEncryptedPacketFrom(data, true)
		if err != nil {
			serverErr <- err
			return
		}
		if decoded.FirstPayload != ikev2.PayloadNone || len(decoded.Packet.Payloads) != 0 {
			serverErr <- fmt.Errorf("DPD payloads = first %d count %d", decoded.FirstPayload, len(decoded.Packet.Payloads))
			return
		}
		// DPDProbe now awaits an ack; reply with an empty INFORMATIONAL response
		// carrying the request's message ID so the dispatcher routes it back.
		resp, err := s.buildEncryptedResponsePacket(ikev2.ExchangeINFORMATIONAL, header.MessageID, nil)
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := serverConn.WriteToUDP(resp, addr); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.DPDProbe(ctx); err != nil {
		t.Fatalf("DPDProbe: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestDPDProbeWaitsForIKEMaintenance(t *testing.T) {
	s := newEncryptedPacketTestSession()
	s.ikeMaintenanceMu.Lock()
	locked := true
	defer func() {
		if locked {
			s.ikeMaintenanceMu.Unlock()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		errCh <- s.DPDProbe(ctx)
	}()
	<-started
	select {
	case err := <-errCh:
		t.Fatalf("DPDProbe returned before IKE maintenance completed: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	cancel()
	s.ikeMaintenanceMu.Unlock()
	locked = false
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DPDProbe error = %v, want context canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("DPDProbe did not leave the maintenance queue after cancellation")
	}
}

func TestDPDProbeRejectsUnauthenticatedResponse(t *testing.T) {
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	serverErr := make(chan error, 1)
	go func() {
		if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			serverErr <- err
			return
		}
		buf := make([]byte, 4096)
		n, addr, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		data := clone(buf[:n])
		if len(data) >= 4 && bytes.Equal(data[:4], []byte{0, 0, 0, 0}) {
			data = data[4:]
		}
		header, err := ikev2.DecodeHeader(data)
		if err != nil {
			serverErr <- err
			return
		}
		response := (&ikev2.IKEHeader{
			SPIi:         header.SPIi,
			SPIr:         header.SPIr,
			NextPayload:  ikev2.PayloadNone,
			Version:      ikev2.VersionIKEv2,
			ExchangeType: ikev2.ExchangeINFORMATIONAL,
			Flags:        ikev2.FlagResponse,
			MessageID:    header.MessageID,
			Length:       28,
		}).Encode()
		_, err = serverConn.WriteToUDP(response, addr)
		serverErr <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.DPDProbe(ctx); err == nil {
		t.Fatal("DPDProbe accepted an unauthenticated response")
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestStartDPDTicksUntilClose(t *testing.T) {
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.startDPD(ctx, 10*time.Millisecond); err != nil {
		t.Fatalf("startDPD: %v", err)
	}
	data := readUDPDatagram(t, serverConn)
	header, err := ikev2.DecodeHeader(data)
	if err != nil {
		t.Fatalf("DecodeHeader: %v", err)
	}
	if header.ExchangeType != ikev2.ExchangeINFORMATIONAL {
		t.Fatalf("DPD timer exchange = %d", header.ExchangeType)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestSendNATKeepaliveUsesSocketManager(t *testing.T) {
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachSocketManagerToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	if err := s.SendNATKeepalive(); err != nil {
		t.Fatalf("SendNATKeepalive: %v", err)
	}
	data := readUDPDatagram(t, serverConn)
	if !bytes.Equal(data, []byte{ipsec.NATKeepaliveByte}) {
		t.Fatalf("NAT keepalive datagram = %x", data)
	}
}

func TestStartNATKeepaliveTicksUntilClose(t *testing.T) {
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachSocketManagerToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.startNATKeepalive(ctx, 10*time.Millisecond); err != nil {
		t.Fatalf("startNATKeepalive: %v", err)
	}
	data := readUDPDatagram(t, serverConn)
	if !bytes.Equal(data, []byte{ipsec.NATKeepaliveByte}) {
		t.Fatalf("NAT keepalive timer datagram = %x", data)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestBuildCreateChildSARekeyPacket(t *testing.T) {
	s := newChildSADataPlaneTestSession(t)
	req, err := s.buildCreateChildSARekeyPacket()
	if err != nil {
		t.Fatalf("buildCreateChildSARekeyPacket: %v", err)
	}
	if req.MessageID == 0 || req.ChildSPIi == 0 || req.ChildSPIi == s.childSPIi {
		t.Fatalf("unexpected request state: %#v current childSPIi %#x", req, s.childSPIi)
	}
	decoded, err := s.decryptEncryptedPacketFrom(req.Packet, true)
	if err != nil {
		t.Fatalf("decrypt CREATE_CHILD_SA request: %v", err)
	}
	if decoded.Packet.Header.ExchangeType != ikev2.ExchangeCREATE_CHILD {
		t.Fatalf("exchange = %d, want CREATE_CHILD", decoded.Packet.Header.ExchangeType)
	}
	if len(decoded.Packet.Payloads) != 5 {
		t.Fatalf("payload count = %d, want SA/Nonce/Notify/TSi/TSr", len(decoded.Packet.Payloads))
	}
	sa, ok := decoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadSA)
	if !ok || len(sa.Proposals) == 0 || binary.BigEndian.Uint32(sa.Proposals[0].SPI) != req.ChildSPIi {
		t.Fatalf("SA payload = %#v req SPI %#x", decoded.Packet.Payloads[0], req.ChildSPIi)
	}
	nonce, ok := decoded.Packet.Payloads[1].(*ikev2.EncryptedPayloadNonce)
	if !ok || !bytes.Equal(nonce.Data, req.Nonce) || len(nonce.Data) != 32 {
		t.Fatalf("Nonce payload = %#v", decoded.Packet.Payloads[1])
	}
	notify, ok := decoded.Packet.Payloads[2].(*ikev2.EncryptedPayloadNotify)
	if !ok || notify.ProtocolID != ikev2.ProtocolESP || notify.NotifyType != ikev2.NotifyRekeySA ||
		!bytes.Equal(notify.SPI, uint32Bytes(req.OldChildSPIr)) {
		t.Fatalf("Notify payload = %#v old SPI %#x", decoded.Packet.Payloads[2], req.OldChildSPIr)
	}
	if _, ok := decoded.Packet.Payloads[3].(*ikev2.EncryptedPayloadTS); !ok {
		t.Fatalf("TSi payload = %T", decoded.Packet.Payloads[3])
	}
	if _, ok := decoded.Packet.Payloads[4].(*ikev2.EncryptedPayloadTS); !ok {
		t.Fatalf("TSr payload = %T", decoded.Packet.Payloads[4])
	}
}

func TestHandleCreateChildSARespInstallsRekeyedChildSA(t *testing.T) {
	s := newChildSADataPlaneTestSession(t)
	req, err := s.buildCreateChildSARekeyPacket()
	if err != nil {
		t.Fatalf("buildCreateChildSARekeyPacket: %v", err)
	}
	respNonce := bytes.Repeat([]byte{0x66}, 32)
	respSA := ikev2.CreateMultiProposalESP("aes256-sha256-prfsha256-modp2048")
	respSA.Proposals[0].SPI = []byte{0x11, 0x22, 0x33, 0x44}
	selectors := buildTrafficSelectorsForIPStack("ipv4")
	respBytes, err := s.buildEncryptedResponsePacket(ikev2.ExchangeCREATE_CHILD, req.MessageID, []ikev2.Payload{
		respSA,
		&ikev2.EncryptedPayloadNonce{Data: respNonce},
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSi, Selectors: selectors},
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSr, Selectors: selectors},
	})
	if err != nil {
		t.Fatalf("build response: %v", err)
	}
	if err := s.handleCreateChildSAResp(respBytes, req); err != nil {
		t.Fatalf("handleCreateChildSAResp: %v", err)
	}
	if s.childSPIi != req.ChildSPIi || s.childSPIr != 0x11223344 {
		t.Fatalf("child SPIs = %#x/%#x, want %#x/%#x", s.childSPIi, s.childSPIr, req.ChildSPIi, uint32(0x11223344))
	}
	if s.childSAOut == nil || s.childSAOut.SPI != 0x11223344 || s.childSAIn == nil || s.childSAIn.SPI != req.ChildSPIi {
		t.Fatalf("Child SAs after rekey out=%#v in=%#v", s.childSAOut, s.childSAIn)
	}
	seed := append(append([]byte{}, req.Nonce...), respNonce...)
	keymat, err := enginecrypto.PrfPlus(s.prf, s.keys.SKD, seed, 128)
	if err != nil {
		t.Fatalf("PrfPlus rekey: %v", err)
	}
	if !bytes.Equal(s.childSAOut.EncryptionKey, keymat[0:32]) ||
		!bytes.Equal(s.childSAOut.IntegrityKey, keymat[32:64]) ||
		!bytes.Equal(s.childSAIn.EncryptionKey, keymat[64:96]) ||
		!bytes.Equal(s.childSAIn.IntegrityKey, keymat[96:128]) {
		t.Fatal("rekeyed Child SA KEYMAT split mismatch")
	}
	if s.lastRekeyTime.IsZero() {
		t.Fatal("lastRekeyTime not updated")
	}
}

func TestRekeyChildSAUsesSocketManager(t *testing.T) {
	s := newChildSADataPlaneTestSession(t)
	oldChildSPIr := s.childSPIr
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	serverErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			serverErr <- err
			return
		}
		n, addr, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		reqData := clone(buf[:n])
		decoded, err := s.decryptEncryptedPacketFrom(reqData, true)
		if err != nil {
			serverErr <- err
			return
		}
		if decoded.Packet.Header.ExchangeType != ikev2.ExchangeCREATE_CHILD {
			serverErr <- errors.New("unexpected CREATE_CHILD_SA request exchange")
			return
		}
		respSA := ikev2.CreateMultiProposalESP("aes256-sha256-prfsha256-modp2048")
		respSA.Proposals[0].SPI = []byte{0xde, 0xad, 0xbe, 0xef}
		selectors := buildTrafficSelectorsForIPStack("ipv4")
		respBytes, err := s.buildEncryptedResponsePacket(ikev2.ExchangeCREATE_CHILD, decoded.Packet.Header.MessageID, []ikev2.Payload{
			respSA,
			&ikev2.EncryptedPayloadNonce{Data: bytes.Repeat([]byte{0x77}, 32)},
			&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSi, Selectors: selectors},
			&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSr, Selectors: selectors},
		})
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := serverConn.WriteToUDP(respBytes, addr); err != nil {
			serverErr <- err
			return
		}
		n, _, err = serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		deleteDecoded, err := s.decryptEncryptedPacketFrom(clone(buf[:n]), true)
		if err != nil {
			serverErr <- err
			return
		}
		if deleteDecoded.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL || len(deleteDecoded.Packet.Payloads) != 1 {
			serverErr <- errors.New("unexpected delete packet")
			return
		}
		del, ok := deleteDecoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadDelete)
		if !ok || del.ProtocolID != ikev2.ProtocolESP || len(del.SPIs) != 1 || !bytes.Equal(del.SPIs[0], uint32Bytes(oldChildSPIr)) {
			serverErr <- errors.New("unexpected delete payload")
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.RekeyChildSA(ctx); err != nil {
		t.Fatalf("RekeyChildSA: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
	if s.childSPIr != 0xdeadbeef || s.childSPIr == oldChildSPIr {
		t.Fatalf("child responder SPI after socket rekey = %#x, old %#x", s.childSPIr, oldChildSPIr)
	}
}

func TestBuildIKESARekeyPacket(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	req, err := s.buildIKESARekeyPacket()
	if err != nil {
		t.Fatalf("buildIKESARekeyPacket: %v", err)
	}
	if req.MessageID == 0 || req.NewSPIi == 0 || req.NewSPIi == s.spii || req.OldSPIi != s.spii || req.OldSPIr != s.spir || len(req.OldSKD) == 0 || len(req.Nonce) != 32 || req.DH == nil {
		t.Fatalf("unexpected request state: %#v current SPIi %#x", req, s.spii)
	}
	decoded, err := s.decryptEncryptedPacketFrom(req.Packet, true)
	if err != nil {
		t.Fatalf("decrypt IKE SA rekey request: %v", err)
	}
	if decoded.Packet.Header.ExchangeType != ikev2.ExchangeCREATE_CHILD {
		t.Fatalf("exchange = %d, want CREATE_CHILD", decoded.Packet.Header.ExchangeType)
	}
	if len(decoded.Packet.Payloads) != 3 {
		t.Fatalf("payload count = %d, want SA/Nonce/KE", len(decoded.Packet.Payloads))
	}
	sa, ok := decoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadSA)
	if !ok || len(sa.Proposals) == 0 || sa.Proposals[0].ProtocolID != ikev2.ProtocolIKE ||
		len(sa.Proposals[0].SPI) != 8 || binary.BigEndian.Uint64(sa.Proposals[0].SPI) != req.NewSPIi {
		t.Fatalf("SA payload = %#v req SPI %#x", decoded.Packet.Payloads[0], req.NewSPIi)
	}
	nonce, ok := decoded.Packet.Payloads[1].(*ikev2.EncryptedPayloadNonce)
	if !ok || !bytes.Equal(nonce.Data, req.Nonce) {
		t.Fatalf("Nonce payload = %#v", decoded.Packet.Payloads[1])
	}
	ke, ok := decoded.Packet.Payloads[2].(*ikev2.EncryptedPayloadKE)
	if !ok || ke.Group != ikev2.DH_MODP2048 || len(ke.Data) != 256 {
		t.Fatalf("KE payload = %#v", decoded.Packet.Payloads[2])
	}
}

func TestCommitRekeyedIKESAInstallsCandidateAfterValidation(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	req, err := s.buildIKESARekeyPacket()
	if err != nil {
		t.Fatalf("buildIKESARekeyPacket: %v", err)
	}
	responderDH, shared := responderDHForRekeyRequest(t, req)
	respNonce := bytes.Repeat([]byte{0x88}, 32)
	respSPIr := uint64(0x8877665544332211)
	respSA := mustIKE(t, "aes256-sha256-prfsha256-modp2048")
	respSA.Proposals[0].SPI = uint64Bytes(respSPIr)
	expectedKeys, err := s.generateIKESARekeyKeys(req.OldSKD, shared, req.Nonce, respNonce, req.NewSPIi, respSPIr)
	if err != nil {
		t.Fatalf("generate expected keys: %v", err)
	}
	respBytes, err := s.buildEncryptedResponsePacket(ikev2.ExchangeCREATE_CHILD, req.MessageID, []ikev2.Payload{
		respSA,
		&ikev2.EncryptedPayloadNonce{Data: respNonce},
		&ikev2.EncryptedPayloadKE{Group: req.DH.Group, Data: responderDH.PublicKeyBytes()},
	})
	if err != nil {
		t.Fatalf("build response: %v", err)
	}
	result, err := s.parseIKESARekeyResp(respBytes, req)
	if err != nil {
		t.Fatalf("parseIKESARekeyResp: %v", err)
	}
	defer wipeIKESAKeys(result.Keys)
	if err := s.commitRekeyedIKESA(req, result); err != nil {
		t.Fatalf("commitRekeyedIKESA: %v", err)
	}
	if s.spii != req.NewSPIi || s.spir != respSPIr {
		t.Fatalf("IKE SPIs = %#x/%#x, want %#x/%#x", s.spii, s.spir, req.NewSPIi, respSPIr)
	}
	if !bytes.Equal(s.ni, req.Nonce) || !bytes.Equal(s.nr, respNonce) {
		t.Fatal("IKE SA rekey nonces not installed")
	}
	if s.keys == nil || !bytes.Equal(s.keys.SKD, expectedKeys.SKD) || !bytes.Equal(s.keys.SKEi, expectedKeys.SKEi) ||
		!bytes.Equal(s.keys.SKPr, expectedKeys.SKPr) {
		t.Fatalf("rekeyed IKE keys mismatch: got %#v want %#v", s.keys, expectedKeys)
	}
	if s.lastIKERekeyTime.IsZero() {
		t.Fatal("lastIKERekeyTime not updated")
	}
	if s.nextMessageID != 1 {
		t.Fatalf("next message ID after validated candidate = %d, want 1", s.nextMessageID)
	}
}

func TestRekeyIKESAUsesSocketManager(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	oldSPIi, oldSPIr := s.spii, s.spir
	oldKeys := cloneIKESAKeys(s.keys)
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	oldPeer := newIKEAuthFinalTestSession()
	oldPeer.spii = oldSPIi
	oldPeer.spir = oldSPIr
	wipeIKESAKeys(oldPeer.keys)
	oldPeer.keys = cloneIKESAKeys(oldKeys)

	serverErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			serverErr <- err
			return
		}
		n, addr, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		peer, err := buildIKESARekeyTestPeer(oldPeer, clone(buf[:n]), 0x0102030405060708, 0x99)
		if err != nil {
			serverErr <- err
			return
		}
		defer wipeIKESAKeys(peer.Candidate.Keys)
		if peer.RequestMessageID != 2 {
			serverErr <- fmt.Errorf("IKE SA rekey request message ID = %d, want 2", peer.RequestMessageID)
			return
		}
		if _, err := serverConn.WriteToUDP(peer.Response, addr); err != nil {
			serverErr <- err
			return
		}

		// The new IKE SA must prove itself with its own first request (message ID
		// zero) before the client deletes the old SA.
		n, addr, err = serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		validation, err := decryptEncryptedPacketFromState(clone(buf[:n]), true, peer.Candidate)
		if err != nil {
			serverErr <- err
			return
		}
		if validation.Packet.Header.MessageID != 0 ||
			validation.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL ||
			len(validation.Packet.Payloads) != 0 {
			serverErr <- fmt.Errorf("unexpected candidate validation: %+v", validation.Packet.Header)
			return
		}
		validationResp, err := buildEncryptedPayloadPacketForState(
			peer.Candidate, ikev2.ExchangeINFORMATIONAL, 0, ikev2.PayloadSK,
			0, 0, false, ikev2.FlagResponse, nil,
		)
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := serverConn.WriteToUDP(validationResp, addr); err != nil {
			serverErr <- err
			return
		}

		// Only after the candidate response was authenticated may the old-SA
		// Delete be emitted.
		n, _, err = serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		deleteDecoded, err := oldPeer.decryptEncryptedPacketFrom(clone(buf[:n]), true)
		if err != nil {
			serverErr <- err
			return
		}
		if deleteDecoded.Packet.Header.MessageID != 3 ||
			deleteDecoded.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL ||
			len(deleteDecoded.Packet.Payloads) != 1 {
			serverErr <- errors.New("unexpected IKE SA delete packet")
			return
		}
		del, ok := deleteDecoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadDelete)
		if !ok || del.ProtocolID != ikev2.ProtocolIKE || len(del.SPIs) != 0 {
			serverErr <- errors.New("unexpected IKE SA delete payload")
			return
		}

		n, addr, err = serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		dpdDecoded, err := decryptEncryptedPacketFromState(clone(buf[:n]), true, peer.Candidate)
		if err != nil {
			serverErr <- fmt.Errorf("decrypt DPD on rekeyed IKE SA: %w", err)
			return
		}
		if dpdDecoded.Packet.Header.MessageID != 1 ||
			dpdDecoded.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL ||
			len(dpdDecoded.Packet.Payloads) != 0 {
			serverErr <- errors.New("unexpected DPD on rekeyed IKE SA")
			return
		}
		dpdResp, err := buildEncryptedPayloadPacketForState(
			peer.Candidate, ikev2.ExchangeINFORMATIONAL, 1, ikev2.PayloadSK,
			0, 0, false, ikev2.FlagResponse, nil,
		)
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := serverConn.WriteToUDP(dpdResp, addr); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.RekeyIKESA(ctx); err != nil {
		t.Fatalf("RekeyIKESA: %v", err)
	}
	if s.spii == oldSPIi || s.spir == oldSPIr || s.spir != 0x0102030405060708 {
		t.Fatalf("IKE SPIs after socket rekey = %#x/%#x old %#x/%#x", s.spii, s.spir, oldSPIi, oldSPIr)
	}
	if err := s.DPDProbe(ctx); err != nil {
		t.Fatalf("DPDProbe after IKE SA rekey: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestRekeyIKESAValidationFailureKeepsOldSAUsable(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	s.cfg.RetryConfig = RetryConfig{MaxRetries: 1, InitialTimeout: 20 * time.Millisecond, BackoffFactor: 1}
	s.cfg.RetransmitTick = 5 * time.Millisecond
	oldSPIi, oldSPIr := s.spii, s.spir
	oldKeys := cloneIKESAKeys(s.keys)
	sessionDown := make(chan struct{}, 1)
	s.onSessionDown = func() {
		select {
		case sessionDown <- struct{}{}:
		default:
		}
	}
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	oldPeer := newIKEAuthFinalTestSession()
	oldPeer.spii = oldSPIi
	oldPeer.spir = oldSPIr
	wipeIKESAKeys(oldPeer.keys)
	oldPeer.keys = cloneIKESAKeys(oldKeys)
	serverErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			serverErr <- err
			return
		}
		n, addr, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		peer, err := buildIKESARekeyTestPeer(oldPeer, clone(buf[:n]), 0x1020304050607080, 0xaa)
		if err != nil {
			serverErr <- err
			return
		}
		defer wipeIKESAKeys(peer.Candidate.Keys)
		if _, err := serverConn.WriteToUDP(peer.Response, addr); err != nil {
			serverErr <- err
			return
		}

		validationSeen := false
		for {
			n, addr, err = serverConn.ReadFromUDP(buf)
			if err != nil {
				serverErr <- err
				return
			}
			header, err := ikev2.DecodeHeader(buf[:n])
			if err != nil {
				serverErr <- err
				return
			}
			switch {
			case header.SPIi == peer.Candidate.SPIi && header.SPIr == peer.Candidate.SPIr:
				candidatePacket, err := decryptEncryptedPacketFromState(clone(buf[:n]), true, peer.Candidate)
				if err != nil {
					serverErr <- err
					return
				}
				if candidatePacket.Packet.Header.MessageID == 0 {
					validationSeen = true
				}
				// Deliberately do not answer candidate message ID 0. The client may
				// subsequently send a best-effort candidate Delete at message ID 1.
			case header.SPIi == oldSPIi && header.SPIr == oldSPIr:
				if !validationSeen {
					serverErr <- errors.New("old SA request arrived before candidate validation")
					return
				}
				dpd, err := oldPeer.decryptEncryptedPacketFrom(clone(buf[:n]), true)
				if err != nil {
					serverErr <- err
					return
				}
				if dpd.Packet.Header.MessageID != 3 ||
					dpd.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL ||
					len(dpd.Packet.Payloads) != 0 {
					serverErr <- fmt.Errorf("unexpected old-SA DPD after rollback: %+v", dpd.Packet.Header)
					return
				}
				resp, err := oldPeer.buildEncryptedResponsePacket(ikev2.ExchangeINFORMATIONAL, dpd.Packet.Header.MessageID, nil)
				if err != nil {
					serverErr <- err
					return
				}
				if _, err := serverConn.WriteToUDP(resp, addr); err != nil {
					serverErr <- err
					return
				}
				serverErr <- nil
				return
			default:
				serverErr <- fmt.Errorf("unexpected IKE SPIs %#x/%#x", header.SPIi, header.SPIr)
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := s.RekeyIKESA(ctx)
	if !errors.Is(err, ErrRetransmissionExhausted) {
		t.Fatalf("RekeyIKESA error = %v, want retransmission exhaustion", err)
	}
	if s.spii != oldSPIi || s.spir != oldSPIr || !bytes.Equal(s.keys.SKD, oldKeys.SKD) {
		t.Fatal("failed candidate replaced or damaged the active old IKE SA")
	}
	if s.nextMessageID != 3 {
		t.Fatalf("old SA next message ID = %d, want 3", s.nextMessageID)
	}
	if err := s.DPDProbe(ctx); err != nil {
		t.Fatalf("old-SA DPD after candidate failure: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
	select {
	case <-sessionDown:
		t.Fatal("candidate validation failure signalled the established session down")
	default:
	}
}

func TestDecryptAndParseExtractsEAP(t *testing.T) {
	s := newEncryptedPacketTestSession()
	eapReq := (&eap.EAPPacket{
		Code:       eap.CodeRequest,
		Identifier: 7,
		Type:       eap.TypeAKA,
		Subtype:    eap.SubtypeAKAIdentity,
		Data:       eap.AppendAttributes(eap.NewAttribute(eap.AttrAnyIDReq, []byte{0, 0})),
	}).Encode()
	packetBytes, err := s.buildEncryptedResponsePacket(ikev2.ExchangeIKE_AUTH, 1, []ikev2.Payload{
		&ikev2.EncryptedPayloadEAP{Data: eapReq},
	})
	if err != nil {
		t.Fatalf("buildEncryptedResponsePacket: %v", err)
	}
	packet, err := s.decryptAndParse(packetBytes)
	if err != nil {
		t.Fatalf("decryptAndParse: %v", err)
	}
	parsed, err := extractEAPPayload(packet)
	if err != nil {
		t.Fatalf("extractEAPPayload: %v", err)
	}
	if parsed == nil || parsed.Code != eap.CodeRequest || parsed.Identifier != 7 ||
		parsed.Type != eap.TypeAKA || parsed.Subtype != eap.SubtypeAKAIdentity {
		t.Fatalf("unexpected EAP packet: %#v", parsed)
	}
}

func TestHandleEAPAKAIdentity(t *testing.T) {
	s := NewSession(&Config{Identity: "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"}, nil)
	req := (&eap.EAPPacket{
		Code:       eap.CodeRequest,
		Identifier: 3,
		Type:       eap.TypeAKA,
		Subtype:    eap.SubtypeAKAIdentity,
		Data:       eap.AppendAttributes(eap.NewAttribute(eap.AttrAnyIDReq, nil)),
	}).Encode()
	respBytes, err := s.handleEAP(req)
	if err != nil {
		t.Fatalf("handleEAP: %v", err)
	}
	resp, err := eap.Parse(respBytes)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	if resp.Code != eap.CodeResponse || resp.Identifier != 3 || resp.Subtype != eap.SubtypeAKAIdentity {
		t.Fatalf("unexpected identity response: %#v", resp)
	}
	attrs, err := eap.ParseAttributes(resp.Data)
	if err != nil {
		t.Fatalf("ParseAttributes: %v", err)
	}
	identity := attrs[eap.AttrIdentity]
	if identity == nil || len(identity.Value) < 2 {
		t.Fatalf("AT_IDENTITY missing: %#v", attrs)
	}
	n := int(binary.BigEndian.Uint16(identity.Value[:2]))
	if n != len(s.cfg.Identity) || string(identity.Value[2:2+n]) != s.cfg.Identity {
		t.Fatalf("AT_IDENTITY = %x", identity.Value)
	}
}

func TestHandleEAPAKAChallenge(t *testing.T) {
	randBytes := bytes.Repeat([]byte{0x10}, 16)
	autnBytes := bytes.Repeat([]byte{0x20}, 16)
	akaResult := sim.AKAResult{
		RES: bytes.Repeat([]byte{0x30}, 8),
		CK:  bytes.Repeat([]byte{0x40}, 16),
		IK:  bytes.Repeat([]byte{0x50}, 16),
	}
	identity := "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	keys := eap.DeriveAKAKeys(identity, akaResult.IK, akaResult.CK)
	reqBytes := signedAKAChallengeRequest(t, 9, randBytes, autnBytes, keys.KAut)
	s := NewSession(&Config{
		Identity:     identity,
		AKAProvider:  fakeAKAProvider{result: akaResult},
		IKEProposals: []string{"aes256-sha256-prfsha256-modp2048"},
	}, nil)
	respBytes, err := s.handleEAP(reqBytes)
	if err != nil {
		t.Fatalf("handleEAP: %v", err)
	}
	resp, err := eap.Parse(respBytes)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	if resp.Code != eap.CodeResponse || resp.Identifier != 9 || resp.Subtype != eap.SubtypeAKAChallenge {
		t.Fatalf("unexpected challenge response: %#v", resp)
	}
	if err := eap.VerifyATMAC(respBytes, eap.TypeAKA, keys.KAut); err != nil {
		t.Fatalf("VerifyATMAC response: %v", err)
	}
	attrs, err := eap.ParseAttributes(resp.Data)
	if err != nil {
		t.Fatalf("ParseAttributes response: %v", err)
	}
	resAttr := attrs[eap.AttrRES]
	if resAttr == nil || len(resAttr.Value) < 2 || !bytes.Equal(resAttr.Value[2:], akaResult.RES) {
		t.Fatalf("AT_RES = %#v", resAttr)
	}
	if !s.eapKeySet || !bytes.Equal(s.eapKeys.KAut, keys.KAut) || !bytes.Equal(s.eapKeys.MSK, keys.MSK) {
		t.Fatal("EAP keys not stored from AKA challenge")
	}
}

func TestHandleEAPAKAChallengeAnswersOptionalCheckcodeAndResultInd(t *testing.T) {
	randBytes := bytes.Repeat([]byte{0x10}, 16)
	autnBytes := bytes.Repeat([]byte{0x20}, 16)
	akaResult := sim.AKAResult{
		RES: bytes.Repeat([]byte{0x30}, 8),
		CK:  bytes.Repeat([]byte{0x40}, 16),
		IK:  bytes.Repeat([]byte{0x50}, 16),
	}
	identity := "0001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	keys := eap.DeriveAKAKeys(identity, akaResult.IK, akaResult.CK)
	s := NewSession(&Config{Identity: identity, AKAProvider: fakeAKAProvider{result: akaResult}}, nil)

	identityReq := (&eap.EAPPacket{
		Code:       eap.CodeRequest,
		Identifier: 7,
		Type:       eap.TypeAKA,
		Subtype:    eap.SubtypeAKAIdentity,
		Data:       eap.AppendAttributes(eap.NewAttribute(eap.AttrAnyIDReq, nil)),
	}).Encode()
	identityResp, err := s.handleEAP(identityReq)
	if err != nil {
		t.Fatalf("identity handleEAP: %v", err)
	}
	h := sha1.New()
	_, _ = h.Write(identityReq)
	_, _ = h.Write(identityResp)
	wantCheckcode := h.Sum(nil)

	challenge := signedAKAChallengeRequestWithAttrs(t, 9, keys.KAut,
		eap.AttributeWithReserved(eap.AttrRAND, randBytes),
		eap.AttributeWithReserved(eap.AttrAUTN, autnBytes),
		eap.ATCheckcode(bytes.Repeat([]byte{0xA5}, sha1.Size)),
		eap.ATResultInd(),
	)
	respBytes, err := s.handleEAP(challenge)
	if err != nil {
		t.Fatalf("challenge handleEAP: %v", err)
	}
	if err := eap.VerifyATMAC(respBytes, eap.TypeAKA, keys.KAut); err != nil {
		t.Fatalf("VerifyATMAC response: %v", err)
	}
	resp, err := eap.Parse(respBytes)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	attrs, err := eap.ParseAttributes(resp.Data)
	if err != nil {
		t.Fatalf("ParseAttributes response: %v", err)
	}
	checkcode := attrs[eap.AttrCheckcode]
	if checkcode == nil || len(checkcode.Value) < 2 || !bytes.Equal(checkcode.Value[2:], wantCheckcode) {
		t.Fatalf("AT_CHECKCODE = %#v, want digest %x", checkcode, wantCheckcode)
	}
	if attrs[eap.AttrResultInd] == nil {
		t.Fatal("AT_RESULT_IND missing from challenge response")
	}
}

func TestHandleEAPAKAChallengeOmitModeDropsOptionalMetaAttrs(t *testing.T) {
	akaResult := sim.AKAResult{
		RES: bytes.Repeat([]byte{0x30}, 8),
		CK:  bytes.Repeat([]byte{0x40}, 16),
		IK:  bytes.Repeat([]byte{0x50}, 16),
	}
	identity := "0001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	keys := eap.DeriveAKAKeys(identity, akaResult.IK, akaResult.CK)
	s := NewSession(&Config{
		Identity:         identity,
		AKAProvider:      fakeAKAProvider{result: akaResult},
		AKAChallengeMode: "omit",
	}, nil)
	challenge := signedAKAChallengeRequestWithAttrs(t, 9, keys.KAut,
		eap.AttributeWithReserved(eap.AttrRAND, bytes.Repeat([]byte{0x10}, 16)),
		eap.AttributeWithReserved(eap.AttrAUTN, bytes.Repeat([]byte{0x20}, 16)),
		eap.ATCheckcode(bytes.Repeat([]byte{0xA5}, sha1.Size)),
		eap.ATResultInd(),
	)
	respBytes, err := s.handleEAP(challenge)
	if err != nil {
		t.Fatalf("handleEAP: %v", err)
	}
	resp, _ := eap.Parse(respBytes)
	attrs, _ := eap.ParseAttributes(resp.Data)
	if attrs[eap.AttrCheckcode] != nil || attrs[eap.AttrResultInd] != nil {
		t.Fatalf("omit response unexpectedly contains optional attrs: %#v", attrs)
	}
}

func TestHandleEAPAKANotificationBuildsEmptyAcknowledgement(t *testing.T) {
	s := NewSession(&Config{}, nil)
	req := (&eap.EAPPacket{
		Code:       eap.CodeRequest,
		Identifier: 12,
		Type:       eap.TypeAKA,
		Subtype:    eap.SubtypeAKANotification,
		Data:       eap.AppendAttributes(eap.ATNotification(32768)),
	}).Encode()
	got, err := s.handleEAP(req)
	if err != nil {
		t.Fatalf("handleEAP: %v", err)
	}
	resp, err := eap.Parse(got)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if resp.Code != eap.CodeResponse || resp.Identifier != 12 || resp.Subtype != eap.SubtypeAKANotification || len(resp.Data) != 0 {
		t.Fatalf("notification response = %#v", resp)
	}
}

func TestHandleEAPAKAChallengeSyncFailure(t *testing.T) {
	reqBytes := unsignedAKAChallengeRequest(bytes.Repeat([]byte{0x10}, 16), bytes.Repeat([]byte{0x20}, 16))
	s := NewSession(&Config{
		Identity:    "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org",
		AKAProvider: fakeAKAProvider{result: sim.AKAResult{AUTS: []byte{1, 2, 3, 4}}, err: sim.ErrSyncFailure},
	}, nil)
	respBytes, err := s.handleEAP(reqBytes)
	if err != nil {
		t.Fatalf("handleEAP: %v", err)
	}
	resp, err := eap.Parse(respBytes)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	if resp.Code != eap.CodeResponse || resp.Subtype != eap.SubtypeAKASynchronizationFailure {
		t.Fatalf("unexpected sync failure response: %#v", resp)
	}
	attrs, err := eap.ParseAttributes(resp.Data)
	if err != nil {
		t.Fatalf("ParseAttributes: %v", err)
	}
	auts := attrs[eap.AttrAUTS]
	if auts == nil || !bytes.Equal(auts.Value[2:], []byte{1, 2, 3, 4}) {
		t.Fatalf("AT_AUTS = %#v", auts)
	}
}

func TestHandleIKEAuthEAPResponseBuildsEncryptedReply(t *testing.T) {
	s := newEncryptedPacketTestSession()
	s.cfg.Identity = "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	eapReq := (&eap.EAPPacket{
		Code:       eap.CodeRequest,
		Identifier: 11,
		Type:       eap.TypeAKA,
		Subtype:    eap.SubtypeAKAIdentity,
		Data:       eap.AppendAttributes(eap.NewAttribute(eap.AttrAnyIDReq, nil)),
	}).Encode()
	inbound, err := s.buildEncryptedResponsePacket(ikev2.ExchangeIKE_AUTH, 4, []ikev2.Payload{
		&ikev2.EncryptedPayloadEAP{Data: eapReq},
	})
	if err != nil {
		t.Fatalf("buildEncryptedResponsePacket: %v", err)
	}
	outbound, err := s.handleIKEAuthEAPResponse(inbound)
	if err != nil {
		t.Fatalf("handleIKEAuthEAPResponse: %v", err)
	}
	decoded, err := s.decryptEncryptedPacketFrom(outbound, true)
	if err != nil {
		t.Fatalf("decrypt outbound: %v", err)
	}
	if decoded.Packet.Header.ExchangeType != ikev2.ExchangeIKE_AUTH ||
		decoded.Packet.Header.MessageID != 5 ||
		decoded.Packet.Header.Flags != ikev2.FlagInitiator {
		t.Fatalf("unexpected outbound header: %+v", decoded.Packet.Header)
	}
	parsed, err := extractEAPPayload(decoded.Packet)
	if err != nil {
		t.Fatalf("extractEAPPayload: %v", err)
	}
	if parsed == nil || parsed.Code != eap.CodeResponse || parsed.Identifier != 11 ||
		parsed.Type != eap.TypeAKA || parsed.Subtype != eap.SubtypeAKAIdentity {
		t.Fatalf("unexpected EAP response: %#v", parsed)
	}
	attrs, err := eap.ParseAttributes(parsed.Data)
	if err != nil {
		t.Fatalf("ParseAttributes: %v", err)
	}
	identity := attrs[eap.AttrIdentity]
	if identity == nil || len(identity.Value) < 2 {
		t.Fatalf("AT_IDENTITY = %#v", identity)
	}
	identityLen := int(binary.BigEndian.Uint16(identity.Value[:2]))
	if identityLen != len(s.cfg.Identity) || string(identity.Value[2:2+identityLen]) != s.cfg.Identity {
		t.Fatalf("AT_IDENTITY = %#v", identity)
	}
}

func TestHandleIKEAuthEAPResponseBuildsChallengeReply(t *testing.T) {
	randBytes := bytes.Repeat([]byte{0x10}, 16)
	autnBytes := bytes.Repeat([]byte{0x20}, 16)
	akaResult := sim.AKAResult{
		RES: bytes.Repeat([]byte{0x30}, 8),
		CK:  bytes.Repeat([]byte{0x40}, 16),
		IK:  bytes.Repeat([]byte{0x50}, 16),
	}
	identity := "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	keys := eap.DeriveAKAKeys(identity, akaResult.IK, akaResult.CK)
	eapReq := signedAKAChallengeRequest(t, 12, randBytes, autnBytes, keys.KAut)
	s := newEncryptedPacketTestSession()
	s.cfg.Identity = identity
	s.akaProvider = fakeAKAProvider{result: akaResult}

	inbound, err := s.buildEncryptedResponsePacket(ikev2.ExchangeIKE_AUTH, 6, []ikev2.Payload{
		&ikev2.EncryptedPayloadEAP{Data: eapReq},
	})
	if err != nil {
		t.Fatalf("buildEncryptedResponsePacket: %v", err)
	}
	outbound, err := s.handleIKEAuthEAPResponse(inbound)
	if err != nil {
		t.Fatalf("handleIKEAuthEAPResponse: %v", err)
	}
	decoded, err := s.decryptEncryptedPacketFrom(outbound, true)
	if err != nil {
		t.Fatalf("decrypt outbound: %v", err)
	}
	if decoded.Packet.Header.MessageID != 7 {
		t.Fatalf("message ID = %d, want 7", decoded.Packet.Header.MessageID)
	}
	parsed, err := extractEAPPayload(decoded.Packet)
	if err != nil {
		t.Fatalf("extractEAPPayload: %v", err)
	}
	if parsed == nil || parsed.Subtype != eap.SubtypeAKAChallenge {
		t.Fatalf("unexpected EAP response: %#v", parsed)
	}
	if err := eap.VerifyATMAC(parsed.Encode(), eap.TypeAKA, keys.KAut); err != nil {
		t.Fatalf("VerifyATMAC: %v", err)
	}
	if !s.eapKeySet || !bytes.Equal(s.eapKeys.MSK, keys.MSK) {
		t.Fatal("EAP keys not stored after encrypted challenge flow")
	}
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
	s.eapKeys = eap.Keys{MSK: bytes.Repeat([]byte{0x44}, 64)}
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

func attachSocketManagerToTestServer(t *testing.T, s *Session) (*ipsec.SocketManager, *net.UDPConn) {
	t.Helper()
	serverAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	serverConn, err := net.ListenUDP("udp", serverAddr)
	if err != nil {
		t.Fatalf("ListenUDP server: %v", err)
	}
	socket, err := ipsec.NewSocketManager("127.0.0.1:0", serverConn.LocalAddr().String())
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
func attachIKETransportToTestServer(t *testing.T, s *Session) (*ipsec.SocketManager, *net.UDPConn) {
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

func responderDHForRekeyRequest(t *testing.T, req *ikeSARekeyRequest) (*enginecrypto.DiffieHellman, []byte) {
	t.Helper()
	if req == nil || req.DH == nil {
		t.Fatal("rekey request missing DH")
	}
	dh, err := enginecrypto.NewDiffieHellman(req.DH.Group)
	if err != nil {
		t.Fatalf("NewDiffieHellman responder: %v", err)
	}
	if err := dh.GenerateKey(); err != nil {
		t.Fatalf("responder GenerateKey: %v", err)
	}
	shared, err := dh.ComputeSharedSecret(req.DH.PublicKeyBytes())
	if err != nil {
		t.Fatalf("responder ComputeSharedSecret: %v", err)
	}
	return dh, clone(shared)
}

type ikeSARekeyTestPeer struct {
	Candidate        ikeSAEncryptionState
	Response         []byte
	RequestMessageID uint32
}

// buildIKESARekeyTestPeer derives the responder-side candidate independently
// from the client Session. Tests therefore cannot accidentally authenticate a
// candidate response using state that the implementation already installed.
func buildIKESARekeyTestPeer(oldPeer *Session, request []byte, responderSPI uint64, nonceByte byte) (*ikeSARekeyTestPeer, error) {
	if oldPeer == nil {
		return nil, errors.New("old IKE test peer unavailable")
	}
	decoded, err := oldPeer.decryptEncryptedPacketFrom(request, true)
	if err != nil {
		return nil, err
	}
	if decoded.Packet == nil || decoded.Packet.Header == nil ||
		decoded.Packet.Header.ExchangeType != ikev2.ExchangeCREATE_CHILD {
		return nil, errors.New("unexpected IKE SA rekey request")
	}
	var sa *ikev2.EncryptedPayloadSA
	var nonce *ikev2.EncryptedPayloadNonce
	var ke *ikev2.EncryptedPayloadKE
	for _, payload := range decoded.Packet.Payloads {
		switch p := payload.(type) {
		case *ikev2.EncryptedPayloadSA:
			sa = p
		case *ikev2.EncryptedPayloadNonce:
			nonce = p
		case *ikev2.EncryptedPayloadKE:
			ke = p
		}
	}
	if nonce == nil || len(nonce.Data) == 0 || ke == nil || len(ke.Data) == 0 {
		return nil, errors.New("IKE SA rekey request missing Nonce or KE")
	}
	var initiatorSPI uint64
	if sa != nil {
		for _, proposal := range sa.Proposals {
			if proposal.ProtocolID == ikev2.ProtocolIKE && len(proposal.SPI) == 8 {
				initiatorSPI = binary.BigEndian.Uint64(proposal.SPI)
				break
			}
		}
	}
	if initiatorSPI == 0 {
		return nil, errors.New("IKE SA rekey request missing initiator SPI")
	}
	dh, err := enginecrypto.NewDiffieHellman(ke.Group)
	if err != nil {
		return nil, err
	}
	if err := dh.GenerateKey(); err != nil {
		return nil, err
	}
	shared, err := dh.ComputeSharedSecret(ke.Data)
	if err != nil {
		return nil, err
	}
	oldPeer.mu.RLock()
	oldSKD := clone(oldPeer.keys.SKD)
	oldPeer.mu.RUnlock()
	defer enginecrypto.Wipe(oldSKD)
	responderNonce := bytes.Repeat([]byte{nonceByte}, 32)
	keys, err := oldPeer.generateIKESARekeyKeys(oldSKD, shared, nonce.Data, responderNonce, initiatorSPI, responderSPI)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			wipeIKESAKeys(keys)
		}
	}()
	responseSA, err := ikev2.CreateMultiProposalIKE("aes256-sha256-prfsha256-modp2048")
	if err != nil {
		return nil, err
	}
	responseSA.Proposals[0].SPI = uint64Bytes(responderSPI)
	response, err := oldPeer.buildEncryptedResponsePacket(
		ikev2.ExchangeCREATE_CHILD,
		decoded.Packet.Header.MessageID,
		[]ikev2.Payload{
			responseSA,
			&ikev2.EncryptedPayloadNonce{Data: responderNonce},
			&ikev2.EncryptedPayloadKE{Group: ke.Group, Data: dh.PublicKeyBytes()},
		},
	)
	if err != nil {
		return nil, err
	}
	success = true
	return &ikeSARekeyTestPeer{
		Candidate:        ikeSAEncryptionState{SPIi: initiatorSPI, SPIr: responderSPI, Keys: keys},
		Response:         response,
		RequestMessageID: decoded.Packet.Header.MessageID,
	}, nil
}

func uint64Bytes(v uint64) []byte {
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], v)
	return clone(out[:])
}

func readUDPDatagram(t *testing.T, conn *net.UDPConn) []byte {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 4096)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP: %v", err)
	}
	return clone(buf[:n])
}

func waitForCondition(t *testing.T, timeout time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}

func buildRawSKFPacketForTest(s *Session, exchangeType byte, messageID uint32, fragmentNumber, fragmentTotal uint16, firstPayload byte, plain []byte) ([]byte, error) {
	s.mu.RLock()
	spii, spir := s.spii, s.spir
	keys := cloneIKESAKeys(s.keys)
	s.mu.RUnlock()
	encrypted, err := encryptIKEPlaintext(keys, false, plain)
	if err != nil {
		return nil, err
	}
	payloadLen := 8 + len(encrypted)
	header := &ikev2.IKEHeader{
		SPIi:         spii,
		SPIr:         spir,
		NextPayload:  ikev2.PayloadSKF,
		Version:      ikev2.VersionIKEv2,
		ExchangeType: exchangeType,
		Flags:        ikev2.FlagResponse,
		MessageID:    messageID,
		Length:       uint32(28 + payloadLen + ikeICVLength(keys, false)),
	}
	out := header.Encode()
	out = append(out, firstPayload, 0, 0, 0)
	binary.BigEndian.PutUint16(out[len(out)-2:], uint16(payloadLen+ikeICVLength(keys, false)))
	var frag [4]byte
	binary.BigEndian.PutUint16(frag[0:2], fragmentNumber)
	binary.BigEndian.PutUint16(frag[2:4], fragmentTotal)
	out = append(out, frag[:]...)
	out = append(out, encrypted...)
	out = append(out, ikeIntegritySum(keys, false, out)...)
	return out, nil
}

func expectedIKEAuthData(prf enginecrypto.PRF, msk, skp, msg, nonce, idPayloadBody []byte) []byte {
	keyPad := prf.Compute(msk, []byte("Key Pad for IKEv2"))
	macedID := prf.Compute(skp, idPayloadBody)
	signedOctets := append(append(append([]byte{}, msg...), nonce...), macedID...)
	return prf.Compute(keyPad, signedOctets)
}

type fakeAKAProvider struct {
	result sim.AKAResult
	err    error
}

func (p fakeAKAProvider) CalculateAKA(rand, autn []byte) (sim.AKAResult, error) {
	if len(rand) != 16 || len(autn) != 16 {
		return sim.AKAResult{}, errors.New("unexpected AKA input length")
	}
	return p.result, p.err
}

type scriptedIKETransport struct {
	t           *testing.T
	session     *Session
	identity    string
	akaResult   sim.AKAResult
	sent        [][]byte
	inbound     [][]byte
	responderDH *enginecrypto.DiffieHellman
	mu          sync.Mutex
	wake        chan struct{}
}

func newScriptedIKETransport(t *testing.T, session *Session, identity string, akaResult sim.AKAResult) *scriptedIKETransport {
	return &scriptedIKETransport{
		t:         t,
		session:   session,
		identity:  identity,
		akaResult: akaResult,
		wake:      make(chan struct{}, 1),
	}
}

func runScriptedIKEServer(conn *net.UDPConn, script *scriptedIKETransport, done chan<- error) {
	buf := make([]byte, 4096)
	for i := 0; i < 5; i++ {
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			done <- err
			return
		}
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			done <- err
			return
		}
		data := clone(buf[:n])
		if len(data) >= 4 && bytes.Equal(data[:4], []byte{0, 0, 0, 0}) {
			data = data[4:]
		}
		if err := script.SendIKE(data); err != nil {
			done <- err
			return
		}
		if len(script.inbound) == 0 {
			done <- errors.New("scripted server produced no response")
			return
		}
		resp := script.inbound[0]
		script.inbound = script.inbound[1:]
		if _, err := conn.WriteToUDP(resp, addr); err != nil {
			done <- err
			return
		}
	}
	done <- nil
}

func runScriptedIKEReauthServer(t *testing.T, conn *net.UDPConn, session *Session, identity string, akaResult sim.AKAResult, oldSPIi, oldSPIr uint64, oldKeys *ikev2.IKESAKeys, done chan<- error) {
	t.Helper()
	buf := make([]byte, 4096)
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		done <- err
		return
	}
	n, addr, err := conn.ReadFromUDP(buf)
	if err != nil {
		done <- err
		return
	}
	deleteData := clone(buf[:n])
	if len(deleteData) >= 4 && bytes.Equal(deleteData[:4], []byte{0, 0, 0, 0}) {
		deleteData = deleteData[4:]
	}
	oldSession := NewSession(&Config{SPIr: oldSPIr}, nil)
	oldSession.spii = oldSPIi
	oldSession.keys = cloneIKESAKeys(oldKeys)
	deleteDecoded, err := oldSession.decryptEncryptedPacketFrom(deleteData, true)
	if err != nil {
		done <- err
		return
	}
	if deleteDecoded.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL || len(deleteDecoded.Packet.Payloads) != 1 {
		done <- errors.New("unexpected reauth delete packet")
		return
	}
	del, ok := deleteDecoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadDelete)
	if !ok || del.ProtocolID != ikev2.ProtocolIKE || len(del.SPIs) != 0 {
		done <- errors.New("unexpected reauth delete payload")
		return
	}

	script := newScriptedIKETransport(t, session, identity, akaResult)
	for i := 0; i < 5; i++ {
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			done <- err
			return
		}
		n, addr, err = conn.ReadFromUDP(buf)
		if err != nil {
			done <- err
			return
		}
		data := clone(buf[:n])
		if len(data) >= 4 && bytes.Equal(data[:4], []byte{0, 0, 0, 0}) {
			data = data[4:]
		}
		if err := script.SendIKE(data); err != nil {
			done <- err
			return
		}
		if len(script.inbound) == 0 {
			done <- errors.New("reauth scripted server produced no response")
			return
		}
		resp := script.inbound[0]
		script.inbound = script.inbound[1:]
		if _, err := conn.WriteToUDP(resp, addr); err != nil {
			done <- err
			return
		}
	}
	done <- nil
}

func (tr *scriptedIKETransport) SendIKE(data []byte) error {
	tr.mu.Lock()
	tr.sent = append(tr.sent, clone(data))
	switch len(tr.sent) {
	case 1:
		tr.enqueueIKESAInitResponse(data)
	case 2:
		tr.enqueueEAPIdentityRequest()
	case 3:
		tr.enqueueEAPChallengeRequest()
	case 4:
		tr.enqueueEAPSuccess()
	case 5:
		tr.enqueueFinalIKEAuthResponse()
	}
	tr.mu.Unlock()
	// Wake the resident dispatcher (direct-transport mode) so its blocking
	// ReceiveIKE re-checks the inbound queue.
	select {
	case tr.wake <- struct{}{}:
	default:
	}
	return nil
}

func (tr *scriptedIKETransport) ReceiveIKE(ctx context.Context) (ipsec.Packet, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		// Drop any stale wake so the next wait reflects a fresh signal.
		select {
		case <-tr.wake:
		default:
		}
		tr.mu.Lock()
		if len(tr.inbound) > 0 {
			data := tr.inbound[0]
			tr.inbound = tr.inbound[1:]
			tr.mu.Unlock()
			return ipsec.Packet{Data: clone(data)}, nil
		}
		tr.mu.Unlock()
		select {
		case <-tr.wake:
		case <-ctx.Done():
			return ipsec.Packet{}, ctx.Err()
		}
	}
}

func (tr *scriptedIKETransport) enqueueIKESAInitResponse(initRequest []byte) {
	tr.t.Helper()
	packet, err := ikev2.DecodePacket(initRequest)
	if err != nil {
		tr.t.Fatalf("DecodePacket init request: %v", err)
	}
	var initKE *ikev2.EncryptedPayloadKE
	for _, payload := range packet.Payloads {
		if ke, ok := payload.(*ikev2.EncryptedPayloadKE); ok {
			initKE = ke
			break
		}
	}
	if initKE == nil {
		tr.t.Fatal("init request missing KE")
	}
	dh, err := enginecrypto.NewDiffieHellman(initKE.Group)
	if err != nil {
		tr.t.Fatalf("NewDiffieHellman responder: %v", err)
	}
	if err := dh.GenerateKey(); err != nil {
		tr.t.Fatalf("responder GenerateKey: %v", err)
	}
	if _, err := dh.ComputeSharedSecret(initKE.Data); err != nil {
		tr.t.Fatalf("responder ComputeSharedSecret: %v", err)
	}
	tr.responderDH = dh
	resp := &ikev2.IKEPacket{
		Header: &ikev2.IKEHeader{
			SPIi:         packet.Header.SPIi,
			SPIr:         0x1112131415161718,
			Version:      ikev2.VersionIKEv2,
			ExchangeType: ikev2.ExchangeIKE_SA_INIT,
			Flags:        ikev2.FlagResponse,
		},
		Payloads: []ikev2.Payload{
			mustIKE(tr.t, "aes256-sha256-prfsha256-modp2048"),
			&ikev2.EncryptedPayloadKE{Group: initKE.Group, Data: dh.PublicKeyBytes()},
			&ikev2.EncryptedPayloadNonce{Data: bytes.Repeat([]byte{0x42}, 32)},
		},
	}
	encoded, err := resp.Encode()
	if err != nil {
		tr.t.Fatalf("IKE_SA_INIT response Encode: %v", err)
	}
	tr.inbound = append(tr.inbound, encoded)
}

func (tr *scriptedIKETransport) enqueueEAPIdentityRequest() {
	tr.t.Helper()
	eapReq := (&eap.EAPPacket{
		Code:       eap.CodeRequest,
		Identifier: 1,
		Type:       eap.TypeAKA,
		Subtype:    eap.SubtypeAKAIdentity,
		Data:       eap.AppendAttributes(eap.NewAttribute(eap.AttrAnyIDReq, nil)),
	}).Encode()
	tr.enqueueEncryptedIKEAuth(1, []ikev2.Payload{&ikev2.EncryptedPayloadEAP{Data: eapReq}})
}

func (tr *scriptedIKETransport) enqueueEAPChallengeRequest() {
	tr.t.Helper()
	keys := eap.DeriveAKAKeys(tr.identity, tr.akaResult.IK, tr.akaResult.CK)
	eapReq := signedAKAChallengeRequest(tr.t, 2, bytes.Repeat([]byte{0x10}, 16), bytes.Repeat([]byte{0x20}, 16), keys.KAut)
	tr.enqueueEncryptedIKEAuth(2, []ikev2.Payload{&ikev2.EncryptedPayloadEAP{Data: eapReq}})
}

func (tr *scriptedIKETransport) enqueueEAPSuccess() {
	tr.t.Helper()
	eapSuccess := (&eap.EAPPacket{Code: eap.CodeSuccess, Identifier: 2}).Encode()
	tr.enqueueEncryptedIKEAuth(3, []ikev2.Payload{&ikev2.EncryptedPayloadEAP{Data: eapSuccess}})
}

func (tr *scriptedIKETransport) enqueueFinalIKEAuthResponse() {
	tr.t.Helper()
	idr := &ikev2.EncryptedPayloadID{PayloadType: ikev2.PayloadIDr, IDType: ikev2.IDTypeRFC822Addr, Data: []byte("epdg.example.test")}
	idBody, err := idr.Encode()
	if err != nil {
		tr.t.Fatalf("IDr Encode: %v", err)
	}
	auth := &ikev2.EncryptedPayloadAuth{
		Method: ikev2.AuthMethodSharedKeyMIC,
		Data:   expectedIKEAuthData(tr.session.prf, tr.session.eapKeys.MSK, tr.session.keys.SKPr, tr.session.respMsgBuffer, tr.session.ni, idBody),
	}
	sa := ikev2.CreateMultiProposalESP("aes256-sha256-prfsha256-modp2048")
	sa.Proposals[0].SPI = []byte{0xaa, 0xbb, 0xcc, 0xdd}
	selectors := buildTrafficSelectorsForIPStack("ipv4")
	tr.enqueueEncryptedIKEAuth(4, []ikev2.Payload{
		idr,
		auth,
		&ikev2.EncryptedPayloadCP{ConfigType: ikev2.CP_CFG_REPLY, Attributes: []ikev2.CPAttribute{
			{Type: ikev2.CPAttrInternalIPv4Address, Value: []byte{10, 20, 30, 40}},
		}},
		sa,
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSi, Selectors: selectors},
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSr, Selectors: selectors},
	})
}

func (tr *scriptedIKETransport) enqueueEncryptedIKEAuth(messageID uint32, payloads []ikev2.Payload) {
	tr.t.Helper()
	encoded, err := tr.session.buildEncryptedResponsePacket(ikev2.ExchangeIKE_AUTH, messageID, payloads)
	if err != nil {
		tr.t.Fatalf("buildEncryptedResponsePacket(%d): %v", messageID, err)
	}
	tr.inbound = append(tr.inbound, encoded)
}

func signedAKAChallengeRequest(t *testing.T, identifier byte, randBytes, autnBytes, kAut []byte) []byte {
	t.Helper()
	return signedAKAChallengeRequestWithAttrs(t, identifier, kAut,
		eap.AttributeWithReserved(eap.AttrRAND, randBytes),
		eap.AttributeWithReserved(eap.AttrAUTN, autnBytes),
	)
}

func signedAKAChallengeRequestWithAttrs(t *testing.T, identifier byte, kAut []byte, attrs ...eap.Attribute) []byte {
	t.Helper()
	attrs = append(attrs, eap.ATMACPlaceholder())
	req := (&eap.EAPPacket{
		Code:       eap.CodeRequest,
		Identifier: identifier,
		Type:       eap.TypeAKA,
		Subtype:    eap.SubtypeAKAChallenge,
		Data:       eap.AppendAttributes(attrs...),
	}).Encode()
	mac, err := eap.CalculateATMAC(req, eap.TypeAKA, kAut)
	if err != nil {
		t.Fatalf("CalculateATMAC request: %v", err)
	}
	off, ok := eap.FindAttributeOffset(req[8:], eap.AttrMAC)
	if !ok {
		t.Fatal("AT_MAC offset missing")
	}
	copy(req[8+off+4:8+off+20], mac)
	return req
}

func unsignedAKAChallengeRequest(randBytes, autnBytes []byte) []byte {
	return (&eap.EAPPacket{
		Code:       eap.CodeRequest,
		Identifier: 8,
		Type:       eap.TypeAKA,
		Subtype:    eap.SubtypeAKAChallenge,
		Data: eap.AppendAttributes(
			eap.AttributeWithReserved(eap.AttrRAND, randBytes),
			eap.AttributeWithReserved(eap.AttrAUTN, autnBytes),
		),
	}).Encode()
}

func cpAttributeTypes(cp *ikev2.EncryptedPayloadCP) []uint16 {
	out := make([]uint16, 0, len(cp.Attributes))
	for _, attr := range cp.Attributes {
		out = append(out, attr.Type)
	}
	return out
}

func trafficSelectorTypes(ts *ikev2.EncryptedPayloadTS) []byte {
	out := make([]byte, 0, len(ts.Selectors))
	for _, selector := range ts.Selectors {
		out = append(out, selector.Type)
	}
	return out
}

func equalUint16s(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
