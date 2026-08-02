package swu

import (
	"bytes"
	"encoding/binary"
	"github.com/iniwex5/vowifi-go/internal/eapaka"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"testing"
)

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
	prf, err := ikev2.GetPRF(ikev2.PRF_HMAC_SHA2_256)
	if err != nil {
		t.Fatalf("GetPRF: %v", err)
	}
	s := &Session{
		ikeSAState: ikeSAState{
			prf: prf,
			ni:  ikev2.DecodeHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
			nr:  ikev2.DecodeHex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"),
			keys: &ikev2.IKESAKeys{
				SKPi: ikev2.DecodeHex("e52b4f4eecc35dbfc871862186b9ef1d7a16233d20d3120d9acaa80c33ff0447"),
				SKPr: ikev2.DecodeHex("a3527d7ec36d4253a78f38362fe7a2aa7eeb7c6d801c6a316d6db4ecc73b87b0"),
			},
			msgBuffer:     ikev2.DecodeHex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"),
			respMsgBuffer: ikev2.DecodeHex("e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
		},
		authenticationState: authenticationState{
			eapKeys: eapaka.Keys{MSK: ikev2.DecodeHex(
				"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f" +
					"a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
			)},
			eapKeySet: true,
		},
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
			want := ikev2.DecodeHex(tc.want)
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
	eapSuccess := (&eapaka.EAPPacket{Code: eapaka.CodeSuccess, Identifier: 13}).Encode()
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
	eapSuccess := (&eapaka.EAPPacket{Code: eapaka.CodeSuccess, Identifier: 13}).Encode()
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
	keymat, err := ikev2.PrfPlus(s.prf, s.keys.SKD, seed, 128)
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
