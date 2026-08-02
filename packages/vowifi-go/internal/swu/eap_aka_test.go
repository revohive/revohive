package swu

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"github.com/iniwex5/vowifi-go/internal/eapaka"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"github.com/iniwex5/vowifi-go/simauth"
	"testing"
)

func TestDecryptAndParseExtractsEAP(t *testing.T) {
	s := newEncryptedPacketTestSession()
	eapReq := (&eapaka.EAPPacket{
		Code:       eapaka.CodeRequest,
		Identifier: 7,
		Type:       eapaka.TypeAKA,
		Subtype:    eapaka.SubtypeAKAIdentity,
		Data:       eapaka.AppendAttributes(eapaka.NewAttribute(eapaka.AttrAnyIDReq, []byte{0, 0})),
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
	if parsed == nil || parsed.Code != eapaka.CodeRequest || parsed.Identifier != 7 ||
		parsed.Type != eapaka.TypeAKA || parsed.Subtype != eapaka.SubtypeAKAIdentity {
		t.Fatalf("unexpected EAP packet: %#v", parsed)
	}
}

func TestHandleEAPAKAIdentity(t *testing.T) {
	s := NewSession(&Config{Identity: "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"}, nil)
	req := (&eapaka.EAPPacket{
		Code:       eapaka.CodeRequest,
		Identifier: 3,
		Type:       eapaka.TypeAKA,
		Subtype:    eapaka.SubtypeAKAIdentity,
		Data:       eapaka.AppendAttributes(eapaka.NewAttribute(eapaka.AttrAnyIDReq, nil)),
	}).Encode()
	respBytes, err := s.handleEAP(req)
	if err != nil {
		t.Fatalf("handleEAP: %v", err)
	}
	resp, err := eapaka.Parse(respBytes)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	if resp.Code != eapaka.CodeResponse || resp.Identifier != 3 || resp.Subtype != eapaka.SubtypeAKAIdentity {
		t.Fatalf("unexpected identity response: %#v", resp)
	}
	attrs, err := eapaka.ParseAttributes(resp.Data)
	if err != nil {
		t.Fatalf("ParseAttributes: %v", err)
	}
	identity := attrs[eapaka.AttrIdentity]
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
	akaResult := simauth.AKAResult{
		RES: bytes.Repeat([]byte{0x30}, 8),
		CK:  bytes.Repeat([]byte{0x40}, 16),
		IK:  bytes.Repeat([]byte{0x50}, 16),
	}
	identity := "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	keys := eapaka.DeriveAKAKeys(identity, akaResult.IK, akaResult.CK)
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
	resp, err := eapaka.Parse(respBytes)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	if resp.Code != eapaka.CodeResponse || resp.Identifier != 9 || resp.Subtype != eapaka.SubtypeAKAChallenge {
		t.Fatalf("unexpected challenge response: %#v", resp)
	}
	if err := eapaka.VerifyATMAC(respBytes, eapaka.TypeAKA, keys.KAut); err != nil {
		t.Fatalf("VerifyATMAC response: %v", err)
	}
	attrs, err := eapaka.ParseAttributes(resp.Data)
	if err != nil {
		t.Fatalf("ParseAttributes response: %v", err)
	}
	resAttr := attrs[eapaka.AttrRES]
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
	akaResult := simauth.AKAResult{
		RES: bytes.Repeat([]byte{0x30}, 8),
		CK:  bytes.Repeat([]byte{0x40}, 16),
		IK:  bytes.Repeat([]byte{0x50}, 16),
	}
	identity := "0001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	keys := eapaka.DeriveAKAKeys(identity, akaResult.IK, akaResult.CK)
	s := NewSession(&Config{Identity: identity, AKAProvider: fakeAKAProvider{result: akaResult}}, nil)

	identityReq := (&eapaka.EAPPacket{
		Code:       eapaka.CodeRequest,
		Identifier: 7,
		Type:       eapaka.TypeAKA,
		Subtype:    eapaka.SubtypeAKAIdentity,
		Data:       eapaka.AppendAttributes(eapaka.NewAttribute(eapaka.AttrAnyIDReq, nil)),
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
		eapaka.AttributeWithReserved(eapaka.AttrRAND, randBytes),
		eapaka.AttributeWithReserved(eapaka.AttrAUTN, autnBytes),
		eapaka.ATCheckcode(bytes.Repeat([]byte{0xA5}, sha1.Size)),
		eapaka.ATResultInd(),
	)
	respBytes, err := s.handleEAP(challenge)
	if err != nil {
		t.Fatalf("challenge handleEAP: %v", err)
	}
	if err := eapaka.VerifyATMAC(respBytes, eapaka.TypeAKA, keys.KAut); err != nil {
		t.Fatalf("VerifyATMAC response: %v", err)
	}
	resp, err := eapaka.Parse(respBytes)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	attrs, err := eapaka.ParseAttributes(resp.Data)
	if err != nil {
		t.Fatalf("ParseAttributes response: %v", err)
	}
	checkcode := attrs[eapaka.AttrCheckcode]
	if checkcode == nil || len(checkcode.Value) < 2 || !bytes.Equal(checkcode.Value[2:], wantCheckcode) {
		t.Fatalf("AT_CHECKCODE = %#v, want digest %x", checkcode, wantCheckcode)
	}
	if attrs[eapaka.AttrResultInd] == nil {
		t.Fatal("AT_RESULT_IND missing from challenge response")
	}
}

func TestHandleEAPAKAChallengeOmitModeDropsOptionalMetaAttrs(t *testing.T) {
	akaResult := simauth.AKAResult{
		RES: bytes.Repeat([]byte{0x30}, 8),
		CK:  bytes.Repeat([]byte{0x40}, 16),
		IK:  bytes.Repeat([]byte{0x50}, 16),
	}
	identity := "0001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	keys := eapaka.DeriveAKAKeys(identity, akaResult.IK, akaResult.CK)
	s := NewSession(&Config{
		Identity:         identity,
		AKAProvider:      fakeAKAProvider{result: akaResult},
		AKAChallengeMode: "omit",
	}, nil)
	challenge := signedAKAChallengeRequestWithAttrs(t, 9, keys.KAut,
		eapaka.AttributeWithReserved(eapaka.AttrRAND, bytes.Repeat([]byte{0x10}, 16)),
		eapaka.AttributeWithReserved(eapaka.AttrAUTN, bytes.Repeat([]byte{0x20}, 16)),
		eapaka.ATCheckcode(bytes.Repeat([]byte{0xA5}, sha1.Size)),
		eapaka.ATResultInd(),
	)
	respBytes, err := s.handleEAP(challenge)
	if err != nil {
		t.Fatalf("handleEAP: %v", err)
	}
	resp, _ := eapaka.Parse(respBytes)
	attrs, _ := eapaka.ParseAttributes(resp.Data)
	if attrs[eapaka.AttrCheckcode] != nil || attrs[eapaka.AttrResultInd] != nil {
		t.Fatalf("omit response unexpectedly contains optional attrs: %#v", attrs)
	}
}

func TestHandleEAPAKANotificationBuildsEmptyAcknowledgement(t *testing.T) {
	s := NewSession(&Config{}, nil)
	req := (&eapaka.EAPPacket{
		Code:       eapaka.CodeRequest,
		Identifier: 12,
		Type:       eapaka.TypeAKA,
		Subtype:    eapaka.SubtypeAKANotification,
		Data:       eapaka.AppendAttributes(eapaka.ATNotification(32768)),
	}).Encode()
	got, err := s.handleEAP(req)
	if err != nil {
		t.Fatalf("handleEAP: %v", err)
	}
	resp, err := eapaka.Parse(got)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if resp.Code != eapaka.CodeResponse || resp.Identifier != 12 || resp.Subtype != eapaka.SubtypeAKANotification || len(resp.Data) != 0 {
		t.Fatalf("notification response = %#v", resp)
	}
}

func TestHandleEAPAKAChallengeSyncFailure(t *testing.T) {
	reqBytes := unsignedAKAChallengeRequest(bytes.Repeat([]byte{0x10}, 16), bytes.Repeat([]byte{0x20}, 16))
	s := NewSession(&Config{
		Identity:    "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org",
		AKAProvider: fakeAKAProvider{result: simauth.AKAResult{AUTS: []byte{1, 2, 3, 4}}, err: simauth.ErrSyncFailure},
	}, nil)
	respBytes, err := s.handleEAP(reqBytes)
	if err != nil {
		t.Fatalf("handleEAP: %v", err)
	}
	resp, err := eapaka.Parse(respBytes)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	if resp.Code != eapaka.CodeResponse || resp.Subtype != eapaka.SubtypeAKASynchronizationFailure {
		t.Fatalf("unexpected sync failure response: %#v", resp)
	}
	attrs, err := eapaka.ParseAttributes(resp.Data)
	if err != nil {
		t.Fatalf("ParseAttributes: %v", err)
	}
	auts := attrs[eapaka.AttrAUTS]
	if auts == nil || !bytes.Equal(auts.Value[2:], []byte{1, 2, 3, 4}) {
		t.Fatalf("AT_AUTS = %#v", auts)
	}
}

func TestHandleIKEAuthEAPResponseBuildsEncryptedReply(t *testing.T) {
	s := newEncryptedPacketTestSession()
	s.cfg.Identity = "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	eapReq := (&eapaka.EAPPacket{
		Code:       eapaka.CodeRequest,
		Identifier: 11,
		Type:       eapaka.TypeAKA,
		Subtype:    eapaka.SubtypeAKAIdentity,
		Data:       eapaka.AppendAttributes(eapaka.NewAttribute(eapaka.AttrAnyIDReq, nil)),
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
	if parsed == nil || parsed.Code != eapaka.CodeResponse || parsed.Identifier != 11 ||
		parsed.Type != eapaka.TypeAKA || parsed.Subtype != eapaka.SubtypeAKAIdentity {
		t.Fatalf("unexpected EAP response: %#v", parsed)
	}
	attrs, err := eapaka.ParseAttributes(parsed.Data)
	if err != nil {
		t.Fatalf("ParseAttributes: %v", err)
	}
	identity := attrs[eapaka.AttrIdentity]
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
	akaResult := simauth.AKAResult{
		RES: bytes.Repeat([]byte{0x30}, 8),
		CK:  bytes.Repeat([]byte{0x40}, 16),
		IK:  bytes.Repeat([]byte{0x50}, 16),
	}
	identity := "0imsi001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"
	keys := eapaka.DeriveAKAKeys(identity, akaResult.IK, akaResult.CK)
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
	if parsed == nil || parsed.Subtype != eapaka.SubtypeAKAChallenge {
		t.Fatalf("unexpected EAP response: %#v", parsed)
	}
	if err := eapaka.VerifyATMAC(parsed.Encode(), eapaka.TypeAKA, keys.KAut); err != nil {
		t.Fatalf("VerifyATMAC: %v", err)
	}
	if !s.eapKeySet || !bytes.Equal(s.eapKeys.MSK, keys.MSK) {
		t.Fatal("EAP keys not stored after encrypted challenge flow")
	}
}
