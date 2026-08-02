package swu

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/internal/eapaka"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
	"github.com/iniwex5/vowifi-go/simauth"
)

type fakeAKAProvider struct {
	result simauth.AKAResult
	err    error
}

func (p fakeAKAProvider) CalculateAKA(rand, autn []byte) (simauth.AKAResult, error) {
	if len(rand) != 16 || len(autn) != 16 {
		return simauth.AKAResult{}, errors.New("unexpected AKA input length")
	}
	return p.result, p.err
}

type scriptedIKETransport struct {
	t           *testing.T
	session     *Session
	identity    string
	akaResult   simauth.AKAResult
	sent        [][]byte
	inbound     [][]byte
	responderDH *ikev2.DiffieHellman
	mu          sync.Mutex
	wake        chan struct{}
}

func newScriptedIKETransport(t *testing.T, session *Session, identity string, akaResult simauth.AKAResult) *scriptedIKETransport {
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

func runScriptedIKEReauthServer(t *testing.T, conn *net.UDPConn, session *Session, identity string, akaResult simauth.AKAResult, oldSPIi, oldSPIr uint64, oldKeys *ikev2.IKESAKeys, done chan<- error) {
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

func (tr *scriptedIKETransport) ReceiveIKE(ctx context.Context) (swutransport.Packet, error) {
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
			return swutransport.Packet{Data: clone(data)}, nil
		}
		tr.mu.Unlock()
		select {
		case <-tr.wake:
		case <-ctx.Done():
			return swutransport.Packet{}, ctx.Err()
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
	dh, err := ikev2.NewDiffieHellman(initKE.Group)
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
	eapReq := (&eapaka.EAPPacket{
		Code:       eapaka.CodeRequest,
		Identifier: 1,
		Type:       eapaka.TypeAKA,
		Subtype:    eapaka.SubtypeAKAIdentity,
		Data:       eapaka.AppendAttributes(eapaka.NewAttribute(eapaka.AttrAnyIDReq, nil)),
	}).Encode()
	tr.enqueueEncryptedIKEAuth(1, []ikev2.Payload{&ikev2.EncryptedPayloadEAP{Data: eapReq}})
}

func (tr *scriptedIKETransport) enqueueEAPChallengeRequest() {
	tr.t.Helper()
	keys := eapaka.DeriveAKAKeys(tr.identity, tr.akaResult.IK, tr.akaResult.CK)
	eapReq := signedAKAChallengeRequest(tr.t, 2, bytes.Repeat([]byte{0x10}, 16), bytes.Repeat([]byte{0x20}, 16), keys.KAut)
	tr.enqueueEncryptedIKEAuth(2, []ikev2.Payload{&ikev2.EncryptedPayloadEAP{Data: eapReq}})
}

func (tr *scriptedIKETransport) enqueueEAPSuccess() {
	tr.t.Helper()
	eapSuccess := (&eapaka.EAPPacket{Code: eapaka.CodeSuccess, Identifier: 2}).Encode()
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
		eapaka.AttributeWithReserved(eapaka.AttrRAND, randBytes),
		eapaka.AttributeWithReserved(eapaka.AttrAUTN, autnBytes),
	)
}

func signedAKAChallengeRequestWithAttrs(t *testing.T, identifier byte, kAut []byte, attrs ...eapaka.Attribute) []byte {
	t.Helper()
	attrs = append(attrs, eapaka.ATMACPlaceholder())
	req := (&eapaka.EAPPacket{
		Code:       eapaka.CodeRequest,
		Identifier: identifier,
		Type:       eapaka.TypeAKA,
		Subtype:    eapaka.SubtypeAKAChallenge,
		Data:       eapaka.AppendAttributes(attrs...),
	}).Encode()
	mac, err := eapaka.CalculateATMAC(req, eapaka.TypeAKA, kAut)
	if err != nil {
		t.Fatalf("CalculateATMAC request: %v", err)
	}
	off, ok := eapaka.FindAttributeOffset(req[8:], eapaka.AttrMAC)
	if !ok {
		t.Fatal("AT_MAC offset missing")
	}
	copy(req[8+off+4:8+off+20], mac)
	return req
}

func unsignedAKAChallengeRequest(randBytes, autnBytes []byte) []byte {
	return (&eapaka.EAPPacket{
		Code:       eapaka.CodeRequest,
		Identifier: 8,
		Type:       eapaka.TypeAKA,
		Subtype:    eapaka.SubtypeAKAChallenge,
		Data: eapaka.AppendAttributes(
			eapaka.AttributeWithReserved(eapaka.AttrRAND, randBytes),
			eapaka.AttributeWithReserved(eapaka.AttrAUTN, autnBytes),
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
