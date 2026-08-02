package ims

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	swusim "github.com/iniwex5/vowifi-go/simauth"
)

func TestProcessAKAChallengeBuildsAuthorization(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	sim := &fakeAKAProvider{res: swusim.AKAResult{RES: []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}}}

	got, err := ProcessAKAChallenge(`Digest realm="ims.example", nonce="`+nonce+`", algorithm=AKAv1-MD5, qop="auth"`, AKAChallengeInput{
		Username:  "001010123456789",
		Realm:     "ims.example",
		Method:    "REGISTER",
		URI:       "sip:ims.example",
		SIM:       sim,
		NewCNonce: func() (string, error) { return "0102030405060708", nil },
	})
	if err != nil {
		t.Fatalf("ProcessAKAChallenge: %v", err)
	}
	if got.Authorization != `Digest username="001010123456789",realm="ims.example",nonce="`+nonce+`",uri="sip:ims.example",response="0a4e3b8ef5dd00469d73b3806a276843",algorithm=AKAv1-MD5,qop=auth,nc=00000001,cnonce="0102030405060708"` {
		t.Fatalf("authorization=%s", got.Authorization)
	}
	if len(sim.rand) != 16 || sim.rand[0] != 0 || sim.rand[15] != 15 || len(sim.autn) != 16 || sim.autn[0] != 16 || sim.autn[15] != 31 {
		t.Fatalf("rand=% x autn=% x", sim.rand, sim.autn)
	}
}

func TestServiceRegisterCompletesAKAChallenge(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	tx := &fakeSIPTransport{
		challenge: `Digest realm="ims.example", nonce="` + nonce + `", algorithm=AKAv1-MD5, qop="auth"`,
	}
	dispatch := &fakeDispatcher{}
	svc := NewService(Config{
		DeviceID:     "dev-1",
		IMSI:         "001010123456789",
		SIPTransport: tx,
		SIM:          &fakeAKAProvider{res: swusim.AKAResult{RES: []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}}},
		Dispatch:     dispatch,
		SIP: SIPMessageConfig{
			Domain:       "ims.example",
			IMEI:         "356938031234561",
			LocalHost:    "192.0.2.10",
			LocalPort:    5060,
			Transport:    "udp",
			SecAgreeMode: "off",
		},
	})
	if got := svc.nextSIPCSeq(); got != 1 {
		t.Fatalf("non-REGISTER CSeq=%d want 1", got)
	}

	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !svc.IsRegistered() {
		t.Fatal("service not registered")
	}
	if len(tx.requests) != 2 {
		t.Fatalf("requests=%d", len(tx.requests))
	}
	if tx.requests[0].Method != sip.REGISTER || tx.requests[1].Method != sip.REGISTER {
		t.Fatalf("methods=%s/%s", tx.requests[0].Method, tx.requests[1].Method)
	}
	if tx.requests[0].CSeq().SeqNo != 1 || tx.requests[1].CSeq().SeqNo != 2 {
		t.Fatalf("REGISTER CSeqs=%d/%d want 1/2", tx.requests[0].CSeq().SeqNo, tx.requests[1].CSeq().SeqNo)
	}
	auth := tx.requests[1].GetHeader("Authorization")
	if auth == nil {
		t.Fatal("auth REGISTER missing Authorization")
	}
	fields := ParseDigestChallenge(auth.Value())
	if fields["username"] != "001010123456789@ims.example" || fields["realm"] != "ims.example" || fields["nonce"] != nonce || fields["algorithm"] != "AKAv1-MD5" {
		t.Fatalf("authorization fields=%v", fields)
	}
	if fields["qop"] != "auth" || fields["nc"] != "00000001" || fields["cnonce"] == "" || len(fields["response"]) != 32 {
		t.Fatalf("authorization qop fields=%v", fields)
	}
	if !strings.Contains(tx.requests[1].String(), `+sip.instance="<urn:gsma:imei:35693803-123456-1>"`) {
		t.Fatalf("REGISTER missing sip.instance:\n%s", tx.requests[1].String())
	}
	if len(dispatch.events) != 2 || dispatch.events[0].Type() != eventhost.EventTypeLocalNumberLearned || dispatch.events[1].Type() != eventhost.EventTypeIMSRegistered {
		t.Fatalf("events=%+v", dispatch.events)
	}
	learned := dispatch.events[0].(eventhost.LocalNumberLearned)
	if learned.Number != "+12345" || learned.IMSI != "001010123456789" || learned.Source != "P-Associated-URI" {
		t.Fatalf("learned=%+v", learned)
	}
	registered := dispatch.events[1].(eventhost.IMSRegistered)
	if registered.DevID != "dev-1" || registered.IMSI != "001010123456789" {
		t.Fatalf("registered=%+v", registered)
	}
}

func TestServiceRegisterCompletesAUTSChallengeLoop(t *testing.T) {
	firstNonce := lifecycleAKANonce(0x10)
	secondNonce := lifecycleAKANonce(0x40)
	tx := &scriptedRegisterTransport{}
	tx.handle = func(index int, req *sip.Request) (*sip.Response, error) {
		switch index {
		case 1:
			return lifecycleREGISTERChallenge(req, firstNonce), nil
		case 2:
			auth := req.GetHeader("Authorization")
			if auth == nil || ParseDigestChallenge(auth.Value())["auts"] == "" {
				return nil, errors.New("AUTS Authorization is missing")
			}
			return lifecycleREGISTERChallenge(req, secondNonce), nil
		case 3:
			auth := req.GetHeader("Authorization")
			fields := map[string]string{}
			if auth != nil {
				fields = ParseDigestChallenge(auth.Value())
			}
			if fields["nonce"] != secondNonce || fields["response"] == "" || fields["auts"] != "" {
				return nil, fmt.Errorf("final AKA Authorization fields=%v", fields)
			}
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		default:
			return nil, errors.New("unexpected REGISTER transaction")
		}
	}
	sim := &scriptedAKAProvider{
		results: []swusim.AKAResult{
			{AUTS: bytes.Repeat([]byte{0xa5}, 14)},
			{RES: []byte{0x11, 0x22, 0x33, 0x44}},
		},
		errors: []error{swusim.ErrSyncFailure, nil},
	}
	svc := NewService(Config{
		IMSI: "001010123456789", SIPTransport: tx, SIM: sim,
		SIP: SIPMessageConfig{Domain: "ims.example", LocalHost: "192.0.2.10", SecAgreeMode: "off"},
	})
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if sim.calls != 2 || len(tx.requests) != 3 {
		t.Fatalf("AKA calls=%d REGISTER requests=%d", sim.calls, len(tx.requests))
	}
	for index, want := range []uint32{1, 2, 3} {
		if cseq := tx.requests[index].CSeq(); cseq == nil || cseq.SeqNo != want {
			t.Fatalf("request %d CSeq=%v want %d", index, cseq, want)
		}
	}
}
