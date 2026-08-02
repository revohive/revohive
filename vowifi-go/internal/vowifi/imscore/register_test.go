package imscore

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	swusim "github.com/iniwex5/vowifi-go/engine/sim"
	"github.com/iniwex5/vowifi-go/internal/vowifi/ipsec3gpp"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
)

type fakeAKAProvider struct {
	rand []byte
	autn []byte
	res  swusim.AKAResult
	err  error
}

func (f *fakeAKAProvider) CalculateAKA(rand16, autn16 []byte) (swusim.AKAResult, error) {
	f.rand = append([]byte(nil), rand16...)
	f.autn = append([]byte(nil), autn16...)
	return f.res, f.err
}

type fakeSIPTransport struct {
	challenge         string
	securityServer    string
	securityInstalled func() bool
	authBeforeInstall bool
	requests          []*sip.Request
}

func (f *fakeSIPTransport) Do(_ context.Context, req *sip.Request) (*sip.Response, error) {
	f.requests = append(f.requests, req)
	switch len(f.requests) {
	case 1:
		res := sip.NewResponseFromRequest(req, sip.StatusUnauthorized, "Unauthorized", nil)
		res.AppendHeader(sip.NewHeader("WWW-Authenticate", f.challenge))
		if f.securityServer != "" {
			res.AppendHeader(sip.NewHeader("Security-Server", f.securityServer))
		}
		return res, nil
	default:
		if f.securityInstalled != nil && !f.securityInstalled() {
			f.authBeforeInstall = true
		}
		res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
		res.AppendHeader(sip.NewHeader("P-Associated-URI", `<tel:+12345>`))
		return res, nil
	}
}

type fakeIPSec3GPPInstaller struct {
	policies      []ipsec3gpp.Policy
	cleanupCalled bool
}

func (f *fakeIPSec3GPPInstaller) InstallIPSec3GPP(_ context.Context, policy ipsec3gpp.Policy) (func() error, error) {
	f.policies = append(f.policies, policy)
	return func() error {
		f.cleanupCalled = true
		return nil
	}, nil
}

func (f *fakeIPSec3GPPInstaller) installed() bool {
	return f != nil && len(f.policies) > 0
}

type chanDispatcher struct {
	ch chan eventhost.Event
}

func (d chanDispatcher) Dispatch(_ context.Context, e eventhost.Event) {
	d.ch <- e
}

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
			Domain:    "ims.example",
			IMEI:      "356938031234561",
			LocalHost: "192.0.2.10",
			LocalPort: 5060,
			Transport: "udp",
		},
	})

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
	if !strings.Contains(tx.requests[1].String(), "+sip.instance=<urn:gsma:imei:35693803-123456-1>") {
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

func TestServiceRegisterAddsSecurityClientAndVerify(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	securityServer := "ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=11; spi-s=22; port-c=5060; port-s=5060"
	installer := &fakeIPSec3GPPInstaller{}
	tx := &fakeSIPTransport{
		challenge:         `Digest realm="ims.example", nonce="` + nonce + `", algorithm=AKAv1-MD5`,
		securityServer:    securityServer,
		securityInstalled: installer.installed,
	}
	svc := NewService(Config{
		DeviceID:           "dev-1",
		IMSI:               "001010123456789",
		SIPTransport:       tx,
		IPSec3GPPInstaller: installer,
		SIM: &fakeAKAProvider{res: swusim.AKAResult{
			RES: []byte{0x11, 0x22, 0x33, 0x44},
			CK:  bytes.Repeat([]byte{0xa1}, 16),
			IK:  bytes.Repeat([]byte{0xb2}, 16),
		}},
		SIP: SIPMessageConfig{
			Domain:             "ims.example",
			LocalHost:          "192.0.2.10",
			RemoteAddr:         "198.51.100.20:5060",
			SecAgreeMode:       "required",
			SecurityClientSPI:  7,
			SecurityClientPort: 5062,
			SecurityClientMechanisms: []SecurityMechanism{{
				Alg:  "hmac-sha-1-96",
				EAlg: "aes-cbc",
				Prot: "esp",
				Mode: "trans",
			}},
		},
	})

	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(tx.requests) != 2 {
		t.Fatalf("requests=%d", len(tx.requests))
	}
	securityClient := tx.requests[0].GetHeader("Security-Client")
	if securityClient == nil {
		t.Fatal("initial REGISTER missing Security-Client")
	}
	wantClient := "ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; prot=esp; spi-c=7; port-c=5062"
	if securityClient.Value() != wantClient {
		t.Fatalf("Security-Client=%q want %q", securityClient.Value(), wantClient)
	}
	securityVerify := tx.requests[1].GetHeader("Security-Verify")
	if securityVerify == nil || securityVerify.Value() != securityServer {
		t.Fatalf("Security-Verify=%v want %q", securityVerify, securityServer)
	}
	if tx.authBeforeInstall {
		t.Fatal("auth REGISTER was sent before IPSec3GPP installer completed")
	}
	if len(installer.policies) != 1 {
		t.Fatalf("installed policies=%d", len(installer.policies))
	}
	policy := installer.policies[0]
	if !policy.LocalIP.Equal(netIP("192.0.2.10")) || !policy.RemoteIP.Equal(netIP("198.51.100.20")) {
		t.Fatalf("policy IPs local=%v remote=%v", policy.LocalIP, policy.RemoteIP)
	}
	if policy.InboundSPI != 11 || policy.OutboundSPI != 22 || policy.LocalPort != 5060 || policy.RemotePort != 5060 {
		t.Fatalf("policy SPI/ports in=%d out=%d local=%d remote=%d", policy.InboundSPI, policy.OutboundSPI, policy.LocalPort, policy.RemotePort)
	}
	if len(policy.AuthKey) != 20 || !bytes.Equal(policy.AuthKey[:16], bytes.Repeat([]byte{0xb2}, 16)) {
		t.Fatalf("auth key = % x", policy.AuthKey)
	}
	if !bytes.Equal(policy.EncKey, bytes.Repeat([]byte{0xa1}, 16)) {
		t.Fatalf("enc key = % x", policy.EncKey)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !installer.cleanupCalled {
		t.Fatal("IPSec3GPP cleanup was not called")
	}
}

func netIP(raw string) net.IP {
	return net.ParseIP(raw)
}

func TestServiceStartRunsBackgroundRegister(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	tx := &fakeSIPTransport{
		challenge: `Digest realm="ims.example", nonce="` + nonce + `", algorithm=AKAv1-MD5`,
	}
	events := make(chan eventhost.Event, 4)
	svc := NewService(Config{
		DeviceID:              "dev-1",
		IMSI:                  "001010123456789",
		SIPTransport:          tx,
		SIM:                   &fakeAKAProvider{res: swusim.AKAResult{RES: []byte{0x11, 0x22, 0x33, 0x44}}},
		Dispatch:              chanDispatcher{ch: events},
		RegisterRetryInterval: time.Hour,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
	})
	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := svc.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}()

	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Type() == eventhost.EventTypeIMSRegistered {
				if !svc.IsRegistered() {
					t.Fatal("IMSRegistered event before service registered")
				}
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for IMSRegistered, requests=%d", len(tx.requests))
		}
	}
}
