package imscore

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"regexp"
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

type errorSIPTransport struct {
	err error
}

func (t errorSIPTransport) Do(context.Context, *sip.Request) (*sip.Response, error) {
	return nil, t.err
}

type scriptedAKAProvider struct {
	results []swusim.AKAResult
	errors  []error
	calls   int
}

func (p *scriptedAKAProvider) CalculateAKA(_, _ []byte) (swusim.AKAResult, error) {
	index := p.calls
	p.calls++
	if index >= len(p.results) {
		return swusim.AKAResult{}, errors.New("unexpected AKA calculation")
	}
	var err error
	if index < len(p.errors) {
		err = p.errors[index]
	}
	return p.results[index], err
}

type scriptedRegisterTransport struct {
	requests []*sip.Request
	handle   func(int, *sip.Request) (*sip.Response, error)
	selected []string
}

func (t *scriptedRegisterTransport) Do(_ context.Context, req *sip.Request) (*sip.Response, error) {
	t.requests = append(t.requests, req)
	if t.handle == nil {
		return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
	}
	return t.handle(len(t.requests), req)
}

func (t *scriptedRegisterTransport) SelectRegistrar(_ context.Context, registrar string) error {
	t.selected = append(t.selected, registrar)
	return nil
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
	err           error
}

type fakeIPSec3GPPRekeyer struct {
	tx       SIPTransport
	policies []ipsec3gpp.Policy
	handle   *fakeIPSec3GPPRekey
	handles  []*fakeIPSec3GPPRekey
}

type fakeIPSec3GPPRekey struct {
	tx        SIPTransport
	doCalls   int
	committed bool
	aborted   bool
}

func (f *fakeIPSec3GPPRekeyer) InstallIPSec3GPP(_ context.Context, policy ipsec3gpp.Policy) (func() error, error) {
	f.policies = append(f.policies, policy)
	return func() error { return nil }, nil
}

func (f *fakeIPSec3GPPRekeyer) BeginIPSec3GPPRekey(_ context.Context, policy ipsec3gpp.Policy) (IPSec3GPPRekey, error) {
	f.policies = append(f.policies, policy)
	f.handle = &fakeIPSec3GPPRekey{tx: f.tx}
	f.handles = append(f.handles, f.handle)
	return f.handle, nil
}

func (f *fakeIPSec3GPPRekey) Do(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	f.doCalls++
	return f.tx.Do(ctx, req)
}

func (f *fakeIPSec3GPPRekey) Commit() error {
	f.committed = true
	return nil
}

func (f *fakeIPSec3GPPRekey) Abort() error {
	f.aborted = true
	return nil
}

func (f *fakeIPSec3GPPInstaller) InstallIPSec3GPP(_ context.Context, policy ipsec3gpp.Policy) (func() error, error) {
	if f.err != nil {
		return nil, f.err
	}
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

func TestBuildREGISTERUsesDefaultBinaryTemplate(t *testing.T) {
	svc := NewService(Config{
		DeviceID: "dev-1",
		IMSI:     "262022617582708",
		SIP: SIPMessageConfig{
			Domain:      "ims.mnc002.mcc262.3gppnetwork.org",
			MCC:         "262",
			MNC:         "02",
			IMEI:        "867435051081768",
			DeviceModel: "iphone15,4",
			LocalHost:   "192.0.2.10",
			LocalPort:   5060,
			RemoteAddr:  "[2a01:8f0:400:524::5]:5060",
			Transport:   "udp",
		},
	})

	req, err := svc.buildREGISTER("", 1)
	if err != nil {
		t.Fatalf("buildREGISTER: %v", err)
	}
	wire := req.String()
	for _, want := range []string{
		fmt.Sprintf(`Contact: <sip:262022617582708@192.0.2.10:%d;transport=udp>`, svc.securityClientPortS),
		`+g.3gpp.accesstype="IEEE-802.11"`,
		`+sip.instance="<urn:gsma:imei:86743505-108176-8>"`,
		`;audio`,
		`;+g.3gpp.smsip`,
		`+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel,urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.msg,urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.sms"`,
		"Require: sec-agree\r\n",
		"Proxy-Require: sec-agree\r\n",
		"Supported: protected,sec-agree\r\n",
		"Allow: " + defaultRegisterAllowHeader + "\r\n",
		"Security-Client: ipsec-3gpp; alg=hmac-md5-96; ealg=des-ede3-cbc; spi-c=",
		"ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=",
		"P-Access-Network-Info: IEEE-802.11;country=DE\r\n",
		"User-Agent: iOS/18.2.1 iPhone (iPhone15,4)\r\n",
		"Route: <sip:[2a01:8f0:400:524::5]:5060;lr;transport=udp>\r\n",
	} {
		if !strings.Contains(wire, want) {
			t.Fatalf("REGISTER missing %q:\n%s", want, wire)
		}
	}
	securityClient := req.GetHeader("Security-Client")
	if securityClient == nil {
		t.Fatal("REGISTER missing Security-Client")
	}
	mechanisms, err := ipsec3gpp.ParseSecurityMechanisms(securityClient.Value())
	if err != nil || len(mechanisms) != len(defaultRegisterSecurityMechanisms) {
		t.Fatalf("Security-Client mechanisms=%+v err=%v", mechanisms, err)
	}
	for _, mechanism := range mechanisms {
		if mechanism.SPIc == 0 || mechanism.SPIs == 0 || mechanism.SPIc == mechanism.SPIs ||
			mechanism.PortC == 0 || mechanism.PortS == 0 || mechanism.PortC == mechanism.PortS {
			t.Fatalf("incomplete Security-Client mechanism: %+v", mechanism)
		}
	}
	// IMS AKA requires the initial REGISTER to advertise the IMPI via a bootstrap
	// digest with empty response and nonce, so the S-CSCF can issue the challenge.
	// Field order mirrors the reference client (binary rodata 0x25b7bd2).
	wantBootstrap := `Digest uri="sip:ims.mnc002.mcc262.3gppnetwork.org",username="262022617582708@ims.mnc002.mcc262.3gppnetwork.org",algorithm=AKAv1-MD5,response="",realm="ims.mnc002.mcc262.3gppnetwork.org",nonce=""`
	if auth := req.GetHeader("Authorization"); auth == nil {
		t.Fatal("initial REGISTER must carry bootstrap Authorization")
	} else if auth.Value() != wantBootstrap {
		t.Fatalf("bootstrap Authorization=%q want %q", auth.Value(), wantBootstrap)
	}
	if cni := req.GetHeader("Cellular-Network-Info"); cni != nil {
		t.Fatalf("initial REGISTER must not carry Cellular-Network-Info: %s", cni.Value())
	}
	if route := req.GetHeader("Route"); route == nil || route.Value() != "<sip:[2a01:8f0:400:524::5]:5060;lr;transport=udp>" {
		t.Fatalf("Route=%v", route)
	}
	contact := req.GetHeader("Contact")
	if contact == nil {
		t.Fatal("REGISTER missing Contact")
	}
	contactValue := contact.Value()
	ordered := []string{
		`+g.3gpp.accesstype="IEEE-802.11"`,
		`+sip.instance="<urn:gsma:imei:86743505-108176-8>"`,
		`;audio`,
		`;+g.3gpp.smsip`,
		`+g.3gpp.icsi-ref="`,
	}
	last := -1
	for _, part := range ordered {
		idx := strings.Index(contactValue, part)
		if idx < 0 {
			t.Fatalf("Contact missing %q: %s", part, contactValue)
		}
		if idx <= last {
			t.Fatalf("Contact order mismatch: %s", contactValue)
		}
		last = idx
	}
}

func TestBuildREGISTERUsesUnpresetReferenceTemplate(t *testing.T) {
	svc := NewService(Config{
		IMSI: "262022617582708",
		SIP: SIPMessageConfig{
			Domain:                    "ims.mnc002.mcc262.3gppnetwork.org",
			MCC:                       "262",
			MNC:                       "02",
			IMEI:                      "867435051081768",
			DeviceModel:               "iphone15,4",
			LocalHost:                 "2a00:20:80f5:1::10",
			LocalPort:                 5060,
			RemoteAddr:                "[2a01:8f0:400:955::5]:5060",
			Transport:                 "udp",
			SupportedHeader:           "path, sec-agree",
			ContactAccessType:         "wlan1",
			ContactUserMode:           "uuid",
			ExpiresSeconds:            600000,
			RegisterRouteMode:         "omit",
			IncludePANIAuthenticated:  true,
			UsePlainDigestPlaceholder: true,
			SecurityClientSPI:         2598682164,
			SecurityClientSPIs:        4014258191,
			SecurityClientPort:        50961,
			SecurityClientPortS:       50366,
		},
	})

	req, err := svc.buildREGISTER("", 1)
	if err != nil {
		t.Fatalf("buildREGISTER: %v", err)
	}
	wire := req.String()
	for _, want := range []string{
		"CSeq: 1 REGISTER\r\n",
		"Expires: 600000\r\n",
		"Supported: path, sec-agree\r\n",
		`+g.3gpp.accesstype="wlan1"`,
		`+sip.instance="<urn:gsma:imei:86743505-108176-8>"`,
		"Security-Client: ipsec-3gpp; alg=hmac-md5-96; ealg=des-ede3-cbc; spi-c=2598682164; spi-s=4014258191; port-c=50961; port-s=50366",
		"ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=2598682164; spi-s=4014258191; port-c=50961; port-s=50366",
	} {
		if !strings.Contains(wire, want) {
			t.Fatalf("REGISTER missing %q:\n%s", want, wire)
		}
	}
	contact := registerHeaderValueForLog(req, "Contact")
	if !regexp.MustCompile(`^<sip:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}@\[2a00:20:80f5:1::10\]:50366;transport=udp>`).MatchString(contact) {
		t.Fatalf("Contact does not use the official UUID/port shape: %s", contact)
	}
	auth := registerHeaderValueForLog(req, "Authorization")
	wantAuth := `Digest uri="sip:ims.mnc002.mcc262.3gppnetwork.org",username="262022617582708@ims.mnc002.mcc262.3gppnetwork.org",response="",realm="ims.mnc002.mcc262.3gppnetwork.org",nonce=""`
	if auth != wantAuth {
		t.Fatalf("Authorization=%q want %q", auth, wantAuth)
	}
	for _, forbidden := range []string{"Route:", "P-Access-Network-Info:", "algorithm=AKAv1-MD5", "prot=esp", "mod=trans"} {
		if strings.Contains(wire, forbidden) {
			t.Fatalf("initial REGISTER unexpectedly contains %q:\n%s", forbidden, wire)
		}
	}

	authReq, err := svc.buildREGISTER(`Digest username="subscriber"`, 2)
	if err != nil {
		t.Fatalf("buildREGISTER(auth): %v", err)
	}
	if got := registerHeaderValueForLog(authReq, "P-Access-Network-Info"); got != "IEEE-802.11;country=DE" {
		t.Fatalf("authenticated P-Access-Network-Info=%q", got)
	}
}

func TestBuildREGISTERHonorsSecAgreeOff(t *testing.T) {
	svc := NewService(Config{
		DeviceID: "dev-1",
		IMSI:     "001010123456789",
		SIP: SIPMessageConfig{
			Domain:       "ims.example",
			SecAgreeMode: "off",
			LocalHost:    "192.0.2.10",
		},
	})

	req, err := svc.buildREGISTER("", 1)
	if err != nil {
		t.Fatalf("buildREGISTER: %v", err)
	}
	wire := req.String()
	for _, forbidden := range []string{
		"Require: sec-agree\r\n",
		"Proxy-Require: sec-agree\r\n",
		"Security-Client:",
		"Supported: protected,sec-agree\r\n",
	} {
		if strings.Contains(wire, forbidden) {
			t.Fatalf("REGISTER unexpectedly contains %q:\n%s", forbidden, wire)
		}
	}
	if !strings.Contains(wire, "Supported: path\r\n") {
		t.Fatalf("REGISTER missing Supported path:\n%s", wire)
	}
}

func TestServiceRegisterAddsSecurityClientAndVerify(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	securityServer := "ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=11; spi-s=22; port-c=5070; port-s=5080"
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
			Domain:              "ims.example",
			LocalHost:           "192.0.2.10",
			LocalPort:           53520,
			RemoteAddr:          "198.51.100.20:5060",
			SecAgreeMode:        "required",
			SecurityClientSPI:   7,
			SecurityClientSPIs:  8,
			SecurityClientPort:  5062,
			SecurityClientPortS: 5064,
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
	wantClient := "ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7; spi-s=8; port-c=5062; port-s=5064"
	if securityClient.Value() != wantClient {
		t.Fatalf("Security-Client=%q want %q", securityClient.Value(), wantClient)
	}
	securityVerify := tx.requests[1].GetHeader("Security-Verify")
	if securityVerify == nil || securityVerify.Value() != securityServer {
		t.Fatalf("Security-Verify=%v want %q", securityVerify, securityServer)
	}
	if !strings.EqualFold(tx.requests[1].Transport(), "tcp") {
		t.Fatalf("authenticated REGISTER transport=%q", tx.requests[1].Transport())
	}
	if via := tx.requests[1].Via(); via == nil || !strings.EqualFold(via.Transport, "tcp") || via.Port != 53520 {
		t.Fatalf("authenticated REGISTER Via=%v", via)
	} else if value, ok := via.Params.Get("keep"); !ok || value != "" {
		t.Fatalf("authenticated REGISTER Via keep=%q present=%t", value, ok)
	}
	if via := tx.requests[0].Via(); via != nil && via.Params.Has("keep") {
		t.Fatalf("UDP bootstrap REGISTER unexpectedly advertises Via keep: %v", via)
	}
	if wire := tx.requests[1].String(); !strings.Contains(wire, "192.0.2.10:5064;transport=tcp") {
		t.Fatalf("authenticated REGISTER Contact did not switch to protected server port:\n%s", wire)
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
	if policy.FlowC.InboundSPI != 7 || policy.FlowC.OutboundSPI != 22 || policy.FlowC.LocalPort != 5062 || policy.FlowC.RemotePort != 5080 {
		t.Fatalf("flow-c = %+v", policy.FlowC)
	}
	if policy.FlowS.InboundSPI != 8 || policy.FlowS.OutboundSPI != 11 || policy.FlowS.LocalPort != 5064 || policy.FlowS.RemotePort != 5070 {
		t.Fatalf("flow-s = %+v", policy.FlowS)
	}
	authKey, encKey, err := ipsec3gpp.DeriveSecureChannelKeys(policy.FlowC.CK, policy.FlowC.IK, policy.FlowC.AuthAlg, policy.FlowC.EncAlg)
	if err != nil {
		t.Fatalf("DeriveSecureChannelKeys: %v", err)
	}
	if len(authKey) != 20 || !bytes.Equal(authKey[:16], bytes.Repeat([]byte{0xb2}, 16)) {
		t.Fatalf("auth key = % x", authKey)
	}
	if !bytes.Equal(encKey, bytes.Repeat([]byte{0xa1}, 16)) {
		t.Fatalf("enc key = % x", encKey)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !installer.cleanupCalled {
		t.Fatal("IPSec3GPP cleanup was not called")
	}
}

func TestServiceRegisterAcceptsO2SecurityServerWithoutEAlg(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	securityServer := "ipsec-3gpp;q=0.088;alg=hmac-md5-96;mod=trans;spi-c=216257132;spi-s=205126791;port-c=6056;port-s=6060"
	installer := &fakeIPSec3GPPInstaller{}
	tx := &fakeSIPTransport{
		challenge:         `Digest algorithm=AKAv1-MD5,realm="epc.mnc007.mcc262.3gppnetwork.org",nonce="` + nonce + `"`,
		securityServer:    securityServer,
		securityInstalled: installer.installed,
	}
	svc := NewService(Config{
		DeviceID:           "wwan0",
		IMSI:               "262036015762730",
		SIPTransport:       tx,
		IPSec3GPPInstaller: installer,
		SIM: &fakeAKAProvider{res: swusim.AKAResult{
			RES: []byte{0x11, 0x22, 0x33, 0x44},
			CK:  bytes.Repeat([]byte{0xa1}, 16),
			IK:  bytes.Repeat([]byte{0xb2}, 16),
		}},
		SIP: SIPMessageConfig{
			Domain:                   "ims.mnc003.mcc262.3gppnetwork.org",
			MCC:                      "262",
			PrivateIdentity:          "262036015762730@ims.mnc003.mcc262.3gppnetwork.org",
			LocalHost:                "2001:db8::10",
			LocalPort:                50667,
			RemoteAddr:               "[2001:db8::20]:5060",
			SecAgreeMode:             "required",
			IncludePANIAuthenticated: true,
			SecurityClientSPI:        4016352514,
			SecurityClientSPIs:       3228772543,
			SecurityClientPort:       61664,
			SecurityClientPortS:      56991,
		},
	})

	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(tx.requests) != 2 {
		t.Fatalf("requests=%d", len(tx.requests))
	}
	initialCallID := tx.requests[0].CallID()
	authCallID := tx.requests[1].CallID()
	if initialCallID == nil || authCallID == nil || initialCallID.Value() != authCallID.Value() {
		t.Fatalf("REGISTER Call-ID changed across challenge: initial=%v auth=%v", initialCallID, authCallID)
	}
	initialFrom := tx.requests[0].From()
	authFrom := tx.requests[1].From()
	if initialFrom == nil || authFrom == nil {
		t.Fatalf("REGISTER From missing across challenge: initial=%v auth=%v", initialFrom, authFrom)
	}
	initialTag, initialTagOK := initialFrom.Params.Get("tag")
	authTag, authTagOK := authFrom.Params.Get("tag")
	if !initialTagOK || !authTagOK || initialTag != authTag {
		t.Fatalf("REGISTER From tag changed across challenge: initial=%q auth=%q", initialTag, authTag)
	}
	if initialCSeq := tx.requests[0].CSeq(); initialCSeq == nil || initialCSeq.SeqNo != 1 {
		t.Fatalf("initial REGISTER CSeq=%v", initialCSeq)
	}
	if authCSeq := tx.requests[1].CSeq(); authCSeq == nil || authCSeq.SeqNo != 2 {
		t.Fatalf("authenticated REGISTER CSeq=%v", authCSeq)
	}
	if initial := tx.requests[0].GetHeader("Security-Client"); initial == nil || !strings.Contains(initial.Value(), "alg=hmac-md5-96; ealg=null") {
		t.Fatalf("initial Security-Client=%v", initial)
	}
	verify := tx.requests[1].GetHeader("Security-Verify")
	if verify == nil || verify.Value() != securityServer {
		t.Fatalf("Security-Verify=%v want raw %q", verify, securityServer)
	}
	auth := tx.requests[1].GetHeader("Authorization")
	if auth == nil || ParseDigestChallenge(auth.Value())["realm"] != "epc.mnc007.mcc262.3gppnetwork.org" {
		t.Fatalf("Authorization=%v", auth)
	}
	authenticatedAuthorization := auth.Value()
	if len(installer.policies) != 1 {
		t.Fatalf("installed policies=%d", len(installer.policies))
	}
	policy := installer.policies[0]
	if policy.FlowC.AuthAlg != "hmac-md5-96" || policy.FlowC.EncAlg != "null" {
		t.Fatalf("flow-c algorithms = %+v", policy.FlowC)
	}
	if policy.FlowC.LocalPort != 61664 || policy.FlowC.RemotePort != 6060 || policy.FlowS.LocalPort != 56991 || policy.FlowS.RemotePort != 6056 {
		t.Fatalf("policy ports flow-c=%+v flow-s=%+v", policy.FlowC, policy.FlowS)
	}
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("refresh Register: %v", err)
	}
	if len(tx.requests) != 3 {
		t.Fatalf("requests after refresh=%d", len(tx.requests))
	}
	refresh := tx.requests[2]
	if refreshCallID := refresh.CallID(); refreshCallID == nil || refreshCallID.Value() != initialCallID.Value() {
		t.Fatalf("refresh REGISTER Call-ID=%v want %q", refreshCallID, initialCallID.Value())
	}
	refreshFrom := refresh.From()
	if refreshFrom == nil {
		t.Fatal("refresh REGISTER From missing")
	}
	if refreshTag, ok := refreshFrom.Params.Get("tag"); !ok || refreshTag != initialTag {
		t.Fatalf("refresh REGISTER From tag=%q present=%t want %q", refreshTag, ok, initialTag)
	}
	if refreshCSeq := refresh.CSeq(); refreshCSeq == nil || refreshCSeq.SeqNo != 3 {
		t.Fatalf("refresh REGISTER CSeq=%v", refreshCSeq)
	}
	if auth := refresh.GetHeader("Authorization"); auth == nil || auth.Value() != authenticatedAuthorization {
		t.Fatalf("refresh REGISTER Authorization=%v want last successful AKA authorization", auth)
	}
	if pani := refresh.GetHeader("P-Access-Network-Info"); pani == nil || pani.Value() != "IEEE-802.11;country=DE" {
		t.Fatalf("refresh REGISTER PANI=%v", pani)
	}
	refreshSecurity := refresh.GetHeader("Security-Client")
	if refreshSecurity == nil {
		t.Fatal("refresh REGISTER missing Security-Client")
	}
	refreshOffers, err := ipsec3gpp.ParseSecurityMechanisms(refreshSecurity.Value())
	if err != nil || len(refreshOffers) == 0 {
		t.Fatalf("refresh Security-Client=%v err=%v", refreshOffers, err)
	}
	if refreshOffers[0].PortS != policy.LocalPortS || refreshOffers[0].PortC == policy.LocalPortC || refreshOffers[0].SPIc == policy.FlowC.InboundSPI || refreshOffers[0].SPIs == policy.FlowS.InboundSPI {
		t.Fatalf("refresh Security-Client did not keep port-s and rotate port-c/SPIs: %+v old=%+v", refreshOffers[0], policy)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := svc.GetSecurityVerify(); got != "" {
		t.Fatalf("Security-Verify retained after close: %q", got)
	}
}

func TestServiceRefreshHandlesFreshAKAChallengeWithoutBootstrapDigest(t *testing.T) {
	initialNonce := lifecycleAKANonce(0x10)
	refreshNonce := lifecycleAKANonce(0x40)
	tx := &scriptedRegisterTransport{}
	tx.handle = func(index int, req *sip.Request) (*sip.Response, error) {
		switch index {
		case 1:
			return lifecycleREGISTERChallenge(req, initialNonce), nil
		case 2:
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		case 3:
			auth := req.GetHeader("Authorization")
			if auth == nil || ParseDigestChallenge(auth.Value())["nonce"] != initialNonce {
				return sip.NewResponseFromRequest(req, sip.StatusServiceUnavailable, "cached digest missing", nil), nil
			}
			res := sip.NewResponseFromRequest(req, sip.StatusUnauthorized, "Unauthorized", nil)
			res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="ims.example", nonce="`+refreshNonce+`", algorithm=AKAv1-MD5`))
			return res, nil
		case 4:
			auth := req.GetHeader("Authorization")
			fields := map[string]string{}
			if auth != nil {
				fields = ParseDigestChallenge(auth.Value())
			}
			if fields["nonce"] != refreshNonce || fields["response"] == "" {
				return nil, errors.New("refresh challenge response is missing")
			}
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		default:
			return nil, errors.New("unexpected REGISTER transaction")
		}
	}
	svc := NewService(Config{
		IMSI:         "001010123456789",
		SIPTransport: tx,
		SIM:          &fakeAKAProvider{res: swusim.AKAResult{RES: []byte{0x11, 0x22, 0x33, 0x44}}},
		SIP: SIPMessageConfig{
			Domain: "ims.example", MCC: "262", LocalHost: "192.0.2.10", Transport: "tcp",
			SecAgreeMode: "off", IncludePANIAuthenticated: true,
		},
	})
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("initial Register: %v", err)
	}
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("refresh Register: %v", err)
	}
	if len(tx.requests) != 4 {
		t.Fatalf("REGISTER requests=%d want 4", len(tx.requests))
	}
	refresh := tx.requests[2]
	initialAuth := tx.requests[1].GetHeader("Authorization")
	refreshAuth := refresh.GetHeader("Authorization")
	if initialAuth == nil || refreshAuth == nil || refreshAuth.Value() != initialAuth.Value() {
		t.Fatalf("refresh first leg did not reuse last successful AKA authorization:\n%s", refresh.String())
	}
	if pani := refresh.GetHeader("P-Access-Network-Info"); pani == nil {
		t.Fatalf("refresh first leg is missing PANI:\n%s", refresh.String())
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

func TestServiceRefreshStagesAndCommitsAuthenticatedIPSecRekey(t *testing.T) {
	oldSecurity := "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=11;spi-s=22;port-c=5070;port-s=5080"
	newSecurity := "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=33;spi-s=44;port-c=5071;port-s=5080"
	tx := &scriptedRegisterTransport{}
	tx.handle = func(index int, req *sip.Request) (*sip.Response, error) {
		switch index {
		case 1:
			res := lifecycleREGISTERChallenge(req, lifecycleAKANonce(0x20))
			res.AppendHeader(sip.NewHeader("Security-Server", newSecurity))
			return res, nil
		case 2:
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		default:
			return nil, errors.New("unexpected REGISTER transaction")
		}
	}
	rekeyer := &fakeIPSec3GPPRekeyer{tx: tx}
	svc := NewService(Config{
		IMSI: "001010123456789", SIPTransport: tx, IPSec3GPPInstaller: rekeyer,
		SIM: &fakeAKAProvider{res: swusim.AKAResult{
			RES: []byte{0x11, 0x22, 0x33, 0x44},
			CK:  bytes.Repeat([]byte{0xa1}, 16),
			IK:  bytes.Repeat([]byte{0xb2}, 16),
		}},
		SIP: SIPMessageConfig{
			Domain: "ims.example", LocalHost: "192.0.2.10", RemoteAddr: "192.0.2.20:5060", Transport: "tcp",
			SecurityClientMechanisms: []SecurityMechanism{{Alg: "hmac-sha-1-96", EAlg: "null"}},
		},
	})
	setRegistrationStateForTest(svc, true, true, false)
	svc.storeRegisterAuthorization(`Digest username="001010123456789@ims.example",realm="ims.example",nonce="old",uri="sip:ims.example",response="old-response",algorithm=AKAv1-MD5`, false)
	svc.securityInstallMu.Lock()
	svc.ipsec3gppInstalled = true
	svc.securityVerifyHeader = oldSecurity
	svc.protectedRoute = protectedSIPRoute{RemoteIP: "192.0.2.20", LocalPortC: 5062, LocalPortS: 5064, RemotePortS: 5080}
	svc.securityInstallMu.Unlock()
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(tx.requests) != 2 {
		t.Fatalf("REGISTER requests=%d want 2", len(tx.requests))
	}
	firstAuthorization := tx.requests[0].GetHeader("Authorization")
	if firstAuthorization == nil || ParseDigestChallenge(firstAuthorization.Value())["nonce"] != "old" {
		t.Fatalf("refresh did not carry cached AKA authorization: %v", firstAuthorization)
	}
	firstSecurity := tx.requests[0].GetHeader("Security-Client")
	secondSecurity := tx.requests[1].GetHeader("Security-Client")
	if firstSecurity == nil || secondSecurity == nil || firstSecurity.Value() != secondSecurity.Value() {
		t.Fatalf("rekey Security-Client changed across challenge: first=%v second=%v", firstSecurity, secondSecurity)
	}
	if verify := tx.requests[1].GetHeader("Security-Verify"); verify == nil || verify.Value() != newSecurity {
		t.Fatalf("authenticated re-registration Security-Verify=%v want %q", verify, newSecurity)
	}
	if rekeyer.handle == nil || !rekeyer.handle.committed || rekeyer.handle.aborted {
		t.Fatalf("rekey handle=%+v", rekeyer.handle)
	}
	if len(rekeyer.policies) != 1 {
		t.Fatalf("rekey policies=%d", len(rekeyer.policies))
	}
	policy := rekeyer.policies[0]
	if policy.LocalPortS != 5064 || policy.LocalPortC == 5062 || policy.RemotePortS != 5080 || policy.RemotePortC != 5071 {
		t.Fatalf("rekey policy=%+v", policy)
	}
	if got := svc.GetSecurityVerify(); got != newSecurity {
		t.Fatalf("Security-Verify=%q want %q", got, newSecurity)
	}
	active, ok := svc.protectedSIPRoute()
	if !ok || active.LocalPortC != policy.LocalPortC || active.LocalPortS != 5064 {
		t.Fatalf("active protected route=%+v installed=%t", active, ok)
	}
}

func TestServiceRefreshAbortsIncompleteRekeyBeforeAUTS(t *testing.T) {
	oldSecurity := "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=11;spi-s=22;port-c=5070;port-s=5080"
	firstSecurity := "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=33;spi-s=44;port-c=5071;port-s=5080"
	finalSecurity := "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=55;spi-s=66;port-c=5072;port-s=5080"
	nonces := []string{lifecycleAKANonce(0x10), lifecycleAKANonce(0x30), lifecycleAKANonce(0x50)}
	tx := &scriptedRegisterTransport{}
	tx.handle = func(index int, req *sip.Request) (*sip.Response, error) {
		challenge := func(nonce, security string) *sip.Response {
			res := lifecycleREGISTERChallenge(req, nonce)
			res.AppendHeader(sip.NewHeader("Security-Server", security))
			return res
		}
		switch index {
		case 1:
			return challenge(nonces[0], firstSecurity), nil
		case 2:
			auth := req.GetHeader("Authorization")
			if auth == nil || ParseDigestChallenge(auth.Value())["response"] == "" {
				return nil, errors.New("first rekey AKA response is missing")
			}
			return challenge(nonces[1], firstSecurity), nil
		case 3:
			auth := req.GetHeader("Authorization")
			if auth == nil || ParseDigestChallenge(auth.Value())["auts"] == "" {
				return nil, errors.New("AUTS response is missing")
			}
			return challenge(nonces[2], finalSecurity), nil
		case 4:
			auth := req.GetHeader("Authorization")
			if auth == nil || ParseDigestChallenge(auth.Value())["response"] == "" {
				return nil, errors.New("final rekey AKA response is missing")
			}
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		default:
			return nil, errors.New("unexpected REGISTER transaction")
		}
	}
	sim := &scriptedAKAProvider{
		results: []swusim.AKAResult{
			{RES: []byte{0x11, 0x22, 0x33, 0x44}, CK: bytes.Repeat([]byte{0xa1}, 16), IK: bytes.Repeat([]byte{0xb1}, 16)},
			{AUTS: bytes.Repeat([]byte{0xa5}, 14)},
			{RES: []byte{0x55, 0x66, 0x77, 0x88}, CK: bytes.Repeat([]byte{0xa2}, 16), IK: bytes.Repeat([]byte{0xb2}, 16)},
		},
		errors: []error{nil, swusim.ErrSyncFailure, nil},
	}
	rekeyer := &fakeIPSec3GPPRekeyer{tx: tx}
	svc := NewService(Config{
		IMSI: "001010123456789", SIPTransport: tx, IPSec3GPPInstaller: rekeyer, SIM: sim,
		SIP: SIPMessageConfig{
			Domain: "ims.example", LocalHost: "192.0.2.10", RemoteAddr: "192.0.2.20:5060", Transport: "tcp",
			SecurityClientMechanisms: []SecurityMechanism{{Alg: "hmac-sha-1-96", EAlg: "null"}},
		},
	})
	setRegistrationStateForTest(svc, true, true, false)
	svc.storeRegisterAuthorization(`Digest username="001010123456789@ims.example",realm="ims.example",nonce="old",uri="sip:ims.example",response="old-response",algorithm=AKAv1-MD5`, false)
	svc.securityInstallMu.Lock()
	svc.ipsec3gppInstalled = true
	svc.securityVerifyHeader = oldSecurity
	svc.protectedRoute = protectedSIPRoute{RemoteIP: "192.0.2.20", LocalPortC: 5062, LocalPortS: 5064, RemotePortS: 5080}
	svc.activeSecurityClient = securityClientProposal{SPIc: 77, SPIs: 88, PortC: 5062, PortS: 5064}
	svc.securityInstallMu.Unlock()

	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(tx.requests) != 4 || sim.calls != 3 {
		t.Fatalf("REGISTER requests=%d AKA calls=%d", len(tx.requests), sim.calls)
	}
	if len(rekeyer.handles) != 2 {
		t.Fatalf("rekey generations=%d want 2", len(rekeyer.handles))
	}
	first, final := rekeyer.handles[0], rekeyer.handles[1]
	if first.doCalls != 1 || !first.aborted || first.committed {
		t.Fatalf("incomplete rekey=%+v", first)
	}
	if final.doCalls != 1 || final.aborted || !final.committed {
		t.Fatalf("final rekey=%+v", final)
	}
	if got := svc.GetSecurityVerify(); got != finalSecurity {
		t.Fatalf("Security-Verify=%q want %q", got, finalSecurity)
	}
}

func TestRegisterFailurePreservesRetryHintsAndExpiryState(t *testing.T) {
	now := time.Date(2026, 7, 11, 7, 12, 54, 0, time.UTC)
	svc := NewService(Config{
		Now: func() time.Time { return now },
		SIP: SIPMessageConfig{Domain: "ims.example", LocalHost: "192.0.2.10", SecAgreeMode: "off"},
	})
	res := sip.NewResponse(sip.StatusServiceUnavailable, "Service Unavailable")
	res.AppendHeader(sip.NewHeader("Retry-After", "89 (registrar busy);duration=30"))
	err := newRegisterResponseError(registerRefresh, res, "")
	if err.RetryAfter != 89*time.Second || err.MinExpires != 0 {
		t.Fatalf("retry hints=%+v", err)
	}
	setRegistrationStateForTest(svc, true, true, true)
	svc.updateRegistrationState(func(state *registrationState) {
		state.ExpiresAt = now.Add(12 * time.Minute)
	})
	svc.deferRegisterRetry(err, 30*time.Second)
	if wait := svc.nextLifecycleWait(30 * time.Second); wait != 30*time.Second {
		t.Fatalf("lifecycle wait=%v; stale refresh deadline caused a busy loop", wait)
	}
	if svc.registrationDue(now.Add(88 * time.Second)) {
		t.Fatal("REGISTER retried before Retry-After elapsed")
	}
	if !svc.registrationDue(now.Add(89 * time.Second)) {
		t.Fatal("REGISTER not due when Retry-After elapsed")
	}
	if !svc.IsRegistered() {
		t.Fatal("valid existing registration was cleared by refresh failure")
	}
	now = now.Add(12 * time.Minute)
	if svc.IsRegistered() {
		t.Fatal("expired registration retained IMS readiness")
	}
	state := svc.registrationStateSnapshot()
	if state.ContactRegistered || state.SMSReady {
		t.Fatal("expired registration retained IMS/SMS readiness")
	}
}

func TestFailedRefreshKeepsExistingNegotiatedKeepalive(t *testing.T) {
	tx := &scriptedRegisterTransport{}
	tx.handle = func(_ int, req *sip.Request) (*sip.Response, error) {
		res := sip.NewResponseFromRequest(req, sip.StatusServiceUnavailable, "Service Unavailable", nil)
		res.AppendHeader(sip.NewHeader("Retry-After", "89"))
		return res, nil
	}
	svc := NewService(Config{
		SIPTransport: tx,
		SIP:          SIPMessageConfig{Domain: "ims.example", LocalHost: "192.0.2.10", Transport: "tcp", SecAgreeMode: "off"},
	})
	setRegistrationStateForTest(svc, true, true, false)
	want := sipKeepalivePolicy{minInterval: 48 * time.Second, maxInterval: 60 * time.Second}
	svc.setSIPKeepalivePolicy(want)
	if err := svc.Register(context.Background()); err == nil {
		t.Fatal("refresh unexpectedly succeeded")
	}
	if got := svc.currentSIPKeepalivePolicy(); got != want {
		t.Fatalf("keepalive after failed refresh=%+v want %+v", got, want)
	}
}

func TestRegisterIntervalTooBriefUpdatesRequestedExpiry(t *testing.T) {
	now := time.Date(2026, 7, 11, 7, 12, 54, 0, time.UTC)
	svc := NewService(Config{
		Now: func() time.Time { return now },
		SIP: SIPMessageConfig{Domain: "ims.example", LocalHost: "192.0.2.10", ExpiresSeconds: 60, SecAgreeMode: "off"},
	})
	res := sip.NewResponse(statusIntervalTooBrief, "Interval Too Brief")
	res.AppendHeader(sip.NewHeader("Min-Expires", "600"))
	err := newRegisterResponseError(registerInitial, res, "")
	svc.deferRegisterRetry(err, 30*time.Second)
	if got := svc.requestedRegisterExpires(); got != 600 {
		t.Fatalf("requested expires=%d want 600", got)
	}
	if !svc.registrationDue(now.Add(time.Millisecond)) {
		t.Fatal("423 retry was not scheduled immediately with Min-Expires")
	}
}

func TestCarrierTemporaryRegisterPolicyControlsFallbackDelay(t *testing.T) {
	svc := NewService(Config{
		SIP: SIPMessageConfig{
			Domain: "ims.example", LocalHost: "192.0.2.10", SecAgreeMode: "off",
			RegisterPolicy: RegisterPolicy{ID: "carrier", TemporaryStatusCodes: []int{503}, TemporaryRetrySeconds: 17},
		},
	})
	err := newRegisterResponseError(registerInitial, sip.NewResponse(sip.StatusServiceUnavailable, "Service Unavailable"), "")
	if delay := svc.registerRetryDelay(err, 30*time.Second); delay != 17*time.Second {
		t.Fatalf("carrier retry delay=%v want 17s", delay)
	}
	svc.registerPolicy.TemporaryRetrySeconds = 0
	if delay := svc.registerRetryDelay(err, 30*time.Second); delay != time.Second {
		t.Fatalf("zero carrier retry delay=%v want normalized 1s", delay)
	}
}

func TestRegisterFailureAdvancesAvailableRegistrar(t *testing.T) {
	now := time.Date(2026, 7, 11, 7, 12, 54, 0, time.UTC)
	tx := &scriptedRegisterTransport{}
	dispatch := &fakeDispatcher{}
	svc := NewService(Config{
		SIPTransport: tx,
		Dispatch:     dispatch,
		Now:          func() time.Time { return now },
		SIP: SIPMessageConfig{
			Domain: "ims.example", LocalHost: "2001:db8::10", RemoteAddr: "[2001:db8::20]:5060",
			RegistrarCandidates: []string{"[2001:db8::20]:5060", "[2001:db8::30]:5060"},
			Transport:           "udp", SecAgreeMode: "off",
		},
	})
	setRegistrationStateForTest(svc, true, true, false)
	res := sip.NewResponse(sip.StatusServiceUnavailable, "Service Unavailable")
	res.AppendHeader(sip.NewHeader("Retry-After", "89"))
	switched, err := svc.advanceRegistrarForNextRetry(context.Background(), newRegisterResponseError(registerRefresh, res, ""))
	if err != nil || !switched {
		t.Fatalf("advanceRegistrarForNextRetry switched=%t err=%v", switched, err)
	}
	if len(tx.selected) != 1 || tx.selected[0] != "[2001:db8::30]:5060" || svc.currentRegistrar() != tx.selected[0] {
		t.Fatalf("selected=%v remote=%q", tx.selected, svc.currentRegistrar())
	}
	if svc.IsRegistered() || svc.registrationStateSnapshot().ContactRegistered {
		t.Fatal("registrar switch retained old registration")
	}
	if route := svc.registerRouteHeaderValue(); !strings.Contains(route, "[2001:db8::30]:5060") {
		t.Fatalf("register route=%q", route)
	}
	svc.registrarMu.RLock()
	unavailableUntil := svc.registrarUnavailableUntil[strings.ToLower("[2001:db8::20]:5060")]
	svc.registrarMu.RUnlock()
	if !unavailableUntil.Equal(now.Add(89 * time.Second)) {
		t.Fatalf("unavailable until=%v", unavailableUntil)
	}
	events := dispatch.snapshot()
	if len(events) != 1 || events[0].Type() != eventhost.EventTypeIMSRecoveryNeeded {
		t.Fatalf("events=%+v", events)
	}
}

func TestServiceRegisterDoesNotRetainSecurityVerifyAfterInstallFailure(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	securityServer := "ipsec-3gpp;alg=hmac-md5-96;spi-c=11;spi-s=22;port-c=5070;port-s=5080"
	installErr := errors.New("install failed")
	installer := &fakeIPSec3GPPInstaller{err: installErr}
	tx := &fakeSIPTransport{
		challenge:      `Digest realm="ims.example", nonce="` + nonce + `", algorithm=AKAv1-MD5`,
		securityServer: securityServer,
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
			Domain:              "ims.example",
			LocalHost:           "192.0.2.10",
			LocalPort:           53520,
			RemoteAddr:          "198.51.100.20:5060",
			SecAgreeMode:        "required",
			SecurityClientSPI:   7,
			SecurityClientSPIs:  8,
			SecurityClientPort:  5062,
			SecurityClientPortS: 5064,
		},
	})

	if err := svc.Register(context.Background()); !errors.Is(err, installErr) {
		t.Fatalf("Register error=%v want %v", err, installErr)
	}
	if got := svc.GetSecurityVerify(); got != "" {
		t.Fatalf("Security-Verify retained after failed install: %q", got)
	}
	installer.err = nil
	tx.requests = nil
	tx.securityInstalled = installer.installed
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("retry Register: %v", err)
	}
	if len(tx.requests) != 2 {
		t.Fatalf("retry requests=%d", len(tx.requests))
	}
	if verify := tx.requests[0].GetHeader("Security-Verify"); verify != nil {
		t.Fatalf("retry bootstrap REGISTER retained Security-Verify: %v", verify)
	}
	if verify := tx.requests[1].GetHeader("Security-Verify"); verify == nil || verify.Value() != securityServer {
		t.Fatalf("retry authenticated Security-Verify=%v want %q", verify, securityServer)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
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
			Domain:       "ims.example",
			LocalHost:    "192.0.2.10",
			SecAgreeMode: "off",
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

func TestServiceStartReportsBackgroundRegisterError(t *testing.T) {
	wantErr := errors.New("register failed")
	errs := make(chan error, 1)
	svc := NewService(Config{
		DeviceID:              "dev-1",
		IMSI:                  "001010123456789",
		SIPTransport:          errorSIPTransport{err: wantErr},
		RegisterRetryInterval: time.Hour,
		RegisterErrorHandler: func(err error) {
			errs <- err
		},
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

	select {
	case got := <-errs:
		if !errors.Is(got, wantErr) {
			t.Fatalf("register error = %v, want %v", got, wantErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for register error handler")
	}
}
