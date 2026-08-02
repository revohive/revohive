package imscore

import (
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	swusim "github.com/iniwex5/vowifi-go/engine/sim"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
)

func TestBuildRegistrationSUBSCRIBEMatchesOfficialProtectedFlow(t *testing.T) {
	svc := NewService(Config{
		DeviceID: "dev-1",
		IMSI:     "262022617582708",
		SIP: SIPMessageConfig{
			Domain:                   "ims.mnc002.mcc262.3gppnetwork.org",
			PublicIdentity:           "sip:262022617582708@ims.mnc002.mcc262.3gppnetwork.org",
			IMEI:                     "350225640067665",
			LocalHost:                "2a00:20:80f5:d089:fc12:dbc2:b846:f9c8",
			LocalPort:                53520,
			Transport:                "udp",
			UserAgent:                "iOS/18.2.1 iPhone (iPhone15,4)",
			PAccessNetworkInfo:       `IEEE-802.11; i-wlan-node-id="165b7377898e";country=DE`,
			ExpiresSeconds:           600000,
			SecAgreeMode:             "required",
			SecurityClientMechanisms: []SecurityMechanism{{Alg: "hmac-sha-1-96", EAlg: "aes-cbc"}},
		},
	})
	svc.contactUser = "6ea08ee0-c686-4153-aaba-6762f927f652"
	svc.securityVerifyHeader = "ipsec-3gpp; q=0.1; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=18878377; spi-s=18878376; port-c=32909; port-s=6000"
	svc.updateRegistrationState(func(state *registrationState) {
		state.AssociatedPublicAOR = "sip:+4915229245451@ims.mnc002.mcc262.3gppnetwork.org"
	})
	svc.ipsec3gppInstalled = true
	svc.protectedRoute = protectedSIPRoute{
		RemoteIP: "2a01:8f0:400:955::5", LocalPortC: 50961, LocalPortS: 50366, RemotePortS: 6000,
	}

	req, err := svc.buildRegistrationSUBSCRIBE(5)
	if err != nil {
		t.Fatalf("buildRegistrationSUBSCRIBE: %v", err)
	}
	wire := req.String()
	for _, want := range []string{
		"SUBSCRIBE sip:+4915229245451@ims.mnc002.mcc262.3gppnetwork.org SIP/2.0\r\n",
		"Via: SIP/2.0/TCP [2a00:20:80f5:d089:fc12:dbc2:b846:f9c8]:50961",
		"From: <sip:+4915229245451@ims.mnc002.mcc262.3gppnetwork.org>",
		"To: <sip:+4915229245451@ims.mnc002.mcc262.3gppnetwork.org>",
		"CSeq: 5 SUBSCRIBE\r\n",
		"Contact: <sip:6ea08ee0-c686-4153-aaba-6762f927f652@[2a00:20:80f5:d089:fc12:dbc2:b846:f9c8]:50366>;+sip.instance=\"<urn:gsma:imei:35022564-006766-5>\"",
		"Route: <sip:[2a01:8f0:400:955::5]:6000;lr>\r\n",
		"Require: sec-agree\r\n",
		"Proxy-Require: sec-agree\r\n",
		`P-Access-Network-Info: IEEE-802.11; i-wlan-node-id="165b7377898e";country=DE` + "\r\n",
		"P-Preferred-Identity: <sip:+4915229245451@ims.mnc002.mcc262.3gppnetwork.org>\r\n",
		"Security-Verify: " + svc.securityVerifyHeader + "\r\n",
		"User-Agent: iOS/18.2.1 iPhone (iPhone15,4)\r\n",
		"Expires: 600000\r\n",
		"Event: reg\r\n",
		"Accept: application/reginfo+xml\r\n",
	} {
		if !strings.Contains(wire, want) {
			t.Fatalf("SUBSCRIBE missing %q:\n%s", want, wire)
		}
	}
	if strings.Contains(wire, ":50366;transport=") {
		t.Fatalf("SUBSCRIBE Contact must not include transport URI param:\n%s", wire)
	}
}

func TestSubscribeRegistrationUsesGrantedExpiryAndTransactionTimeout(t *testing.T) {
	tx := &subscriptionResponseTransport{expires: 2695}
	svc := NewService(Config{
		IMSI:         "001010123456789",
		SIPTransport: tx,
		SIP: SIPMessageConfig{
			Domain:         "ims.example",
			PublicIdentity: "sip:+15551234567@ims.example",
			LocalHost:      "192.0.2.10",
			LocalPort:      5060,
			Transport:      "tcp",
			SecAgreeMode:   "off",
			ExpiresSeconds: 600000,
		},
	})
	setRegistrationStateForTest(svc, true, true, false)

	if err := svc.SubscribeRegistration(context.Background()); err != nil {
		t.Fatalf("SubscribeRegistration: %v", err)
	}
	if tx.request == nil || tx.request.Method != sip.SUBSCRIBE {
		t.Fatalf("request=%v", tx.request)
	}
	if !tx.hasDeadline {
		t.Fatal("SUBSCRIBE transaction context has no deadline")
	}
	remaining := time.Until(tx.deadline)
	if remaining < 4*time.Second || remaining > registrationSubscriptionTimeout {
		t.Fatalf("SUBSCRIBE transaction deadline remaining=%v", remaining)
	}
	snapshot := svc.registrationStateSnapshot().Subscription
	if snapshot.LastCode != sip.StatusOK || snapshot.Expires != 2695 || snapshot.LastError != "" {
		t.Fatalf("subscription=%+v", snapshot)
	}
	wantRefresh := snapshot.SentAt.Add(2635 * time.Second)
	if !snapshot.RefreshAt.Equal(wantRefresh) {
		t.Fatalf("refreshAt=%v want %v", snapshot.RefreshAt, wantRefresh)
	}
}

func TestReginfoOwnContactTerminationRequiresNoActiveContact(t *testing.T) {
	doc, err := parseReginfoXML([]byte(reginfoXMLForTest(
		`<contact id="contact-id" state="terminated" event="unregistered"><uri>sip:contact-id@[2001:db8::10]:50366</uri></contact>`,
	)))
	if err != nil {
		t.Fatalf("parseReginfoXML: %v", err)
	}
	svc := NewService(Config{SIP: SIPMessageConfig{LocalHost: "2001:db8::10"}})
	svc.contactUser = "contact-id"
	if got := extractReginfoAOR(doc); got != "sip:+15551234567@ims.example" {
		t.Fatalf("extractReginfoAOR=%q", got)
	}
	if !svc.isOwnContactTerminated(doc) {
		t.Fatal("terminated own contact not detected")
	}

	doc, err = parseReginfoXML([]byte(reginfoXMLForTest(
		`<contact id="contact-id" state="terminated"><uri>sip:contact-id@[2001:db8::10]:50366</uri></contact>` +
			`<contact id="other" state="active"><uri>sip:other@[2001:db8::10]:50366</uri></contact>`,
	)))
	if err != nil {
		t.Fatalf("parseReginfoXML active: %v", err)
	}
	if svc.isOwnContactTerminated(doc) {
		t.Fatal("active own URI must suppress termination recovery")
	}
}

func TestHandleInboundRegistrationNOTIFYLearnsAORAndSchedulesRecovery(t *testing.T) {
	dispatch := &fakeDispatcher{}
	svc := NewService(Config{
		DeviceID:                  "dev-1",
		Dispatch:                  dispatch,
		RegistrationRecoveryDelay: 5 * time.Millisecond,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "2001:db8::10",
		},
	})
	svc.contactUser = "contact-id"
	setRegistrationStateForTest(svc, true, true, false)
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.runCtx = runCtx

	req := registrationNOTIFYForTest(t, reginfoXMLForTest(
		`<contact id="contact-id" state="terminated" event="unregistered"><uri>sip:contact-id@[2001:db8::10]:50366</uri></contact>`,
	))
	res, err := svc.handleInboundNOTIFYFromTransport(context.Background(), req)
	if err != nil {
		t.Fatalf("handleInboundNOTIFYFromTransport: %v", err)
	}
	if res.StatusCode != sip.StatusOK {
		t.Fatalf("response=%d", res.StatusCode)
	}
	deadline := time.Now().Add(time.Second)
	for svc.IsRegistered() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if svc.IsRegistered() {
		t.Fatal("registration recovery was not scheduled")
	}
	aor := svc.registrationStateSnapshot().AssociatedPublicAOR
	if aor != "sip:+15551234567@ims.example" {
		t.Fatalf("associatedPublicAOR=%q", aor)
	}
	events := dispatch.snapshot()
	if len(events) != 2 {
		t.Fatalf("events=%+v", events)
	}
	notify, ok := events[0].(eventhost.Generic)
	if !ok || notify.Kind != "ims_notify" || notify.Data["own_contact_terminated"] != true {
		t.Fatalf("notify event=%+v", events[0])
	}
	if recovery, ok := events[1].(eventhost.IMSRecoveryNeeded); !ok || recovery.Reason != "registration_contact_terminated" {
		t.Fatalf("recovery event=%+v", events[1])
	}
}

func TestServiceStartSubscribesAfterRegister(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	tx := newLifecycleSIPTransport(base64.StdEncoding.EncodeToString(nonceBytes))
	svc := NewService(Config{
		DeviceID:              "dev-1",
		IMSI:                  "001010123456789",
		SIPTransport:          tx,
		SIM:                   &fakeAKAProvider{res: akaResultForSubscriptionTest()},
		RegisterRetryInterval: time.Hour,
		SIP: SIPMessageConfig{
			Domain:         "ims.example",
			LocalHost:      "192.0.2.10",
			LocalPort:      5060,
			Transport:      "udp",
			SecAgreeMode:   "off",
			ExpiresSeconds: 3600,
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
	case <-tx.subscribed:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for SUBSCRIBE, requests=%v", tx.methods())
	}
	methods := tx.methods()
	if len(methods) != 3 || methods[0] != sip.REGISTER || methods[1] != sip.REGISTER || methods[2] != sip.SUBSCRIBE {
		t.Fatalf("methods=%v", methods)
	}
	requests := tx.snapshot()
	for i, want := range []uint32{1, 2, 1} {
		if cseq := requests[i].CSeq(); cseq == nil || cseq.SeqNo != want {
			t.Fatalf("request %d CSeq=%v want %d", i, cseq, want)
		}
	}
	if requests[0].CallID() == nil || requests[1].CallID() == nil || requests[0].CallID().Value() != requests[1].CallID().Value() {
		t.Fatalf("REGISTER Call-ID changed across challenge: initial=%v auth=%v", requests[0].CallID(), requests[1].CallID())
	}
	if requests[2].CallID() == nil || requests[2].CallID().Value() == requests[0].CallID().Value() {
		t.Fatalf("SUBSCRIBE Call-ID must be independent: register=%v subscribe=%v", requests[0].CallID(), requests[2].CallID())
	}
	if got := requests[2].Recipient.String(); got != "sip:+15551234567@ims.example" {
		t.Fatalf("SUBSCRIBE recipient=%q", got)
	}
}

type subscriptionResponseTransport struct {
	expires     int
	request     *sip.Request
	deadline    time.Time
	hasDeadline bool
}

func (t *subscriptionResponseTransport) Do(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	t.request = req
	t.deadline, t.hasDeadline = ctx.Deadline()
	res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
	res.AppendHeader(sip.NewHeader("Expires", strconv.Itoa(t.expires)))
	return res, nil
}

type lifecycleSIPTransport struct {
	mu         sync.Mutex
	nonce      string
	requests   []*sip.Request
	handlers   map[sip.RequestMethod]SIPInboundHandler
	subscribed chan struct{}
	once       sync.Once
}

func newLifecycleSIPTransport(nonce string) *lifecycleSIPTransport {
	return &lifecycleSIPTransport{
		nonce: nonce, handlers: make(map[sip.RequestMethod]SIPInboundHandler), subscribed: make(chan struct{}),
	}
}

func (t *lifecycleSIPTransport) Do(_ context.Context, req *sip.Request) (*sip.Response, error) {
	t.mu.Lock()
	t.requests = append(t.requests, req)
	registerCount := 0
	for _, previous := range t.requests {
		if previous.Method == sip.REGISTER {
			registerCount++
		}
	}
	t.mu.Unlock()

	switch req.Method {
	case sip.REGISTER:
		if registerCount == 1 {
			res := sip.NewResponseFromRequest(req, sip.StatusUnauthorized, "Unauthorized", nil)
			res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="ims.example", nonce="`+t.nonce+`", algorithm=AKAv1-MD5`))
			return res, nil
		}
		res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
		res.AppendHeader(sip.NewHeader("P-Associated-URI", `<sip:+15551234567@ims.example>`))
		res.AppendHeader(sip.NewHeader("Expires", "3600"))
		return res, nil
	case sip.SUBSCRIBE:
		t.once.Do(func() { close(t.subscribed) })
		res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
		res.AppendHeader(sip.NewHeader("Expires", "1800"))
		return res, nil
	default:
		return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
	}
}

func (t *lifecycleSIPTransport) SetInboundHandler(method sip.RequestMethod, handler SIPInboundHandler) {
	t.mu.Lock()
	t.handlers[method] = handler
	t.mu.Unlock()
}

func (t *lifecycleSIPTransport) StartInbound(context.Context) error { return nil }

func (t *lifecycleSIPTransport) methods() []sip.RequestMethod {
	requests := t.snapshot()
	out := make([]sip.RequestMethod, len(requests))
	for i, req := range requests {
		out[i] = req.Method
	}
	return out
}

func (t *lifecycleSIPTransport) snapshot() []*sip.Request {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]*sip.Request(nil), t.requests...)
}

func registrationNOTIFYForTest(t *testing.T, body string) *sip.Request {
	t.Helper()
	req := sip.NewRequest(sip.NOTIFY, sip.Uri{Scheme: "sip", User: "contact-id", Host: "2001:db8::10"})
	viaParams := sip.NewParams()
	viaParams.Add("branch", "z9hG4bK-notify")
	req.AppendHeader(&sip.ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "TCP", Host: "2001:db8::20", Port: 6000, Params: viaParams})
	req.AppendHeader(&sip.FromHeader{Address: sip.Uri{Scheme: "sip", User: "+15551234567", Host: "ims.example"}, Params: func() sip.HeaderParams {
		params := sip.NewParams()
		params.Add("tag", "server-tag")
		return params
	}()})
	req.AppendHeader(&sip.ToHeader{Address: sip.Uri{Scheme: "sip", User: "+15551234567", Host: "ims.example"}})
	callID := sip.CallIDHeader("subscription-call")
	req.AppendHeader(&callID)
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: sip.NOTIFY})
	req.AppendHeader(sip.NewHeader("Event", "reg"))
	req.AppendHeader(sip.NewHeader("Subscription-State", "active;expires=1800"))
	req.AppendHeader(sip.NewHeader("Content-Type", registrationEventContentType))
	req.SetBody([]byte(body))
	return req
}

func reginfoXMLForTest(contacts string) string {
	return `<?xml version="1.0"?>` +
		`<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="1" state="full">` +
		`<registration aor="sip:+15551234567@ims.example" id="reg-1" state="active">` +
		contacts + `</registration></reginfo>`
}

func akaResultForSubscriptionTest() swusim.AKAResult {
	return swusim.AKAResult{RES: []byte{0x11, 0x22, 0x33, 0x44}}
}
