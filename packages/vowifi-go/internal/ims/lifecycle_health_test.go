package ims

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	swusim "github.com/iniwex5/vowifi-go/simauth"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

type healthTestSIPTransport struct {
	mu             sync.Mutex
	requests       []*sip.Request
	keepaliveCalls int
	closed         bool
	handle         func(context.Context, int, *sip.Request) (*sip.Response, error)
	keepalive      func(context.Context) error
}

type blockingSMSTransport struct {
	started chan struct{}
}

func (t blockingSMSTransport) SendSMSRPData(ctx context.Context, _ OutboundSMSMessage) (SMSPartResult, error) {
	close(t.started)
	<-ctx.Done()
	return SMSPartResult{}, ctx.Err()
}

func TestSMSReceiverReadyRequiresSMSC(t *testing.T) {
	svc := NewService(Config{
		IMSI:         "001010123456789",
		SMSTransport: blockingSMSTransport{started: make(chan struct{})},
	})
	if svc.smsReceiverReady() {
		t.Fatal("SMS receiver became ready without an SMSC")
	}
	svc.smsc = "+15551239999"
	if !svc.smsReceiverReady() {
		t.Fatal("SMS receiver remained pending with an SMSC and transport")
	}
}

func (t *healthTestSIPTransport) Do(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errors.New("transport closed before SIP transaction")
	}
	t.requests = append(t.requests, req)
	index := len(t.requests)
	handle := t.handle
	t.mu.Unlock()
	if handle == nil {
		return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
	}
	return handle(ctx, index, req)
}

func (t *healthTestSIPTransport) Close() error {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	return nil
}

func (t *healthTestSIPTransport) SendCRLFKeepalive(ctx context.Context) error {
	t.mu.Lock()
	t.keepaliveCalls++
	keepalive := t.keepalive
	t.mu.Unlock()
	if keepalive == nil {
		return nil
	}
	return keepalive(ctx)
}

func (t *healthTestSIPTransport) snapshot() ([]*sip.Request, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]*sip.Request(nil), t.requests...), t.closed
}

func (t *healthTestSIPTransport) keepaliveCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.keepaliveCalls
}

func newRegisteredDeregisterTestService(tx SIPTransport, timeout time.Duration, logger *zap.Logger) *Service {
	svc := NewService(Config{
		DeviceID:          "dev-deregister-test",
		IMSI:              "001010123456789",
		SIPTransport:      tx,
		DeregisterTimeout: timeout,
		Logger:            logger,
		SIP: SIPMessageConfig{
			Domain:       "ims.example",
			LocalHost:    "192.0.2.10",
			LocalPort:    5090,
			Transport:    "tcp",
			SecAgreeMode: "off",
		},
	})
	setRegistrationStateForTest(svc, true, true, false)
	svc.storeRegisterAuthorization(`Digest username="001010123456789@ims.example",realm="ims.example",nonce="cached",uri="sip:ims.example",response="cached-response",algorithm=AKAv1-MD5`, false)
	return svc
}

func TestServiceCloseDeregistersAuthenticatedContactBeforeTransportClose(t *testing.T) {
	registerNonce := lifecycleAKANonce(0x10)
	deregisterNonce := lifecycleAKANonce(0x40)
	tx := &healthTestSIPTransport{}
	tx.handle = func(_ context.Context, index int, req *sip.Request) (*sip.Response, error) {
		switch index {
		case 1:
			return lifecycleREGISTERChallenge(req, registerNonce), nil
		case 2:
			res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
			res.AppendHeader(sip.NewHeader("Expires", "3600"))
			return res, nil
		case 3:
			return lifecycleREGISTERChallenge(req, deregisterNonce), nil
		case 4:
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		default:
			return nil, errors.New("unexpected SIP transaction")
		}
	}
	svc := NewService(Config{
		DeviceID:          "dev-deregister",
		IMSI:              "001010123456789",
		SIPTransport:      tx,
		SIM:               &fakeAKAProvider{res: swusim.AKAResult{RES: []byte{0x11, 0x22, 0x33, 0x44}}},
		DeregisterTimeout: time.Second,
		SIP: SIPMessageConfig{
			Domain:             "ims.example",
			LocalHost:          "192.0.2.10",
			LocalPort:          5090,
			Transport:          "tcp",
			SecAgreeMode:       "off",
			PAccessNetworkInfo: "IEEE-802.11;country=DE",
		},
	})
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	requests, closed := tx.snapshot()
	if !closed {
		t.Fatal("transport was not closed after deregistration")
	}
	if len(requests) != 4 {
		t.Fatalf("SIP requests=%d want 4", len(requests))
	}
	activeContact := requests[1].GetHeader("Contact").Value()
	for _, index := range []int{2, 3} {
		req := requests[index]
		if req.Method != sip.REGISTER || req.GetHeader("Expires") == nil || req.GetHeader("Expires").Value() != "0" {
			t.Fatalf("deregister request %d is not REGISTER Expires: 0:\n%s", index+1, req.String())
		}
		contact := req.GetHeader("Contact")
		if contact == nil || !strings.Contains(contact.Value(), ";expires=0") {
			t.Fatalf("deregister request %d Contact missing expires=0:\n%s", index+1, req.String())
		}
		if got := strings.Replace(contact.Value(), ";expires=0", "", 1); got != activeContact {
			t.Fatalf("deregister Contact=%q want active Contact %q plus expires=0", contact.Value(), activeContact)
		}
		if via := req.Via(); via != nil && via.Params.Has("keep") {
			t.Fatalf("deregister request %d unexpectedly negotiates Via keep:\n%s", index+1, req.String())
		}
	}
	auth := requests[3].GetHeader("Authorization")
	if auth == nil {
		t.Fatal("authenticated deregistration missing Authorization")
	}
	fields := ParseDigestChallenge(auth.Value())
	if fields["nonce"] != deregisterNonce || fields["response"] == "" {
		t.Fatalf("deregister Authorization fields=%v", fields)
	}
	firstDeregisterAuth := requests[2].GetHeader("Authorization")
	if firstDeregisterAuth == nil {
		t.Fatalf("deregister first leg missing last successful AKA authorization:\n%s", requests[2].String())
	}
	firstFields := ParseDigestChallenge(firstDeregisterAuth.Value())
	if firstFields["nonce"] != registerNonce || firstFields["response"] == "" {
		t.Fatalf("deregister first-leg Authorization fields=%v", firstFields)
	}
	for _, index := range []int{2, 3} {
		if pani := requests[index].GetHeader("P-Access-Network-Info"); pani == nil {
			t.Fatalf("deregister request %d missing PANI:\n%s", index+1, requests[index].String())
		}
	}
	if state := svc.registrationStateSnapshot(); svc.IsRegistered() || state.ContactRegistered {
		t.Fatal("service remained registered after successful deregistration")
	}
}

func TestServiceCloseForNetworkChangeSkipsUnroutableDeregister(t *testing.T) {
	tx := &healthTestSIPTransport{}
	tx.handle = func(_ context.Context, index int, req *sip.Request) (*sip.Response, error) {
		switch index {
		case 1:
			return lifecycleREGISTERChallenge(req, lifecycleAKANonce(0x10)), nil
		case 2:
			res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
			res.AppendHeader(sip.NewHeader("Expires", "3600"))
			return res, nil
		default:
			return nil, errors.New("unexpected SIP transaction")
		}
	}
	svc := NewService(Config{
		DeviceID:     "dev-network-change",
		IMSI:         "001010123456789",
		SIPTransport: tx,
		SIM:          &fakeAKAProvider{res: swusim.AKAResult{RES: []byte{0x11, 0x22, 0x33, 0x44}}},
		SIP: SIPMessageConfig{
			Domain:       "ims.example",
			LocalHost:    "192.0.2.10",
			LocalPort:    5090,
			Transport:    "tcp",
			SecAgreeMode: "off",
		},
	})
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := svc.CloseForNetworkChange(context.Background()); err != nil {
		t.Fatalf("CloseForNetworkChange: %v", err)
	}

	requests, closed := tx.snapshot()
	if !closed {
		t.Fatal("transport was not closed during network rebind")
	}
	if len(requests) != 2 {
		t.Fatalf("SIP requests=%d want only the two initial REGISTER requests", len(requests))
	}
	if state := svc.registrationStateSnapshot(); svc.IsRegistered() || state.ContactRegistered {
		t.Fatal("service remained registered after network-change teardown")
	}
}

func TestServiceCloseCancelsInFlightBusinessBeforeDeregister(t *testing.T) {
	started := make(chan struct{})
	svc := NewService(Config{
		IMSI:         "001010123456789",
		SMSC:         "+15551239999",
		SMSTransport: blockingSMSTransport{started: started},
		SIP:          SIPMessageConfig{MCC: "001"},
	})
	sendDone := make(chan error, 1)
	go func() {
		_, err := svc.SendSMSWithOptions(context.Background(), "+15551230000", "in flight", messaging.SendOptions{})
		sendDone <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("SMS transaction did not start")
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-sendDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("SendSMS error=%v want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel the in-flight SMS transaction")
	}
}

func TestServiceCloseTearsDownAfterDeregisterTimeoutAndWarns(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	tx := &healthTestSIPTransport{}
	tx.handle = func(ctx context.Context, index int, req *sip.Request) (*sip.Response, error) {
		switch index {
		case 1:
			return lifecycleREGISTERChallenge(req, lifecycleAKANonce(0x20)), nil
		case 2:
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		default:
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	svc := NewService(Config{
		DeviceID:          "dev-deregister-timeout",
		IMSI:              "001010123456789",
		SIPTransport:      tx,
		SIM:               &fakeAKAProvider{res: swusim.AKAResult{RES: []byte{0x11, 0x22, 0x33, 0x44}}},
		DeregisterTimeout: 20 * time.Millisecond,
		Logger:            zap.New(core),
		SIP: SIPMessageConfig{
			Domain:       "ims.example",
			LocalHost:    "192.0.2.10",
			LocalPort:    5090,
			Transport:    "tcp",
			SecAgreeMode: "off",
		},
	})
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	err := svc.Close()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close error=%v want deregistration deadline", err)
	}
	_, closed := tx.snapshot()
	if !closed {
		t.Fatal("transport was not closed after deregistration timeout")
	}
	if logs.FilterMessage("IMS 主动去注册失败，网络注册可能残留").Len() != 1 {
		t.Fatalf("missing residual-registration warning: %+v", logs.All())
	}
}

func TestServiceCloseRetriesDeregisterWhenRequestWasNotSent(t *testing.T) {
	core, logs := observer.New(zap.InfoLevel)
	tx := &healthTestSIPTransport{}
	tx.handle = func(_ context.Context, index int, req *sip.Request) (*sip.Response, error) {
		switch index {
		case 1:
			return nil, sipRequestNotSent(context.DeadlineExceeded)
		case 2:
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		default:
			return nil, errors.New("unexpected SIP transaction")
		}
	}
	svc := newRegisteredDeregisterTestService(tx, 2*time.Second, zap.New(core))

	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requests, closed := tx.snapshot()
	if !closed {
		t.Fatal("transport was not closed after successful retry")
	}
	if len(requests) != 2 {
		t.Fatalf("deregister requests=%d want 2", len(requests))
	}
	firstCallID, secondCallID := requests[0].CallID(), requests[1].CallID()
	if firstCallID == nil || secondCallID == nil || firstCallID.Value() != secondCallID.Value() {
		t.Fatalf("deregister retry changed Call-ID: first=%v second=%v", firstCallID, secondCallID)
	}
	firstCSeq, secondCSeq := requests[0].CSeq(), requests[1].CSeq()
	if firstCSeq == nil || secondCSeq == nil || secondCSeq.SeqNo <= firstCSeq.SeqNo {
		t.Fatalf("deregister retry CSeq did not increase: first=%v second=%v", firstCSeq, secondCSeq)
	}
	if logs.FilterMessage("IMS 主动去注册请求未发送，将重试").Len() != 1 {
		t.Fatalf("missing deregistration retry log: %+v", logs.All())
	}
	if logs.FilterMessage("IMS 主动去注册重试成功").Len() != 1 {
		t.Fatalf("missing deregistration retry success log: %+v", logs.All())
	}
}

func TestServiceCloseDoesNotRetryUnknownDeregisterOutcome(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	tx := &healthTestSIPTransport{
		handle: func(context.Context, int, *sip.Request) (*sip.Response, error) {
			return nil, context.DeadlineExceeded
		},
	}
	svc := newRegisteredDeregisterTestService(tx, time.Second, zap.New(core))

	err := svc.Close()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close error=%v want unknown transaction deadline", err)
	}
	requests, _ := tx.snapshot()
	if len(requests) != 1 {
		t.Fatalf("deregister requests=%d want 1 for unknown outcome", len(requests))
	}
	if logs.FilterMessage("IMS 主动去注册请求未发送，将重试").Len() != 0 {
		t.Fatalf("unknown deregistration outcome was retried: %+v", logs.All())
	}
	warnings := logs.FilterMessage("IMS 主动去注册失败，网络注册可能残留").All()
	if len(warnings) != 1 || warnings[0].ContextMap()["outcome"] != "outcome_unknown" {
		t.Fatalf("unexpected deregistration outcome log: %+v", warnings)
	}
}

func TestServiceCloseDeregisterRetryHonorsTotalBudget(t *testing.T) {
	tx := &healthTestSIPTransport{
		handle: func(context.Context, int, *sip.Request) (*sip.Response, error) {
			return nil, sipRequestNotSent(errors.New("protected flow unavailable"))
		},
	}
	svc := newRegisteredDeregisterTestService(tx, 20*time.Millisecond, nil)

	startedAt := time.Now()
	err := svc.Close()
	if !errors.Is(err, ErrSIPRequestNotSent) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close error=%v want not-sent and total deadline", err)
	}
	if elapsed := time.Since(startedAt); elapsed > 200*time.Millisecond {
		t.Fatalf("Close exceeded bounded retry budget: %s", elapsed)
	}
	requests, _ := tx.snapshot()
	if len(requests) != 1 {
		t.Fatalf("deregister requests=%d want 1 before budget expired", len(requests))
	}
}

func TestShouldRetryDeregister(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "request not sent", err: sipRequestNotSent(errors.New("temporary flow failure")), want: true},
		{name: "first attempt deadline", err: sipRequestNotSent(context.DeadlineExceeded), want: true},
		{name: "outcome unknown", err: context.DeadlineExceeded},
		{name: "operation canceled", err: sipRequestNotSent(context.Canceled)},
		{name: "transport closed", err: sipRequestNotSent(net.ErrClosed)},
		{name: "transport unavailable", err: sipRequestNotSent(ErrNoSIPTransport)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldRetryDeregister(context.Background(), tc.err); got != tc.want {
				t.Fatalf("shouldRetryDeregister=%v want %v for %v", got, tc.want, tc.err)
			}
		})
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if shouldRetryDeregister(canceled, sipRequestNotSent(errors.New("temporary flow failure"))) {
		t.Fatal("canceled parent context permitted deregistration retry")
	}
}

func TestUnnegotiatedRegistrationDoesNotProbeOrReconnect(t *testing.T) {
	reconnect := make(chan string, 1)
	tx := &healthTestSIPTransport{}
	tx.handle = func(_ context.Context, _ int, req *sip.Request) (*sip.Response, error) {
		if req.Method == sip.REGISTER && firstHeaderValue(req, "Expires") == "0" {
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		}
		return nil, errors.New("unexpected SIP method " + string(req.Method))
	}
	svc := NewService(Config{
		DeviceID:              "dev-no-keep",
		IMSI:                  "001010123456789",
		SIPTransport:          tx,
		RegisterRetryInterval: time.Hour,
		ReconnectHandler: func(reason string) {
			reconnect <- reason
		},
		SIP: SIPMessageConfig{
			Domain:       "ims.example",
			LocalHost:    "192.0.2.10",
			LocalPort:    5090,
			Transport:    "tcp",
			SecAgreeMode: "off",
		},
	})
	setRegistrationStateForTest(svc, true, true, false)
	svc.storeRegisterAuthorization(`Digest username="001010123456789@ims.example",realm="ims.example",nonce="cached",uri="sip:ims.example",response="cached-response",algorithm=AKAv1-MD5`, false)
	svc.updateRegistrationState(func(state *registrationState) {
		state.RefreshAt = time.Now().Add(time.Hour)
		state.Subscription.RefreshAt = time.Now().Add(time.Hour)
	})
	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	select {
	case reason := <-reconnect:
		t.Fatalf("unnegotiated registration triggered reconnect: %q", reason)
	default:
	}
	if got := tx.keepaliveCount(); got != 0 {
		t.Fatalf("unnegotiated CRLF keepalive calls=%d want 0", got)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	requests, _ := tx.snapshot()
	for _, req := range requests {
		if req.Method == sip.OPTIONS {
			t.Fatalf("service sent removed OPTIONS health check:\n%s", req.String())
		}
	}
}

func TestNegotiatedCRLFKeepaliveFailureTriggersFastReconnect(t *testing.T) {
	reconnect := make(chan string, 1)
	pinged := make(chan struct{}, 1)
	tx := &healthTestSIPTransport{
		keepalive: func(context.Context) error {
			select {
			case pinged <- struct{}{}:
			default:
			}
			return errors.New("pong timeout")
		},
	}
	tx.handle = func(_ context.Context, _ int, req *sip.Request) (*sip.Response, error) {
		if req.Method == sip.REGISTER && firstHeaderValue(req, "Expires") == "0" {
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		}
		return nil, errors.New("unexpected SIP method " + string(req.Method))
	}
	svc := NewService(Config{
		DeviceID:              "dev-via-keep",
		IMSI:                  "001010123456789",
		SIPTransport:          tx,
		RegisterRetryInterval: time.Hour,
		ReconnectHandler: func(reason string) {
			reconnect <- reason
		},
		SIP: SIPMessageConfig{
			Domain:       "ims.example",
			LocalHost:    "192.0.2.10",
			LocalPort:    5090,
			Transport:    "tcp",
			SecAgreeMode: "off",
		},
	})
	setRegistrationStateForTest(svc, true, true, false)
	svc.updateRegistrationState(func(state *registrationState) {
		state.RefreshAt = time.Now().Add(time.Hour)
		state.Subscription.RefreshAt = time.Now().Add(time.Hour)
	})
	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	svc.setSIPKeepalivePolicy(sipKeepalivePolicy{minInterval: 5 * time.Millisecond, maxInterval: 5 * time.Millisecond})
	select {
	case <-pinged:
	case <-time.After(time.Second):
		t.Fatal("negotiated CRLF keepalive was not sent")
	}
	select {
	case reason := <-reconnect:
		if reason != "sip_keepalive_failed" {
			t.Fatalf("reconnect reason=%q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("CRLF pong failure did not trigger reconnect")
	}
	if svc.IsRegistered() || svc.currentSIPKeepalivePolicy().enabled() {
		t.Fatal("failed keepalive did not clear registration health state")
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestInboundListenerFailureTriggersFastReconnect(t *testing.T) {
	reconnect := make(chan string, 1)
	svc := NewService(Config{
		DeviceID: "dev-inbound-listener",
		IMSI:     "001010123456789",
		ReconnectHandler: func(reason string) {
			reconnect <- reason
		},
	})
	setRegistrationStateForTest(svc, true, true, true)
	svc.handleInboundTransportState(false, errors.New("listener failed"))
	select {
	case reason := <-reconnect:
		if reason != "inbound_transport_failed" {
			t.Fatalf("reconnect reason=%q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("inbound listener failure did not trigger reconnect")
	}
	if svc.IsRegistered() || svc.registrationStateSnapshot().SMSReady {
		t.Fatal("inbound listener failure did not clear readiness")
	}
}

func TestRegisterTransportFailuresExhaustRegistrarCandidates(t *testing.T) {
	svc := NewService(Config{SIP: SIPMessageConfig{
		RemoteAddr: "192.0.2.1:5060",
		RegistrarCandidates: []string{
			"192.0.2.1:5060",
			"192.0.2.2:5060",
			"192.0.2.3:5060",
		},
	}})
	failures := 0
	transportErr := &RegisterTransportError{Operation: "refresh", Err: context.DeadlineExceeded}
	if svc.registerTransportFailuresExhausted(transportErr, &failures) {
		t.Fatal("first registrar transport failure exhausted the candidate set")
	}
	if svc.registerTransportFailuresExhausted(transportErr, &failures) {
		t.Fatal("second registrar transport failure exhausted the candidate set")
	}
	if !svc.registerTransportFailuresExhausted(transportErr, &failures) {
		t.Fatal("third registrar transport failure did not exhaust three candidates")
	}

	responseErr := &RegisterResponseError{Operation: "refresh", StatusCode: 503}
	if svc.registerTransportFailuresExhausted(responseErr, &failures) || failures != 0 {
		t.Fatalf("non-transport result did not reset failures: %d", failures)
	}
}

func TestRegistrationKeepalivePolicy(t *testing.T) {
	tests := []struct {
		name       string
		value      *string
		negotiated bool
		min        time.Duration
		max        time.Duration
		wantErr    bool
	}{
		{name: "missing"},
		{name: "bare", value: keepaliveValue("")},
		{name: "discretionary", value: keepaliveValue("0"), negotiated: true, min: 95 * time.Second, max: 120 * time.Second},
		{name: "recommended", value: keepaliveValue("60"), negotiated: true, min: 48 * time.Second, max: 60 * time.Second},
		{name: "invalid", value: keepaliveValue("fast"), wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := sip.NewResponse(sip.StatusOK, "OK")
			params := sip.NewParams()
			params.Add("branch", "z9hG4bK-keepalive-test")
			if tc.value != nil {
				params.Add("KeEp", *tc.value)
			}
			res.AppendHeader(&sip.ViaHeader{
				ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "TCP",
				Host: "192.0.2.10", Port: 5090, Params: params,
			})
			policy, negotiated, err := registrationKeepalivePolicy(res)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error=%v wantErr=%t", err, tc.wantErr)
			}
			if negotiated != tc.negotiated || policy.minInterval != tc.min || policy.maxInterval != tc.max {
				t.Fatalf("policy=%+v negotiated=%t", policy, negotiated)
			}
			if policy.enabled() {
				for range 100 {
					delay := policy.nextDelay()
					if delay < tc.min || delay > tc.max {
						t.Fatalf("random delay=%v outside [%v,%v]", delay, tc.min, tc.max)
					}
				}
			}
		})
	}
}

func keepaliveValue(value string) *string {
	return &value
}

func lifecycleREGISTERChallenge(req *sip.Request, nonce string) *sip.Response {
	res := sip.NewResponseFromRequest(req, sip.StatusUnauthorized, "Unauthorized", nil)
	res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="ims.example", nonce="`+nonce+`", algorithm=AKAv1-MD5`))
	return res
}

func lifecycleAKANonce(seed byte) string {
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(nonce)
}
