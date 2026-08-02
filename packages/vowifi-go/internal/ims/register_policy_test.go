package ims

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
)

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
