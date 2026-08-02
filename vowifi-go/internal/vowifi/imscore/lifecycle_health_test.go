package imscore

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	swusim "github.com/iniwex5/vowifi-go/engine/sim"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

type healthTestSIPTransport struct {
	mu       sync.Mutex
	requests []*sip.Request
	closed   bool
	handle   func(context.Context, int, *sip.Request) (*sip.Response, error)
}

type blockingSMSTransport struct {
	started chan struct{}
}

func (t blockingSMSTransport) SendSMSRPData(ctx context.Context, _ OutboundSMSMessage) (SMSPartResult, error) {
	close(t.started)
	<-ctx.Done()
	return SMSPartResult{}, ctx.Err()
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

func (t *healthTestSIPTransport) snapshot() ([]*sip.Request, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]*sip.Request(nil), t.requests...), t.closed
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
	}
	auth := requests[3].GetHeader("Authorization")
	if auth == nil {
		t.Fatal("authenticated deregistration missing Authorization")
	}
	fields := ParseDigestChallenge(auth.Value())
	if fields["nonce"] != deregisterNonce || fields["response"] == "" {
		t.Fatalf("deregister Authorization fields=%v", fields)
	}
	if svc.IsRegistered() || svc.contactRegistered.Load() {
		t.Fatal("service remained registered after successful deregistration")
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

func TestOptionsFailuresTriggerFastReconnectAfterThreeAttempts(t *testing.T) {
	reconnect := make(chan string, 1)
	tx := &healthTestSIPTransport{}
	tx.handle = func(_ context.Context, _ int, req *sip.Request) (*sip.Response, error) {
		if req.Method == sip.OPTIONS {
			return sip.NewResponseFromRequest(req, sip.StatusServiceUnavailable, "Service Unavailable", nil), nil
		}
		if req.Method == sip.REGISTER && firstHeaderValue(req, "Expires") == "0" {
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		}
		return nil, errors.New("unexpected SIP method " + string(req.Method))
	}
	svc := NewService(Config{
		DeviceID:                  "dev-options",
		IMSI:                      "001010123456789",
		SIPTransport:              tx,
		OptionsPingInterval:       5 * time.Millisecond,
		OptionsTransactionTimeout: 50 * time.Millisecond,
		OptionsFailureThreshold:   3,
		RegisterRetryInterval:     time.Hour,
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
	svc.registered.Store(true)
	svc.contactRegistered.Store(true)
	svc.lifecycleMu.Lock()
	svc.registerRefreshAt = time.Now().Add(time.Hour)
	svc.subscription.RefreshAt = time.Now().Add(time.Hour)
	svc.lifecycleMu.Unlock()
	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	select {
	case reason := <-reconnect:
		if reason != "options_failed" {
			t.Fatalf("reconnect reason=%q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("OPTIONS failures did not trigger reconnect")
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	requests, _ := tx.snapshot()
	options := 0
	for _, req := range requests {
		if req.Method != sip.OPTIONS {
			continue
		}
		options++
		if req.Recipient.String() != "sip:001010123456789@ims.example" || !strings.EqualFold(req.Transport(), "tcp") {
			t.Fatalf("OPTIONS request shape:\n%s", req.String())
		}
	}
	if options != 3 {
		t.Fatalf("OPTIONS attempts=%d want 3", options)
	}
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
