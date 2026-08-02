package ims

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/smscodec"
)

func TestServiceHandleInboundMESSAGERetriesRPACKUntilAccepted(t *testing.T) {
	dispatch := &fakeDispatcher{}
	attempts := 0
	ackTx := &smsSIPTransport{
		handler: func(req *sip.Request) (*sip.Response, error) {
			attempts++
			if attempts == 1 {
				return sip.NewResponseFromRequest(req, sip.StatusInternalServerError, "Internal Server Error", nil), nil
			}
			return sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", nil), nil
		},
	}
	svc := NewService(Config{
		DeviceID:     "dev-1",
		IMSI:         "001010123456789",
		Dispatch:     dispatch,
		SIPTransport: ackTx,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			IMEI:      "356938031234561",
			LocalHost: "192.0.2.10",
			LocalPort: 5060,
			Transport: "udp",
		},
		Now: func() time.Time { return time.Unix(310, 0) },
	})
	svc.rpAckRetryDelays = []time.Duration{0, 0, 0, 0}

	deliver := buildDeliverTPDUForTest(t, "+15551230000", "retry")
	req := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x34, deliver, "+15551239999"), "in-call-retry")
	out, err := svc.HandleInboundMESSAGE(context.Background(), req)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE: %v", err)
	}
	if out.AckSIPCode != sip.StatusAccepted || out.AckError != "" {
		t.Fatalf("ack result code=%d err=%q", out.AckSIPCode, out.AckError)
	}
	if attempts != 2 || len(ackTx.requests) != 2 {
		t.Fatalf("attempts=%d requests=%d", attempts, len(ackTx.requests))
	}
	if !bytes.Equal(ackTx.requests[1].Body(), smscodec.BuildRPAck(0x34)) {
		t.Fatalf("ack body=% x", ackTx.requests[1].Body())
	}
}

func TestRPAckRetryExhaustionTriggersIMSRecovery(t *testing.T) {
	reconnect := make(chan string, 1)
	attempts := 0
	ackTx := &smsSIPTransport{handler: func(req *sip.Request) (*sip.Response, error) {
		attempts++
		return sip.NewResponseFromRequest(req, sip.StatusInternalServerError, "Internal Server Error", nil), nil
	}}
	svc := NewService(Config{
		DeviceID:     "dev-rp-ack-failure",
		IMSI:         "001010123456789",
		SIPTransport: ackTx,
		ReconnectHandler: func(reason string) {
			reconnect <- reason
		},
		SIP: SIPMessageConfig{
			Domain:       "ims.example",
			LocalHost:    "192.0.2.10",
			LocalPort:    5060,
			Transport:    "udp",
			SecAgreeMode: "off",
		},
	})
	svc.rpAckRetryDelays = []time.Duration{0, 0, 0, 0}
	deliver := buildDeliverTPDUForTest(t, "+15551230000", "ack failure")
	req := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x35, deliver, "+15551239999"), "in-call-ack-failure")
	out, err := svc.HandleInboundMESSAGE(context.Background(), req)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE: %v", err)
	}
	if attempts != 4 || out.AckError == "" || out.AckSIPCode != 0 {
		t.Fatalf("RP-ACK attempts=%d code=%d error=%q", attempts, out.AckSIPCode, out.AckError)
	}
	select {
	case reason := <-reconnect:
		if reason != "mt_rp_ack_failed" {
			t.Fatalf("reconnect reason=%q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("RP-ACK exhaustion did not trigger IMS recovery")
	}
}

func TestInboundRPDataRejectsBeforeDispatchWhenRPAckCannotBeBuilt(t *testing.T) {
	dispatch := &fakeDispatcher{}
	svc := NewService(Config{
		DeviceID: "dev-rp-ack-build",
		IMSI:     "001010123456789",
		Dispatch: dispatch,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
			LocalPort: 5060,
			Transport: "udp",
		},
	})
	deliver := buildDeliverTPDUForTest(t, "+15551230000", "must not dispatch")
	req := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x36, deliver, "+15551239999"), "in-call-no-reply-address")
	req.RemoveHeader("From")

	out, err := svc.HandleInboundMESSAGE(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "build IMS MT RP-ACK") {
		t.Fatalf("HandleInboundMESSAGE error=%v", err)
	}
	if out.Kind != "rp-ack-build-failed" || out.SIPResponse == nil || out.SIPResponse.StatusCode != sip.StatusInternalServerError {
		t.Fatalf("out=%+v", out)
	}
	if events := dispatch.snapshot(); len(events) != 0 {
		t.Fatalf("events dispatched before RP-ACK construction: %+v", events)
	}
}

func TestAsyncRPAckJobMarksFragmentOnlyAfterNetworkConfirmation(t *testing.T) {
	ackTx := newControlledRPAckTransport()
	svc := NewService(Config{
		DeviceID:     "dev-rp-ack-confirm",
		IMSI:         "001010123456789",
		SIPTransport: ackTx,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
			LocalPort: 5060,
			Transport: "udp",
		},
	})
	svc.rpAckRetryDelays = []time.Duration{0}
	txt := strings.Repeat("network-confirmed fragment ", 12)
	tpdus := buildDeliverTPDUsForTest(t, "+15551230000", txt)
	if len(tpdus) < 2 {
		t.Fatalf("expected multipart TPDU, got %d", len(tpdus))
	}
	decoded, err := smscodec.DecodeDeliverTPDU(tpdus[1])
	if err != nil {
		t.Fatalf("DecodeDeliverTPDU: %v", err)
	}
	req := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x37, tpdus[1], "+15551239999"), "in-call-fragment-confirm")
	res, err := svc.handleInboundMESSAGEFromTransport(context.Background(), req)
	if err != nil || res == nil || res.StatusCode != sip.StatusOK {
		t.Fatalf("handleInboundMESSAGEFromTransport response=%v error=%v", res, err)
	}
	select {
	case <-ackTx.started:
	case <-time.After(time.Second):
		t.Fatal("RP-ACK transaction did not start")
	}
	key := buildFragmentSessionKey("+15551230000", decoded.Concat, "+15551239999", fragmentLocalIdentity(svc, req))
	if fragmentAckedForTest(svc, key, decoded.Concat.Seq) {
		t.Fatal("fragment marked acknowledged before RP-ACK received a 2xx response")
	}
	close(ackTx.release)
	waitForRPAckJobsForTest(t, svc)
	if !fragmentAckedForTest(svc, key, decoded.Concat.Seq) {
		t.Fatal("fragment was not marked acknowledged after RP-ACK received 2xx")
	}
}

func TestServiceCloseWaitsForAsyncRPAckTransactionBeforeTransportClose(t *testing.T) {
	ackTx := newControlledRPAckTransport()
	ackTx.cancelInsteadOfRespond = true
	svc := NewService(Config{
		DeviceID:     "dev-rp-ack-close",
		IMSI:         "001010123456789",
		SIPTransport: ackTx,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
			LocalPort: 5060,
			Transport: "udp",
		},
	})
	svc.rpAckRetryDelays = []time.Duration{0}
	deliver := buildDeliverTPDUForTest(t, "+15551230000", "shutdown ordering")
	req := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x38, deliver, "+15551239999"), "in-call-close-order")
	res, err := svc.handleInboundMESSAGEFromTransport(context.Background(), req)
	if err != nil || res == nil || res.StatusCode != sip.StatusOK {
		t.Fatalf("handleInboundMESSAGEFromTransport response=%v error=%v", res, err)
	}
	select {
	case <-ackTx.started:
	case <-time.After(time.Second):
		t.Fatal("RP-ACK transaction did not start")
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	ackTx.mu.Lock()
	closedWhileActive := ackTx.closedWhileActive
	active := ackTx.active
	closed := ackTx.closed
	ackTx.mu.Unlock()
	if !closed || active || closedWhileActive {
		t.Fatalf("transport state closed=%t active=%t closed_while_active=%t", closed, active, closedWhileActive)
	}
}

func TestDefaultRPAckRetrySchedule(t *testing.T) {
	want := []time.Duration{50 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second}
	got := NewService(Config{}).currentRPAckRetryDelays()
	if len(got) != len(want) {
		t.Fatalf("retry schedule=%v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("retry schedule=%v want %v", got, want)
		}
	}
}

type controlledRPAckTransport struct {
	started                chan struct{}
	release                chan struct{}
	startOnce              sync.Once
	mu                     sync.Mutex
	active                 bool
	closed                 bool
	closedWhileActive      bool
	cancelInsteadOfRespond bool
}

func newControlledRPAckTransport() *controlledRPAckTransport {
	return &controlledRPAckTransport{started: make(chan struct{}), release: make(chan struct{})}
}

func (t *controlledRPAckTransport) Do(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	t.mu.Lock()
	t.active = true
	t.mu.Unlock()
	t.startOnce.Do(func() { close(t.started) })
	if t.cancelInsteadOfRespond {
		<-ctx.Done()
		t.mu.Lock()
		t.active = false
		t.mu.Unlock()
		return nil, ctx.Err()
	}
	select {
	case <-t.release:
		t.mu.Lock()
		t.active = false
		t.mu.Unlock()
		return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
	case <-ctx.Done():
		t.mu.Lock()
		t.active = false
		t.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (t *controlledRPAckTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	t.closedWhileActive = t.active
	return nil
}

func fragmentAckedForTest(svc *Service, key string, seq int) bool {
	svc.fragmentMu.Lock()
	defer svc.fragmentMu.Unlock()
	for _, fragment := range svc.fragmentCache[key] {
		if fragment.Seq == seq {
			return fragment.Acked
		}
	}
	return false
}

func waitForRPAckJobsForTest(t *testing.T, svc *Service) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		svc.rpAckJobs.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("RP-ACK jobs did not finish")
	}
}
