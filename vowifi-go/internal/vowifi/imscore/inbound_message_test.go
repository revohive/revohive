package imscore

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/smscodec"
	smspdu "github.com/warthog618/sms"
	"github.com/warthog618/sms/encoding/tpdu"
)

func TestServiceHandleInboundMESSAGEReceivesSMSAndSendsRPACK(t *testing.T) {
	dispatch := &fakeDispatcher{}
	ackTx := &smsSIPTransport{
		handler: func(req *sip.Request) (*sip.Response, error) {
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
		Now: func() time.Time { return time.Unix(300, 0) },
	})
	setRegistrationStateForTest(svc, true, true, false)

	deliver := buildDeliverTPDUForTest(t, "+15551230000", "hello")
	rpdu := buildMTRPDUForTest(t, 0x33, deliver, "+15551239999")
	req := inboundSMSRequestForTest(rpdu, "in-call-1")
	out, err := svc.HandleInboundMESSAGE(context.Background(), req)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE: %v", err)
	}
	if out.Kind != "rp-data" || out.MessageRef != 0x33 || out.Sender != "+15551230000" || out.Content.DisplayText() != "hello" {
		t.Fatalf("out=%+v", out)
	}
	if out.SIPResponse == nil || out.SIPResponse.StatusCode != sip.StatusOK {
		t.Fatalf("response=%v", out.SIPResponse)
	}
	if len(dispatch.events) != 2 || dispatch.events[0].Type() != eventhost.EventTypeSMSReady || dispatch.events[1].Type() != eventhost.EventTypeSMSReceived {
		t.Fatalf("events=%+v", dispatch.events)
	}
	received := dispatch.events[1].(eventhost.SMSReceived)
	if received.Sender != "+15551230000" || received.Content.DisplayText() != "hello" {
		t.Fatalf("received=%+v", received)
	}
	if out.AckRequest == nil || len(ackTx.requests) != 1 || ackTx.requests[0] != out.AckRequest {
		t.Fatalf("ack request missing: out=%+v requests=%d", out, len(ackTx.requests))
	}
	if got := out.AckRequest.Body(); !bytes.Equal(got, smscodec.BuildRPAck(0x33)) {
		t.Fatalf("ack body=% x", got)
	}
	if ct := out.AckRequest.GetHeader("Content-Type"); ct == nil || ct.Value() != smsContentType {
		t.Fatalf("ack Content-Type=%v", ct)
	}
	if inReplyTo := out.AckRequest.GetHeader("In-Reply-To"); inReplyTo == nil || inReplyTo.Value() != "in-call-1" {
		t.Fatalf("ack In-Reply-To=%v", inReplyTo)
	}
	if service := out.AckRequest.GetHeader("P-Preferred-Service"); service == nil || service.Value() != defaultSMSPPreferredService {
		t.Fatalf("ack P-Preferred-Service=%v", service)
	}
	if got := out.AckRequest.Recipient.String(); got != "sip:smsc@ims.example" {
		t.Fatalf("RP-ACK From fallback Request-URI=%q", got)
	}
}

func TestInboundMTSMSFingerprintSuppressesDuplicateBeforeDispatch(t *testing.T) {
	dispatch := &fakeDispatcher{}
	ackTx := &smsSIPTransport{
		handler: func(req *sip.Request) (*sip.Response, error) {
			return sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", nil), nil
		},
	}
	now := time.Unix(400, 0)
	svc := NewService(Config{
		DeviceID:     "dev-dedup",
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
		Now: func() time.Time { return now },
	})
	setRegistrationStateForTest(svc, true, true, false)

	deliver := buildDeliverTPDUForTest(t, "+15551230000", "same network message")
	first := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x70, deliver, "+15551239999"), "dedup-call-1")
	firstOut, err := svc.HandleInboundMESSAGE(context.Background(), first)
	if err != nil || firstOut.Kind != "rp-data" {
		t.Fatalf("first result=%+v error=%v", firstOut, err)
	}

	duplicate := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x71, deliver, "+15551239999"), "dedup-call-2")
	duplicateOut, err := svc.HandleInboundMESSAGE(context.Background(), duplicate)
	if err != nil {
		t.Fatalf("duplicate HandleInboundMESSAGE() error = %v", err)
	}
	if duplicateOut.Kind != "duplicate" || duplicateOut.Content.DisplayText() != "same network message" {
		t.Fatalf("duplicate result = %+v", duplicateOut)
	}
	events := dispatch.snapshot()
	if len(events) != 2 || events[0].Type() != eventhost.EventTypeSMSReady || events[1].Type() != eventhost.EventTypeSMSReceived {
		t.Fatalf("events after duplicate = %+v", events)
	}
	if len(ackTx.requests) != 2 || !bytes.Equal(ackTx.requests[1].Body(), smscodec.BuildRPAck(0x71)) {
		t.Fatalf("duplicate RP-ACK requests = %d", len(ackTx.requests))
	}
	if got := svc.fragmentAuditSnapshot()["mt_sms_dedup_hit"].(int64); got != 1 {
		t.Fatalf("mt_sms_dedup_hit = %d, want 1", got)
	}

	now = now.Add(mtSMSFingerprintWindow + time.Second)
	afterWindow := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x72, deliver, "+15551239999"), "dedup-call-3")
	afterWindowOut, err := svc.HandleInboundMESSAGE(context.Background(), afterWindow)
	if err != nil || afterWindowOut.Kind != "rp-data" {
		t.Fatalf("after-window result=%+v error=%v", afterWindowOut, err)
	}
	if events := dispatch.snapshot(); len(events) != 3 || events[2].Type() != eventhost.EventTypeSMSReceived {
		t.Fatalf("events after window = %+v", events)
	}
}

func TestInboundBinarySMSDispatchesStructuredClassification(t *testing.T) {
	dispatch := &fakeDispatcher{}
	ackTx := &smsSIPTransport{
		handler: func(req *sip.Request) (*sip.Response, error) {
			return sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", nil), nil
		},
	}
	svc := NewService(Config{
		DeviceID:     "dev-binary",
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
	})
	setRegistrationStateForTest(svc, true, true, false)

	payload := []byte{0x00, 0x05, 0x11, 0x22, 0x33, 0x44, 0x55}
	pdus, err := smspdu.Encode(
		payload,
		smspdu.WithTemplate(tpdu.TPDU{PID: 0x7f}),
		smspdu.AsDeliver,
		smspdu.From("+15551230000"),
		smspdu.As8Bit,
	)
	if err != nil || len(pdus) != 1 {
		t.Fatalf("Encode binary deliver parts=%d error=%v", len(pdus), err)
	}
	deliver, err := pdus[0].MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}
	req := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x73, deliver, "+15551239999"), "binary-call-1")
	out, err := svc.HandleInboundMESSAGE(context.Background(), req)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE() error = %v", err)
	}
	if out.Content.Kind != smscodec.ContentKindSIMOTA || !out.Content.PossiblyEncrypted || !bytes.Equal(out.Content.Raw, payload) {
		t.Fatalf("out content = %+v", out.Content)
	}
	events := dispatch.snapshot()
	if len(events) != 2 {
		t.Fatalf("events = %+v", events)
	}
	received := events[1].(eventhost.SMSReceived)
	if received.Content.Kind != smscodec.ContentKindSIMOTA || !bytes.Equal(received.Content.Raw, payload) {
		t.Fatalf("received content = %+v", received.Content)
	}
}

func TestRPAckRequestURIPrefersVodafonePAssertedIdentity(t *testing.T) {
	svc := NewService(Config{
		IMSI: "262022617582708",
		SIP: SIPMessageConfig{
			Domain:    "ims.mnc002.mcc262.3gppnetwork.org",
			LocalHost: "192.0.2.10",
			LocalPort: 5060,
			Transport: "udp",
		},
	})
	req := inboundSMSRequestForTest([]byte{smscodec.RPMessageTypeDataMT, 0x21}, "vodafone-mt-1")
	req.RemoveHeader("From")
	req.PrependHeader(&sip.FromHeader{Address: sip.Uri{
		Scheme: "sip",
		Host:   "ims.mnc002.mcc262.3gppnetwork.org",
	}})
	req.AppendHeader(sip.NewHeader("P-Asserted-Identity", "<sip:dtmd2smrsv002.ims.vodafone.de>"))

	ack, err := svc.buildRPAckMESSAGE(req, 0x21)
	if err != nil {
		t.Fatalf("buildRPAckMESSAGE: %v", err)
	}
	if got, want := ack.Recipient.String(), "sip:dtmd2smrsv002.ims.vodafone.de"; got != want {
		t.Fatalf("RP-ACK Request-URI=%q want %q", got, want)
	}
	if from := req.From(); from == nil || ack.Recipient.Host == from.Address.Host {
		t.Fatalf("RP-ACK fell back to generic From: recipient=%s From=%v", ack.Recipient.String(), from)
	}
}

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

func TestServiceHandleInboundMESSAGEUpdatesDeliveryFromStatusReport(t *testing.T) {
	store := &fakeDeliveryStore{
		createdID: "msg-out",
		state:     "pending",
		parts: []messaging.DeliveryPartStatus{{
			PartNo: 1,
			CallID: "out-call-1",
			RPMR:   0x42,
			State:  "pending",
		}},
	}
	dispatch := &fakeDispatcher{}
	svc := NewService(Config{
		DeviceID:      "dev-1",
		IMSI:          "001010123456789",
		DeliveryStore: store,
		Dispatch:      dispatch,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
		Now: func() time.Time { return time.Unix(400, 0) },
	})
	setRegistrationStateForTest(svc, true, true, false)

	req := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x44, statusReportTPDUForTest(0x00), "+15551239999"), "report-call-1")
	req.AppendHeader(sip.NewHeader("In-Reply-To", "out-call-1"))

	out, err := svc.HandleInboundMESSAGE(context.Background(), req)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE: %v", err)
	}
	if out.Kind != "status-report" || out.Report.MessageRef != 0x42 || out.DeliveryState != "acked" {
		t.Fatalf("out=%+v", out)
	}
	if store.state != "acked" || len(store.reports) != 1 || store.reports[0].State != "acked" || store.reports[0].RPMR != 0x42 {
		t.Fatalf("store state=%q reports=%+v", store.state, store.reports)
	}
	if len(dispatch.events) != 1 || dispatch.events[0].Type() != eventhost.EventTypeSMSReady {
		t.Fatalf("events=%+v", dispatch.events)
	}
	if out.AckRequest == nil || !bytes.Equal(out.AckRequest.Body(), smscodec.BuildRPAck(0x44)) {
		t.Fatalf("ack=%v body=% x", out.AckRequest, out.AckRequest.Body())
	}
}

func TestServiceHandleInboundMESSAGEMapsStatusReportTPStatus(t *testing.T) {
	tests := []struct {
		name    string
		status  byte
		class   smscodec.TPStatusClass
		state   string
		cause   int
		errText string
		final   bool
	}{
		{
			name:    "still-trying",
			status:  0x20,
			class:   smscodec.TPStatusClassTemporaryErrorStillTrying,
			state:   "pending",
			cause:   0x20,
			errText: "congestion",
			final:   false,
		},
		{
			name:    "permanent",
			status:  0x46,
			class:   smscodec.TPStatusClassPermanentError,
			state:   "failed",
			cause:   0x46,
			errText: "validity period expired",
			final:   true,
		},
		{
			name:    "temporary-no-more-attempts",
			status:  0x61,
			class:   smscodec.TPStatusClassTemporaryError,
			state:   "failed",
			cause:   0x61,
			errText: "not making any more transfer attempts",
			final:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &fakeDeliveryStore{
				createdID: "msg-out-" + tt.name,
				state:     "pending",
				parts: []messaging.DeliveryPartStatus{{
					PartNo: 1,
					CallID: "out-call-" + tt.name,
					RPMR:   0x42,
					State:  "pending",
				}},
			}
			svc := NewService(Config{
				DeviceID:      "dev-1",
				IMSI:          "001010123456789",
				DeliveryStore: store,
				SIP: SIPMessageConfig{
					Domain:    "ims.example",
					LocalHost: "192.0.2.10",
				},
				Now: func() time.Time { return time.Unix(410, 0) },
			})
			req := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x45, statusReportTPDUForTest(tt.status), "+15551239999"), "report-call-"+tt.name)
			req.AppendHeader(sip.NewHeader("In-Reply-To", "out-call-"+tt.name))

			out, err := svc.HandleInboundMESSAGE(context.Background(), req)
			if err != nil {
				t.Fatalf("HandleInboundMESSAGE: %v", err)
			}
			if out.Kind != "status-report" || out.DeliveryState != tt.state {
				t.Fatalf("out=%+v", out)
			}
			if out.Report.Status != tt.status || out.Report.StatusClass != tt.class || out.Report.DeliveryState != tt.state || out.Report.Final != tt.final {
				t.Fatalf("report=%+v", out.Report)
			}
			if len(store.reports) != 1 {
				t.Fatalf("reports=%+v", store.reports)
			}
			report := store.reports[0]
			if report.State != tt.state || report.RPCause != tt.cause {
				t.Fatalf("stored report=%+v", report)
			}
			if !strings.Contains(report.ErrorText, tt.errText) {
				t.Fatalf("stored error text=%q want contains %q", report.ErrorText, tt.errText)
			}
			if out.AckRequest == nil || !bytes.Equal(out.AckRequest.Body(), smscodec.BuildRPAck(0x45)) {
				t.Fatalf("ack=%v body=% x", out.AckRequest, out.AckRequest.Body())
			}
		})
	}
}

func TestServiceHandleInboundMESSAGEUpdatesDeliveryFromRPError(t *testing.T) {
	store := &fakeDeliveryStore{
		createdID: "msg-out",
		state:     "pending",
		parts: []messaging.DeliveryPartStatus{{
			PartNo: 1,
			CallID: "out-call-1",
			RPMR:   0x42,
			State:  "pending",
		}},
	}
	svc := NewService(Config{
		DeviceID:      "dev-1",
		DeliveryStore: store,
		Now:           func() time.Time { return time.Unix(500, 0) },
	})
	req := inboundSMSRequestForTest([]byte{smscodec.RPMessageTypeErrorMT, 0x42, 0x01, 0x9c}, "err-call-1")
	req.AppendHeader(sip.NewHeader("In-Reply-To", "out-call-1"))

	out, err := svc.HandleInboundMESSAGE(context.Background(), req)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE: %v", err)
	}
	if out.Kind != "rp-error" || out.MessageRef != 0x42 {
		t.Fatalf("out=%+v", out)
	}
	if store.state != "failed" || len(store.reports) != 1 || store.reports[0].State != "failed" || store.reports[0].RPCause != 28 {
		t.Fatalf("store state=%q reports=%+v", store.state, store.reports)
	}
}

func TestServiceHandleInboundMESSAGEReassemblesConcatSMSAndDedups(t *testing.T) {
	dispatch := &fakeDispatcher{}
	ackTx := &smsSIPTransport{
		handler: func(req *sip.Request) (*sip.Response, error) {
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
		Now: func() time.Time { return time.Unix(600, 0) },
	})
	setRegistrationStateForTest(svc, true, true, false)

	text := strings.Repeat("long inbound sms ", 18)
	tpdus := buildDeliverTPDUsForTest(t, "+15551230000", text)
	if len(tpdus) < 2 {
		t.Fatalf("expected concat deliver parts, got %d", len(tpdus))
	}

	second := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x51, tpdus[1], "+15551239999"), "frag-call-2")
	out, err := svc.HandleInboundMESSAGE(context.Background(), second)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE second: %v", err)
	}
	if out.Kind != "fragment" || out.Content.DisplayText() != "" {
		t.Fatalf("second out=%+v", out)
	}
	if len(dispatch.events) != 1 || dispatch.events[0].Type() != eventhost.EventTypeSMSReady {
		t.Fatalf("events after second=%+v", dispatch.events)
	}
	if len(ackTx.requests) != 1 || !bytes.Equal(ackTx.requests[0].Body(), smscodec.BuildRPAck(0x51)) {
		t.Fatalf("second ack requests=%d", len(ackTx.requests))
	}

	duplicateSecond := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x52, tpdus[1], "+15551239999"), "frag-call-2-dup")
	out, err = svc.HandleInboundMESSAGE(context.Background(), duplicateSecond)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE duplicate second: %v", err)
	}
	if out.Kind != "fragment" || len(dispatch.events) != 1 {
		t.Fatalf("duplicate out=%+v events=%+v", out, dispatch.events)
	}
	if len(ackTx.requests) != 2 || !bytes.Equal(ackTx.requests[1].Body(), smscodec.BuildRPAck(0x52)) {
		t.Fatalf("duplicate ack requests=%d", len(ackTx.requests))
	}

	first := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x53, tpdus[0], "+15551239999"), "frag-call-1")
	out, err = svc.HandleInboundMESSAGE(context.Background(), first)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE first: %v", err)
	}
	if out.Kind != "rp-data" || out.Content.DisplayText() != text || out.Sender != "+15551230000" {
		t.Fatalf("assembled out=%+v want %q", out, text)
	}
	if len(dispatch.events) != 2 || dispatch.events[1].Type() != eventhost.EventTypeSMSReceived {
		t.Fatalf("events after assemble=%+v", dispatch.events)
	}
	received := dispatch.events[1].(eventhost.SMSReceived)
	if received.Content.DisplayText() != text || received.Sender != "+15551230000" {
		t.Fatalf("received=%+v", received)
	}
	if len(ackTx.requests) != 3 || !bytes.Equal(ackTx.requests[2].Body(), smscodec.BuildRPAck(0x53)) {
		t.Fatalf("first ack requests=%d", len(ackTx.requests))
	}

	lateDuplicate := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x54, tpdus[0], "+15551239999"), "frag-call-late")
	out, err = svc.HandleInboundMESSAGE(context.Background(), lateDuplicate)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE late duplicate: %v", err)
	}
	if out.Kind != "fragment" || len(dispatch.events) != 2 {
		t.Fatalf("late duplicate out=%+v events=%+v", out, dispatch.events)
	}
	if len(ackTx.requests) != 4 || !bytes.Equal(ackTx.requests[3].Body(), smscodec.BuildRPAck(0x54)) {
		t.Fatalf("late duplicate ack requests=%d", len(ackTx.requests))
	}
}

func TestServiceFragmentCleanupDegradesIncompleteAndCountsLateOrphan(t *testing.T) {
	dispatch := &fakeDispatcher{}
	ackTx := &smsSIPTransport{
		handler: func(req *sip.Request) (*sip.Response, error) {
			return sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", nil), nil
		},
	}
	now := time.Unix(700, 0)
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
		Now: func() time.Time { return now },
	})
	setRegistrationStateForTest(svc, true, true, false)

	text := strings.Repeat("fragment timeout degrade ", 12)
	tpdus := buildDeliverTPDUsForTest(t, "+15551230000", text)
	if len(tpdus) < 2 {
		t.Fatalf("expected concat deliver parts, got %d", len(tpdus))
	}
	secondMessage, err := smscodec.DecodeDeliverTPDU(tpdus[1])
	if err != nil {
		t.Fatalf("DecodeDeliverTPDU second: %v", err)
	}

	second := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x61, tpdus[1], "+15551239999"), "frag-timeout-2")
	out, err := svc.HandleInboundMESSAGE(context.Background(), second)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE second: %v", err)
	}
	if out.Kind != "fragment" {
		t.Fatalf("second out=%+v", out)
	}
	if len(dispatch.snapshot()) != 1 || dispatch.snapshot()[0].Type() != eventhost.EventTypeSMSReady {
		t.Fatalf("events after second=%+v", dispatch.snapshot())
	}

	now = now.Add(fragmentRecentWindow + time.Second)
	svc.cleanupExpiredFragments(fragmentRecentWindow)
	events := dispatch.snapshot()
	if len(events) != 3 {
		t.Fatalf("events after cleanup=%+v", events)
	}
	received, ok := events[1].(eventhost.SMSReceived)
	if !ok {
		t.Fatalf("event[1]=%T", events[1])
	}
	if received.Sender != "+15551230000" {
		t.Fatalf("received sender=%q", received.Sender)
	}
	receivedText := received.Content.DisplayText()
	if !strings.HasPrefix(receivedText, "[incomplete 1/") || !strings.Contains(receivedText, "missing=") || !strings.Contains(receivedText, secondMessage.Content.DisplayText()) {
		t.Fatalf("received content=%q", receivedText)
	}
	if log, ok := events[2].(eventhost.LogNotify); !ok || !strings.Contains(log.Message, "VoWiFi incomplete SMS") {
		t.Fatalf("event[2]=%T %+v", events[2], events[2])
	}

	snap := svc.fragmentAuditSnapshot()
	if got := snap["arrived_total"].(int64); got != 1 {
		t.Fatalf("arrived_total=%d", got)
	}
	if got := snap["timeout_degraded"].(int64); got != 1 {
		t.Fatalf("timeout_degraded=%d", got)
	}
	failures := snap["recent_failures"].([]fragmentAuditFailure)
	if len(failures) != 1 {
		t.Fatalf("recent_failures=%+v", failures)
	}
	if failures[0].Reason != "timeout_degraded" || failures[0].Received != 1 || failures[0].Total != secondMessage.Concat.Total || failures[0].MissingSeq == "" {
		t.Fatalf("failure=%+v concat=%+v", failures[0], secondMessage.Concat)
	}
	if len(failures[0].AckedSeq) != 1 || failures[0].AckedSeq[0] != "2" {
		t.Fatalf("acked seq=%+v", failures[0].AckedSeq)
	}

	late := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x62, tpdus[0], "+15551239999"), "frag-timeout-1-late")
	out, err = svc.HandleInboundMESSAGE(context.Background(), late)
	if err != nil {
		t.Fatalf("HandleInboundMESSAGE late: %v", err)
	}
	if out.Kind != "fragment" {
		t.Fatalf("late out=%+v", out)
	}
	events = dispatch.snapshot()
	if len(events) != 3 {
		t.Fatalf("late fragment dispatched events=%+v", events)
	}
	snap = svc.fragmentAuditSnapshot()
	if got := snap["orphan_late_fragment"].(int64); got != 1 {
		t.Fatalf("orphan_late_fragment=%d", got)
	}
	if got := snap["arrived_total"].(int64); got != 2 {
		t.Fatalf("arrived_total after late=%d", got)
	}
	if len(ackTx.requests) != 2 || !bytes.Equal(ackTx.requests[1].Body(), smscodec.BuildRPAck(0x62)) {
		t.Fatalf("late ack requests=%d", len(ackTx.requests))
	}
}

func buildDeliverTPDUForTest(t *testing.T, from, text string) []byte {
	t.Helper()
	pdus := buildDeliverTPDUsForTest(t, from, text)
	if len(pdus) != 1 {
		t.Fatalf("deliver parts=%d", len(pdus))
	}
	return pdus[0]
}

func buildDeliverTPDUsForTest(t *testing.T, from, text string) [][]byte {
	t.Helper()
	pdus, err := smspdu.Encode([]byte(text), smspdu.AsDeliver, smspdu.From(from))
	if err != nil {
		t.Fatalf("Encode deliver: %v", err)
	}
	out := make([][]byte, 0, len(pdus))
	for i := range pdus {
		b, err := pdus[i].MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary deliver: %v", err)
		}
		out = append(out, b)
	}
	return out
}

func statusReportTPDUForTest(status byte) []byte {
	return []byte{
		0x02, 0x42, 0x04, 0x91, 0x36, 0x19, 0x51, 0x50, 0x71, 0x32, 0x20,
		0x05, 0x23, 0x51, 0x40, 0x81, 0x32, 0x20, 0x05, 0x42, status,
	}
}

func buildMTRPDUForTest(t *testing.T, messageRef byte, tpdu []byte, originator string) []byte {
	t.Helper()
	addr, err := smscodec.EncodeAddress(originator)
	if err != nil {
		t.Fatalf("EncodeAddress: %v", err)
	}
	if len(tpdu) > 255 {
		t.Fatalf("TPDU too large: %d", len(tpdu))
	}
	out := []byte{smscodec.RPMessageTypeDataMT, messageRef}
	out = append(out, addr...)
	out = append(out, 0)
	out = append(out, byte(len(tpdu)))
	out = append(out, tpdu...)
	return out
}

func inboundSMSRequestForTest(body []byte, callID string) *sip.Request {
	req := sip.NewRequest(sip.MESSAGE, sip.Uri{Scheme: "sip", User: "001010123456789", Host: "ims.example"})
	req.SetTransport("UDP")
	req.AppendHeader(&sip.FromHeader{Address: sip.Uri{Scheme: "sip", User: "smsc", Host: "ims.example"}})
	req.AppendHeader(&sip.ToHeader{Address: sip.Uri{Scheme: "sip", User: "001010123456789", Host: "ims.example"}})
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = "in-call"
	}
	callIDHeader := sip.CallIDHeader(callID)
	req.AppendHeader(&callIDHeader)
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: sip.MESSAGE})
	req.AppendHeader(sip.NewHeader("Content-Type", smsContentType))
	req.SetBody(body)
	return req
}
