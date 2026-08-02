package imscore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/smscodec"
	smspdu "github.com/warthog618/sms"
)

type fakeSMSTransport struct {
	sent []OutboundSMSMessage
	err  error
}

func (f *fakeSMSTransport) SendSMSRPData(_ context.Context, msg OutboundSMSMessage) (SMSPartResult, error) {
	f.sent = append(f.sent, msg)
	if f.err != nil {
		return SMSPartResult{}, f.err
	}
	return SMSPartResult{CallID: msg.CallID, SIPCode: 202}, nil
}

type fakeDeliveryStore struct {
	createdID string
	state     string
	lastError string
	parts     []messaging.DeliveryPartStatus
	reports   []messaging.DeliveryPartStatus
	createErr error
	applyErr  error
}

func (f *fakeDeliveryStore) CreateSMSDelivery(draft messaging.DeliveryDraft) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.createdID = draft.MessageID
	f.state = "pending"
	f.parts = make([]messaging.DeliveryPartStatus, 0, len(draft.Parts))
	for _, part := range draft.Parts {
		f.parts = append(f.parts, messaging.DeliveryPartStatus{
			PartNo:    part.PartNo,
			CallID:    part.CallID,
			RPMR:      part.RPMR,
			State:     "pending",
			SentAt:    part.SentAt,
			CreatedAt: draft.CreatedAt,
			UpdatedAt: draft.CreatedAt,
		})
	}
	return nil
}

func (f *fakeDeliveryStore) ApplySMSDeliveryPartReport(report messaging.DeliveryPartReport) (messaging.DeliveryPartMatch, error) {
	if f.applyErr != nil {
		return messaging.DeliveryPartMatch{}, f.applyErr
	}
	status := messaging.DeliveryPartStatus{
		InReplyTo: report.InReplyTo,
		CallID:    report.CallID,
		RPMR:      report.RPMR,
		State:     report.State,
		SIPCode:   report.SIPCode,
		RPCause:   report.RPCause,
		ErrorText: report.ErrorText,
		UpdatedAt: report.At,
	}
	f.reports = append(f.reports, status)
	for i := range f.parts {
		matchesExact := report.MessageID != "" && report.PartNo > 0 && report.MessageID == f.createdID && report.PartNo == f.parts[i].PartNo
		matchesCorrelation := report.MessageID == "" && ((report.InReplyTo != "" && f.parts[i].CallID == report.InReplyTo) || (report.CallID != "" && f.parts[i].CallID == report.CallID) || f.parts[i].RPMR == report.RPMR)
		if matchesExact || matchesCorrelation {
			f.parts[i].State = report.State
			f.parts[i].SIPCode = report.SIPCode
			f.parts[i].RPCause = report.RPCause
			f.parts[i].ErrorText = report.ErrorText
			f.parts[i].UpdatedAt = report.At
			f.recompute()
			return messaging.DeliveryPartMatch{MessageID: f.createdID, PartNo: f.parts[i].PartNo, State: report.State}, nil
		}
	}
	return messaging.DeliveryPartMatch{}, nil
}

func (f *fakeDeliveryStore) recompute() {
	acked := 0
	hasUnknown := false
	unknownError := ""
	for _, p := range f.parts {
		if p.State == "failed" || p.State == "timeout" {
			f.state = "failed"
			f.lastError = p.ErrorText
			return
		}
		if p.State == "acked" {
			acked++
		}
		if p.State == "unknown" {
			hasUnknown = true
			unknownError = p.ErrorText
		}
	}
	if hasUnknown {
		f.state = "unknown"
		f.lastError = unknownError
	} else if len(f.parts) > 0 && acked == len(f.parts) {
		f.state = "acked"
	} else if acked > 0 {
		f.state = "partial_ack"
	} else {
		f.state = "pending"
	}
}

func (f *fakeDeliveryStore) GetSMSDeliveryStatus(messageID string) (*messaging.DeliveryStatus, error) {
	if messageID != f.createdID {
		return nil, messaging.ErrDeliveryNotFound
	}
	return &messaging.DeliveryStatus{MessageID: messageID, State: f.state, LastError: f.lastError, Parts: f.parts}, nil
}

type fakeDispatcher struct {
	mu     sync.Mutex
	events []eventhost.Event
}

func (f *fakeDispatcher) Dispatch(_ context.Context, e eventhost.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
}

func (f *fakeDispatcher) snapshot() []eventhost.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]eventhost.Event(nil), f.events...)
}

type smsSIPTransport struct {
	requests []*sip.Request
	handler  func(*sip.Request) (*sip.Response, error)
}

func (t *smsSIPTransport) Do(_ context.Context, req *sip.Request) (*sip.Response, error) {
	t.requests = append(t.requests, req)
	if t.handler != nil {
		return t.handler(req)
	}
	return sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", nil), nil
}

func TestServiceSendSMSWithOptionsBuildsRPDataAndUpdatesStore(t *testing.T) {
	tx := &fakeSMSTransport{}
	store := &fakeDeliveryStore{}
	dispatch := &fakeDispatcher{}
	svc := NewService(Config{
		DeviceID:      "dev-1",
		IMSI:          "001010123456789",
		SMSC:          "+15550009999",
		DeliveryStore: store,
		Dispatch:      dispatch,
		SMSTransport:  tx,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			IMEI:      "356938031234561",
			LocalHost: "192.0.2.10",
		},
		NewMessageID: func() string { return "msg-1" },
		Now:          func() time.Time { return time.Unix(100, 0) },
	})

	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if err != nil {
		t.Fatalf("SendSMSWithOptions: %v", err)
	}
	if out.MessageID != "msg-1" || out.PartsTotal != 1 || out.DeliveryState != "pending" {
		t.Fatalf("outcome=%+v", out)
	}
	if len(tx.sent) != 1 {
		t.Fatalf("sent parts=%d", len(tx.sent))
	}
	if tx.sent[0].SIPRequest == nil || !strings.Contains(tx.sent[0].SIPRequest.String(), "Content-Type: application/vnd.3gpp.sms") {
		t.Fatalf("SIPRequest=%v", tx.sent[0].SIPRequest)
	}
	parsed, err := smscodec.ParseRPDataWithAddresses(tx.sent[0].RPDU)
	if err != nil {
		t.Fatalf("ParseRPDataWithAddresses: %v", err)
	}
	if parsed.Destination != "+15550009999" || len(parsed.UserData) == 0 {
		t.Fatalf("parsed RPDU=%+v", parsed)
	}
	submit, err := smspdu.Unmarshal(parsed.UserData, smspdu.AsMO)
	if err != nil {
		t.Fatalf("Unmarshal submit TPDU: %v", err)
	}
	if got := submit.DA.Number(); got != "+12345" {
		t.Fatalf("TPDU destination=%q want final recipient", got)
	}
	if got := tx.sent[0].SIPRequest.Recipient.String(); got != "sip:+15550009999@ims.example;user=phone" {
		t.Fatalf("SIP request URI=%q want SMSC route", got)
	}
	if store.createdID != "msg-1" || len(store.parts) != 1 || store.parts[0].State != "pending" {
		t.Fatalf("store=%+v parts=%+v", store, store.parts)
	}
	if len(dispatch.events) != 1 || dispatch.events[0].Type() != eventhost.EventTypeSMSSent {
		t.Fatalf("events=%+v", dispatch.events)
	}
}

func TestServiceSendSMSNormalizesNationalRecipientBeforeBuildingTPDU(t *testing.T) {
	tx := &fakeSMSTransport{}
	svc := NewService(Config{
		IMSI:         "262021234567890",
		SMSC:         "+491722270333",
		SMSTransport: tx,
		SIP: SIPMessageConfig{
			Domain:    "ims.mnc002.mcc262.3gppnetwork.org",
			MCC:       "262",
			MNC:       "02",
			LocalHost: "192.0.2.10",
		},
	})

	if _, err := svc.SendSMSWithOptions(context.Background(), "+01791630341", "hello", messaging.SendOptions{}); err != nil {
		t.Fatalf("SendSMSWithOptions: %v", err)
	}
	if len(tx.sent) != 1 {
		t.Fatalf("sent parts=%d", len(tx.sent))
	}
	submit, err := smspdu.Unmarshal(tx.sent[0].TPDU, smspdu.AsMO)
	if err != nil {
		t.Fatalf("Unmarshal submit TPDU: %v", err)
	}
	if got := submit.DA.Number(); got != "+491791630341" {
		t.Fatalf("TPDU destination=%q want +491791630341", got)
	}
	if got := tx.sent[0].To; got != "+491791630341" {
		t.Fatalf("outbound message target=%q want +491791630341", got)
	}
	parsed, err := smscodec.ParseRPDataWithAddresses(tx.sent[0].RPDU)
	if err != nil {
		t.Fatalf("ParseRPDataWithAddresses: %v", err)
	}
	if parsed.Destination != "+491722270333" {
		t.Fatalf("RP-DATA destination=%q want SMSC", parsed.Destination)
	}
}

func TestServiceSendSMSRequiresTransportAndMarksFailure(t *testing.T) {
	store := &fakeDeliveryStore{}
	svc := NewService(Config{
		DeliveryStore: store,
		SMSTransport:  &fakeSMSTransport{err: errors.New("sip failed")},
		SMSC:          "+15550009999",
		NewMessageID:  func() string { return "msg-fail" },
	})
	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if err == nil {
		t.Fatal("SendSMSWithOptions err=nil")
	}
	if out.MessageID != "msg-fail" || out.PartsTotal != 1 || out.DeliveryState != "failed" {
		t.Fatalf("failure outcome=%+v", out)
	}
	if store.state != "failed" || store.lastError != "sip failed" {
		t.Fatalf("store state=%q lastError=%q", store.state, store.lastError)
	}
	if len(store.parts) != 1 || store.parts[0].State != "failed" {
		t.Fatalf("parts=%+v", store.parts)
	}

	svc = NewService(Config{})
	if _, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{}); !errors.Is(err, ErrNoTransport) {
		t.Fatalf("no transport err=%v", err)
	}
}

func TestServiceSendSMSCreatesAllPartsBeforeFirstMultipartSend(t *testing.T) {
	store := &fakeDeliveryStore{}
	tx := &fakeSMSTransport{err: errors.New("first part failed")}
	svc := NewService(Config{
		DeliveryStore: store,
		SMSTransport:  tx,
		SMSC:          "+15550009999",
		NewMessageID:  func() string { return "msg-multipart-fail" },
	})
	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", strings.Repeat("multipart ", 80), messaging.SendOptions{})
	if err == nil || !strings.Contains(err.Error(), "first part failed") {
		t.Fatalf("err=%v", err)
	}
	if out.MessageID != "msg-multipart-fail" || out.PartsTotal < 2 || out.DeliveryState != "failed" {
		t.Fatalf("outcome=%+v", out)
	}
	if len(store.parts) != out.PartsTotal {
		t.Fatalf("stored parts=%d want %d", len(store.parts), out.PartsTotal)
	}
	if store.parts[0].State != "failed" {
		t.Fatalf("first part=%+v", store.parts[0])
	}
	for _, part := range store.parts[1:] {
		if part.State != "pending" {
			t.Fatalf("unsent part=%+v want pending", part)
		}
	}
}

func TestServiceSendSMSWithSIPTransportHandlesRPACK(t *testing.T) {
	store := &fakeDeliveryStore{}
	dispatch := &fakeDispatcher{}
	tx := &smsSIPTransport{
		handler: func(req *sip.Request) (*sip.Response, error) {
			class := smscodec.ClassifyRPDU(req.Body())
			res := sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", []byte(fmt.Sprintf("03%02x", class.MessageRef)))
			return res, nil
		},
	}
	svc := NewService(Config{
		DeviceID:      "dev-1",
		IMSI:          "001010123456789",
		SMSC:          "+15550009999",
		DeliveryStore: store,
		Dispatch:      dispatch,
		SIPTransport:  tx,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			IMEI:      "356938031234561",
			LocalHost: "192.0.2.10",
			LocalPort: 5060,
			Transport: "udp",
		},
		NewMessageID: func() string { return "msg-sip" },
		Now:          func() time.Time { return time.Unix(200, 0) },
	})
	setRegistrationStateForTest(svc, true, true, false)

	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if err != nil {
		t.Fatalf("SendSMSWithOptions: %v", err)
	}
	if out.MessageID != "msg-sip" || out.PartsTotal != 1 || out.DeliveryState != "acked" {
		t.Fatalf("outcome=%+v", out)
	}
	if len(tx.requests) != 1 {
		t.Fatalf("requests=%d", len(tx.requests))
	}
	req := tx.requests[0]
	if req.Method != sip.MESSAGE {
		t.Fatalf("method=%s", req.Method)
	}
	if ct := req.GetHeader("Content-Type"); ct == nil || ct.Value() != smsContentType {
		t.Fatalf("Content-Type=%v", ct)
	}
	if len(req.Body()) == 0 || smscodec.ClassifyRPDU(req.Body()).Name != "rp-data" {
		t.Fatalf("request body=% x", req.Body())
	}
	if store.state != "acked" || len(store.reports) != 1 || store.reports[0].State != "acked" || store.reports[0].SIPCode != sip.StatusAccepted {
		t.Fatalf("store state=%q reports=%+v", store.state, store.reports)
	}
	if len(dispatch.events) != 2 || dispatch.events[0].Type() != eventhost.EventTypeSMSReady || dispatch.events[1].Type() != eventhost.EventTypeSMSSent {
		t.Fatalf("events=%+v", dispatch.events)
	}
}

func TestServiceSendSMSWithSIPTransportWaitsForIndependentRPACK(t *testing.T) {
	store := &fakeDeliveryStore{}
	dispatch := &fakeDispatcher{}
	var svc *Service
	tx := &smsSIPTransport{
		handler: func(req *sip.Request) (*sip.Response, error) {
			class := smscodec.ClassifyRPDU(req.Body())
			callID := firstHeaderValue(req, "Call-ID")
			go func() {
				report := inboundSMSRequestForTest([]byte{smscodec.RPMessageTypeAckMT, class.MessageRef}, "rp-ack-call")
				report.AppendHeader(sip.NewHeader("In-Reply-To", callID))
				_, _ = svc.HandleInboundMESSAGE(context.Background(), report)
			}()
			return sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", nil), nil
		},
	}
	svc = NewService(Config{
		DeviceID:            "dev-1",
		IMSI:                "001010123456789",
		SMSC:                "+15550009999",
		DeliveryStore:       store,
		Dispatch:            dispatch,
		SIPTransport:        tx,
		SubmitReportTimeout: time.Second,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			IMEI:      "356938031234561",
			LocalHost: "192.0.2.10",
			LocalPort: 5060,
			Transport: "udp",
		},
		NewMessageID: func() string { return "msg-independent-ack" },
		Now:          func() time.Time { return time.Unix(210, 0) },
	})
	setRegistrationStateForTest(svc, true, true, false)

	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if err != nil {
		t.Fatalf("SendSMSWithOptions: %v", err)
	}
	if out.MessageID != "msg-independent-ack" || out.DeliveryState != "acked" {
		t.Fatalf("outcome=%+v", out)
	}
	if store.state != "acked" || len(store.reports) != 1 || store.reports[0].State != "acked" || store.reports[0].InReplyTo != store.parts[0].CallID {
		t.Fatalf("store state=%q reports=%+v", store.state, store.reports)
	}
	if len(dispatch.events) != 2 || dispatch.events[0].Type() != eventhost.EventTypeSMSReady || dispatch.events[1].Type() != eventhost.EventTypeSMSSent {
		t.Fatalf("events=%+v", dispatch.events)
	}
}

func TestServiceSendSMSWithSIPTransportWaitsForIndependentRPError(t *testing.T) {
	store := &fakeDeliveryStore{}
	var svc *Service
	tx := &smsSIPTransport{
		handler: func(req *sip.Request) (*sip.Response, error) {
			class := smscodec.ClassifyRPDU(req.Body())
			callID := firstHeaderValue(req, "Call-ID")
			go func() {
				report := inboundSMSRequestForTest([]byte{smscodec.RPMessageTypeErrorMT, class.MessageRef, 0x01, 0x9c}, "rp-error-call")
				report.AppendHeader(sip.NewHeader("In-Reply-To", callID))
				_, _ = svc.HandleInboundMESSAGE(context.Background(), report)
			}()
			return sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", nil), nil
		},
	}
	svc = NewService(Config{
		DeviceID:            "dev-1",
		IMSI:                "001010123456789",
		SMSC:                "+15550009999",
		DeliveryStore:       store,
		SIPTransport:        tx,
		SubmitReportTimeout: time.Second,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
		NewMessageID: func() string { return "msg-independent-error" },
	})
	setRegistrationStateForTest(svc, true, true, false)

	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if err == nil || !strings.Contains(err.Error(), "RP-ERROR cause 28") {
		t.Fatalf("err=%v", err)
	}
	if out.MessageID != "msg-independent-error" || out.PartsTotal != 1 || out.DeliveryState != "failed" {
		t.Fatalf("failure outcome=%+v", out)
	}
	if store.state != "failed" || !strings.Contains(store.lastError, "RP-ERROR cause 28") {
		t.Fatalf("store state=%q lastError=%q", store.state, store.lastError)
	}
	if len(store.reports) != 1 || store.reports[0].State != "failed" || store.reports[0].RPCause != 28 {
		t.Fatalf("reports=%+v", store.reports)
	}
}

func TestServiceSendSMSWithSIPTransportTimesOutWaitingForSubmitReport(t *testing.T) {
	store := &fakeDeliveryStore{}
	dispatch := &fakeDispatcher{}
	tx := &smsSIPTransport{
		handler: func(req *sip.Request) (*sip.Response, error) {
			return sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", nil), nil
		},
	}
	svc := NewService(Config{
		DeviceID:            "dev-1",
		IMSI:                "001010123456789",
		SMSC:                "+15550009999",
		DeliveryStore:       store,
		Dispatch:            dispatch,
		SIPTransport:        tx,
		SubmitReportTimeout: 10 * time.Millisecond,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
		NewMessageID: func() string { return "msg-submit-timeout" },
	})
	setRegistrationStateForTest(svc, true, true, false)

	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if !errors.Is(err, ErrSubmitReportTimeout) {
		t.Fatalf("err=%v", err)
	}
	if out.MessageID != "msg-submit-timeout" || out.PartsTotal != 1 || out.DeliveryState != "failed" {
		t.Fatalf("failure outcome=%+v", out)
	}
	if store.state != "failed" || store.lastError != ErrSubmitReportTimeout.Error() {
		t.Fatalf("store state=%q lastError=%q", store.state, store.lastError)
	}
	if len(store.reports) != 1 || store.reports[0].State != "timeout" {
		t.Fatalf("reports=%+v", store.reports)
	}
	if len(dispatch.events) != 1 || dispatch.events[0].Type() != eventhost.EventTypeSMSReady {
		t.Fatalf("events=%+v", dispatch.events)
	}
}

func TestServiceSendSMSMarksTransactionErrorUnknownWithoutBlindRetry(t *testing.T) {
	store := &fakeDeliveryStore{}
	tx := &smsSIPTransport{handler: func(*sip.Request) (*sip.Response, error) {
		return nil, context.DeadlineExceeded
	}}
	svc := NewService(Config{
		DeviceID:            "dev-1",
		IMSI:                "001010123456789",
		SMSC:                "+15550009999",
		DeliveryStore:       store,
		SIPTransport:        tx,
		SubmitReportTimeout: 5 * time.Millisecond,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
		NewMessageID: func() string { return "msg-submit-unknown" },
	})
	setRegistrationStateForTest(svc, true, true, false)

	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if !errors.Is(err, ErrSMSSubmitUnknown) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v", err)
	}
	if out.MessageID != "msg-submit-unknown" || out.PartsTotal != 1 || out.DeliveryState != "unknown" {
		t.Fatalf("outcome=%+v", out)
	}
	if len(tx.requests) != 1 {
		t.Fatalf("MESSAGE attempts=%d want 1", len(tx.requests))
	}
	if store.state != "unknown" || len(store.parts) != 1 || store.parts[0].State != "unknown" {
		t.Fatalf("store state=%q parts=%+v", store.state, store.parts)
	}
}

func TestServiceSendSMSCanResolveUnknownTransactionFromIndependentRPACK(t *testing.T) {
	store := &fakeDeliveryStore{}
	var svc *Service
	tx := &smsSIPTransport{handler: func(req *sip.Request) (*sip.Response, error) {
		class := smscodec.ClassifyRPDU(req.Body())
		callID := firstHeaderValue(req, "Call-ID")
		go func() {
			report := inboundSMSRequestForTest([]byte{smscodec.RPMessageTypeAckMT, class.MessageRef}, "rp-ack-after-tx-error")
			report.AppendHeader(sip.NewHeader("In-Reply-To", callID))
			_, _ = svc.HandleInboundMESSAGE(context.Background(), report)
		}()
		return nil, context.DeadlineExceeded
	}}
	svc = NewService(Config{
		DeviceID:            "dev-1",
		IMSI:                "001010123456789",
		SMSC:                "+15550009999",
		DeliveryStore:       store,
		SIPTransport:        tx,
		SubmitReportTimeout: time.Second,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
		NewMessageID: func() string { return "msg-submit-late-ack" },
	})
	setRegistrationStateForTest(svc, true, true, false)

	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if err != nil {
		t.Fatalf("SendSMSWithOptions: %v", err)
	}
	if out.MessageID != "msg-submit-late-ack" || out.DeliveryState != "acked" {
		t.Fatalf("outcome=%+v", out)
	}
	if len(tx.requests) != 1 || store.state != "acked" || len(store.parts) != 1 || store.parts[0].State != "acked" {
		t.Fatalf("requests=%d store state=%q parts=%+v", len(tx.requests), store.state, store.parts)
	}
}

func TestServiceSendSMSMarksPreflightNotSentFailureDefinitive(t *testing.T) {
	store := &fakeDeliveryStore{}
	tx := &smsSIPTransport{handler: func(*sip.Request) (*sip.Response, error) {
		return nil, sipRequestNotSent(errors.New("protected flow unavailable"))
	}}
	svc := NewService(Config{
		DeviceID:      "dev-1",
		IMSI:          "001010123456789",
		SMSC:          "+15550009999",
		DeliveryStore: store,
		SIPTransport:  tx,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
		NewMessageID: func() string { return "msg-submit-not-sent" },
	})
	setRegistrationStateForTest(svc, true, true, false)

	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if !errors.Is(err, ErrSIPRequestNotSent) || errors.Is(err, ErrSMSSubmitUnknown) {
		t.Fatalf("err=%v", err)
	}
	if out.MessageID != "msg-submit-not-sent" || out.DeliveryState != "failed" {
		t.Fatalf("outcome=%+v", out)
	}
	if len(tx.requests) != 1 || store.state != "failed" || store.parts[0].State != "failed" {
		t.Fatalf("requests=%d store state=%q parts=%+v", len(tx.requests), store.state, store.parts)
	}
}

func TestServiceSendSMSWithSIPTransportHandlesRPError(t *testing.T) {
	store := &fakeDeliveryStore{}
	tx := &smsSIPTransport{
		handler: func(req *sip.Request) (*sip.Response, error) {
			return sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", []byte{smscodec.RPMessageTypeErrorMT, 0, 1, 28}), nil
		},
	}
	svc := NewService(Config{
		DeviceID:      "dev-1",
		IMSI:          "001010123456789",
		SMSC:          "+15550009999",
		DeliveryStore: store,
		SIPTransport:  tx,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
		NewMessageID: func() string { return "msg-error" },
	})
	setRegistrationStateForTest(svc, true, true, false)

	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if err == nil || !strings.Contains(err.Error(), "RP-ERROR cause 28") {
		t.Fatalf("err=%v", err)
	}
	if out.MessageID != "msg-error" || out.PartsTotal != 1 || out.DeliveryState != "failed" {
		t.Fatalf("failure outcome=%+v", out)
	}
	if store.state != "failed" || !strings.Contains(store.lastError, "RP-ERROR cause 28") {
		t.Fatalf("store state=%q lastError=%q", store.state, store.lastError)
	}
	if len(store.reports) != 1 || store.reports[0].State != "failed" || store.reports[0].RPCause != 28 {
		t.Fatalf("reports=%+v", store.reports)
	}
}

func TestServiceSendSMSReturnsIdentityWhenAtomicDeliveryCreateFails(t *testing.T) {
	store := &fakeDeliveryStore{createErr: errors.New("database unavailable")}
	tx := &fakeSMSTransport{}
	svc := NewService(Config{
		SMSC:          "+15550009999",
		DeliveryStore: store,
		SMSTransport:  tx,
		NewMessageID:  func() string { return "msg-create-failure" },
	})
	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if err == nil || !strings.Contains(err.Error(), "create SMS delivery") {
		t.Fatalf("err=%v", err)
	}
	if out.MessageID != "msg-create-failure" || out.PartsTotal != 1 || out.DeliveryState != "failed" {
		t.Fatalf("failure outcome=%+v", out)
	}
	if len(tx.sent) != 0 {
		t.Fatalf("transport sent %d parts before atomic delivery creation", len(tx.sent))
	}
}

func TestServiceSendSMSPreservesNetworkAckWhenDeliveryReportPersistenceFails(t *testing.T) {
	store := &fakeDeliveryStore{applyErr: errors.New("report write failed")}
	tx := &smsSIPTransport{handler: func(req *sip.Request) (*sip.Response, error) {
		class := smscodec.ClassifyRPDU(req.Body())
		return sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", []byte{smscodec.RPMessageTypeAckMT, class.MessageRef}), nil
	}}
	svc := NewService(Config{
		DeviceID:      "dev-1",
		IMSI:          "001010123456789",
		SMSC:          "+15550009999",
		DeliveryStore: store,
		SIPTransport:  tx,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
		NewMessageID: func() string { return "msg-report-write-failure" },
	})
	setRegistrationStateForTest(svc, true, true, false)
	out, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{})
	if err == nil || !strings.Contains(err.Error(), "persist SMS delivery part 1") {
		t.Fatalf("err=%v", err)
	}
	if out.MessageID != "msg-report-write-failure" || out.PartsTotal != 1 || out.DeliveryState != "acked" {
		t.Fatalf("network outcome=%+v", out)
	}
}

func TestServiceSendSMSWithSIPTransportRequiresRegistration(t *testing.T) {
	tx := &smsSIPTransport{}
	svc := NewService(Config{
		SIPTransport: tx,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
	})
	if _, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{}); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("err=%v", err)
	}
	if len(tx.requests) != 0 {
		t.Fatalf("unexpected requests=%d", len(tx.requests))
	}
}

func TestServiceSendSMSWithSIPTransportRequiresSMSC(t *testing.T) {
	tx := &smsSIPTransport{}
	svc := NewService(Config{
		SIPTransport: tx,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
	})
	setRegistrationStateForTest(svc, true, true, false)
	if _, err := svc.SendSMSWithOptions(context.Background(), "+12345", "hello", messaging.SendOptions{}); !errors.Is(err, ErrSMSCUnavailable) {
		t.Fatalf("err=%v", err)
	}
	if len(tx.requests) != 0 {
		t.Fatalf("unexpected requests=%d", len(tx.requests))
	}
}
