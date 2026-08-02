package ims

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/smscodec"
)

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
