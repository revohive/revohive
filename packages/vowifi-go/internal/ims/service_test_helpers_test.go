package ims

import (
	"context"
	"sync"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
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
