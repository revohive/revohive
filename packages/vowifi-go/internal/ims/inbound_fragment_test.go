package ims

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/smscodec"
)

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
