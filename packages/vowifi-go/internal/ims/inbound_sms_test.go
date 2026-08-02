package ims

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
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
