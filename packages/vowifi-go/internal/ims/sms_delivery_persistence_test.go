package ims

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/smscodec"
)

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
