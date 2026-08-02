package ims

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/smscodec"
	smspdu "github.com/warthog618/sms"
)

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
