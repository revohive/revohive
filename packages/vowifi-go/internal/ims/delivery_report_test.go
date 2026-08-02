package ims

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/smscodec"
)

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
