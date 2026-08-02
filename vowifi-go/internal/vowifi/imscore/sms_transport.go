package imscore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"go.uber.org/zap"
)

type sipSMSTransport struct {
	svc *Service
}

const outboundSMSTransactionTimeout = 1200 * time.Millisecond

func (t sipSMSTransport) SendSMSRPData(ctx context.Context, msg OutboundSMSMessage) (SMSPartResult, error) {
	if t.svc == nil || t.svc.sipTx == nil {
		return SMSPartResult{}, ErrNoSIPTransport
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return SMSPartResult{}, sipRequestNotSent(err)
	}
	req := msg.SIPRequest
	if req == nil {
		var err error
		req, err = t.svc.buildOutboundMESSAGE(msg)
		if err != nil {
			return SMSPartResult{}, err
		}
	}
	txCtx, cancel := context.WithTimeout(ctx, outboundSMSTransactionTimeout)
	defer cancel()
	res, err := t.svc.sipTx.Do(txCtx, req)
	if err != nil {
		if errors.Is(err, ErrSIPRequestNotSent) {
			return SMSPartResult{}, err
		}
		return SMSPartResult{}, smsSubmitUnknown(err)
	}
	if res == nil {
		return SMSPartResult{}, smsSubmitUnknown(errors.New("IMS MESSAGE empty response"))
	}
	out := SMSPartResult{
		CallID:  responseCallID(res, msg.CallID),
		SIPCode: res.StatusCode,
	}
	if body := res.Body(); len(body) > 0 {
		out.RPDU = append([]byte(nil), body...)
	}
	if !isPositiveSIPCode(out.SIPCode) {
		return out, fmt.Errorf("IMS MESSAGE failed: %d %s", res.StatusCode, strings.TrimSpace(res.Reason))
	}
	return out, nil
}

func responseCallID(res *sip.Response, fallback string) string {
	if res != nil {
		if h := res.GetHeader("Call-ID"); h != nil {
			if v := strings.TrimSpace(h.Value()); v != "" {
				return v
			}
		}
	}
	return strings.TrimSpace(fallback)
}

func (s *Service) maybeNotifySMSReady(ctx context.Context) {
	s.notifySMSReady(ctx, "sms_activity")
}

func (s *Service) notifySMSReady(ctx context.Context, reason string) {
	if s == nil {
		return
	}
	before, after := s.updateRegistrationState(func(state *registrationState) {
		if state.Registered && state.ContactRegistered {
			state.SMSReady = true
		}
	})
	if before.SMSReady || !after.SMSReady {
		return
	}
	s.logSMSCapabilityReady(reason)
	if s.dispatch != nil {
		s.dispatch.Dispatch(ctx, eventhost.SMSReady{
			DevID: s.deviceID,
			IMSI:  s.imsi,
			Time:  s.now(),
		})
	}
}

func (s *Service) smsReceiverReady() bool {
	if s == nil {
		return false
	}
	if strings.TrimSpace(s.smsc) == "" {
		return false
	}
	if s.smsTx != nil {
		return true
	}
	if monitor, ok := s.sipTx.(sipInboundTransportMonitor); ok {
		return monitor.InboundTransportReady()
	}
	if tx, ok := s.sipTx.(interface{ InboundAddr() string }); ok {
		return strings.TrimSpace(tx.InboundAddr()) != ""
	}
	return false
}

func (s *Service) logSMSCapabilityReady(reason string) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("IMS SMS 能力已就绪",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.String("reason", strings.TrimSpace(reason)),
		zap.Bool("receiver_ready", s.smsReceiverReady()),
		zap.Bool("smsc_present", strings.TrimSpace(s.smsc) != ""),
	)
}

func (s *Service) logSMSCapabilityPending(reason string) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("IMS SMS 能力暂未就绪",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.String("reason", strings.TrimSpace(reason)),
		zap.Bool("receiver_ready", s.smsReceiverReady()),
		zap.Bool("smsc_present", strings.TrimSpace(s.smsc) != ""),
	)
}
