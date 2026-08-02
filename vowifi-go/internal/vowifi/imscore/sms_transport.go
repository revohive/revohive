package imscore

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
)

type sipSMSTransport struct {
	svc *Service
}

func (t sipSMSTransport) SendSMSRPData(ctx context.Context, msg OutboundSMSMessage) (SMSPartResult, error) {
	if t.svc == nil || t.svc.sipTx == nil {
		return SMSPartResult{}, ErrNoSIPTransport
	}
	req := msg.SIPRequest
	if req == nil {
		var err error
		req, err = t.svc.buildOutboundMESSAGE(msg)
		if err != nil {
			return SMSPartResult{}, err
		}
	}
	res, err := t.svc.sipTx.Do(ctx, req)
	if err != nil {
		return SMSPartResult{}, err
	}
	if res == nil {
		return SMSPartResult{}, errors.New("IMS MESSAGE empty response")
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
	if s == nil || s.dispatch == nil {
		return
	}
	if s.smsReady.Swap(true) {
		return
	}
	s.dispatch.Dispatch(ctx, eventhost.SMSReady{
		DevID: s.deviceID,
		IMSI:  s.imsi,
		Time:  s.now(),
	})
}
