package imscore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/smscodec"
	"github.com/iniwex5/vowifi-go/internal/vowifi/imsheaders"
	"github.com/iniwex5/vowifi-go/internal/vowifi/sipkit"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
)

type InboundSMSResult struct {
	Kind          string
	MessageRef    byte
	Sender        string
	Content       string
	Report        smscodec.StatusReport
	DeliveryState string
	SIPResponse   *sip.Response
	AckRequest    *sip.Request
	AckSIPCode    int
	AckError      string
}

func (s *Service) HandleInboundMESSAGE(ctx context.Context, req *sip.Request) (InboundSMSResult, error) {
	return s.handleInboundMESSAGE(ctx, req, true)
}

func (s *Service) handleInboundMESSAGEFromTransport(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	out, err := s.handleInboundMESSAGE(ctx, req, false)
	if out.AckRequest != nil {
		s.sendRPAckAsync(ctx, out.AckRequest)
	}
	return out.SIPResponse, err
}

func (s *Service) handleInboundMESSAGE(ctx context.Context, req *sip.Request, sendAckSync bool) (InboundSMSResult, error) {
	if s == nil {
		return InboundSMSResult{}, ErrNotRegistered
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if req == nil {
		return InboundSMSResult{}, errors.New("IMS inbound MESSAGE request is nil")
	}
	if req.Method != sip.MESSAGE {
		res := sip.NewResponseFromRequest(req, sip.StatusMethodNotAllowed, "Method Not Allowed", nil)
		return InboundSMSResult{Kind: "unsupported-method", SIPResponse: res}, fmt.Errorf("unsupported SIP method %s", req.Method)
	}
	if !headerContains(req, "Content-Type", smsContentType) {
		res := sip.NewResponseFromRequest(req, sip.StatusUnsupportedMediaType, "Unsupported Media Type", nil)
		return InboundSMSResult{Kind: "unsupported-media", SIPResponse: res}, fmt.Errorf("unsupported SMS content type %q", firstHeaderValue(req, "Content-Type"))
	}
	rpdu, err := smscodec.DecodeBodyMaybeHex(req.Body())
	if err != nil {
		res := sip.NewResponseFromRequest(req, sip.StatusBadRequest, "Bad Request", nil)
		return InboundSMSResult{Kind: "bad-body", SIPResponse: res}, err
	}
	class := smscodec.ClassifyRPDU(rpdu)
	switch class.Name {
	case "rp-data":
		return s.handleInboundRPData(ctx, req, rpdu, class.MessageRef, sendAckSync)
	case "rp-ack":
		out := InboundSMSResult{
			Kind:          "rp-ack",
			MessageRef:    class.MessageRef,
			DeliveryState: "acked",
			SIPResponse:   sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil),
		}
		s.markInboundDeliveryReport(req, int(class.MessageRef), "acked", sip.StatusOK, 0, "")
		return out, nil
	case "rp-error":
		errText := messaging.RPCauseText(int(class.Cause))
		out := InboundSMSResult{
			Kind:          "rp-error",
			MessageRef:    class.MessageRef,
			DeliveryState: "failed",
			SIPResponse:   sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil),
		}
		s.markInboundDeliveryReport(req, int(class.MessageRef), "failed", sip.StatusOK, int(class.Cause), errText)
		return out, nil
	default:
		res := sip.NewResponseFromRequest(req, sip.StatusBadRequest, "Bad Request", nil)
		return InboundSMSResult{Kind: "unsupported-rpdu", SIPResponse: res}, fmt.Errorf("unsupported IMS SMS RPDU type 0x%02x", class.MessageType)
	}
}

func (s *Service) handleInboundRPData(ctx context.Context, req *sip.Request, rpdu []byte, rpMR byte, sendAckSync bool) (InboundSMSResult, error) {
	parsed, err := smscodec.ParseRPDataWithAddresses(rpdu)
	if err != nil {
		res := sip.NewResponseFromRequest(req, sip.StatusBadRequest, "Bad Request", nil)
		return InboundSMSResult{Kind: "bad-rp-data", SIPResponse: res}, err
	}
	out := InboundSMSResult{
		Kind:        "rp-data",
		MessageRef:  parsed.MessageRef,
		SIPResponse: sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil),
	}
	if report, err := smscodec.ParseStatusReportTPDU(parsed.UserData); err == nil {
		state, cause, errText := statusReportDeliveryState(report.Status)
		out.Kind = "status-report"
		out.Report = report
		out.DeliveryState = state
		s.markInboundDeliveryReport(req, int(report.MessageRef), state, sip.StatusOK, cause, errText)
		s.maybeNotifySMSReady(ctx)
		s.attachRPAck(ctx, req, &out, rpMR, sendAckSync)
		return out, nil
	}

	sender, text, ts, concat, err := smscodec.DecodeDeliverTPDU(parsed.UserData)
	if err != nil {
		res := sip.NewResponseFromRequest(req, sip.StatusBadRequest, "Bad Request", nil)
		return InboundSMSResult{Kind: "bad-tpdu", SIPResponse: res}, err
	}
	if strings.TrimSpace(sender) == "" {
		sender = parsed.Originator
	}
	if ts.IsZero() {
		ts = s.now()
	}
	s.maybeNotifySMSReady(ctx)
	var fragmentAckKey string
	var fragmentAckSeq int
	if concat.IsConcat {
		assembled := s.handleSMSFragment(sender, text, concat, parsed.Originator, fragmentLocalIdentity(s, req), firstHeaderValue(req, "Call-ID"))
		fragmentAckKey = assembled.Key
		fragmentAckSeq = assembled.Seq
		if !assembled.Complete {
			out.Kind = "fragment"
			out.Sender = sender
			out.Content = ""
			s.attachRPAck(ctx, req, &out, rpMR, sendAckSync)
			s.markFragmentAcked(fragmentAckKey, fragmentAckSeq)
			return out, nil
		}
		text = assembled.Content
	}
	out.Sender = sender
	out.Content = text
	if s.dispatch != nil {
		s.dispatch.Dispatch(ctx, eventhost.SMSReceived{
			DevID:   s.deviceID,
			Sender:  sender,
			Content: text,
			Time:    ts,
		})
	}
	s.attachRPAck(ctx, req, &out, rpMR, sendAckSync)
	s.markFragmentAcked(fragmentAckKey, fragmentAckSeq)
	return out, nil
}

func (s *Service) attachRPAck(ctx context.Context, req *sip.Request, out *InboundSMSResult, rpMR byte, sendSync bool) {
	ackReq, err := s.buildRPAckMESSAGE(req, rpMR)
	if err != nil {
		return
	}
	out.AckRequest = ackReq
	if s.sipTx == nil || !sendSync {
		return
	}
	res, err := s.sendRPAckWithRetry(ctx, ackReq)
	if err != nil || res == nil {
		if err != nil {
			out.AckError = err.Error()
		}
		return
	}
	out.AckSIPCode = res.StatusCode
}

func (s *Service) sendRPAck(ctx context.Context, ackReq *sip.Request) (*sip.Response, error) {
	if s == nil || s.sipTx == nil {
		return nil, ErrNoSIPTransport
	}
	if ctx == nil {
		ctx = context.Background()
	}
	res, err := s.sipTx.Do(ctx, ackReq)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, errors.New("IMS RP-ACK empty response")
	}
	if !isPositiveSIPCode(res.StatusCode) {
		return res, fmt.Errorf("IMS RP-ACK failed: %d %s", res.StatusCode, strings.TrimSpace(res.Reason))
	}
	return res, nil
}

func (s *Service) sendRPAckWithRetry(ctx context.Context, ackReq *sip.Request) (*sip.Response, error) {
	var lastErr error
	delay := 50 * time.Millisecond
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return nil, ctx.Err()
			case <-timer.C:
			}
			delay *= 2
		}
		res, err := s.sendRPAck(ctx, ackReq)
		if err == nil {
			return res, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("IMS RP-ACK failed")
	}
	return nil, lastErr
}

func (s *Service) sendRPAckAsync(ctx context.Context, ackReq *sip.Request) {
	if s == nil || s.sipTx == nil || ackReq == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		_, _ = s.sendRPAckWithRetry(context.WithoutCancel(ctx), ackReq)
	}()
}

func (s *Service) markInboundDeliveryReport(req *sip.Request, rpMR int, state string, sipCode int, rpCause int, errText string) {
	if s == nil {
		return
	}
	inReplyTo := firstHeaderValue(req, "In-Reply-To")
	callID := firstHeaderValue(req, "Call-ID")
	var match messaging.DeliveryPartMatch
	if s.store != nil {
		match, _ = s.store.MarkSMSDeliveryPartReport(
			inReplyTo,
			callID,
			s.deviceID,
			rpMR,
			state,
			sipCode,
			rpCause,
			errText,
			s.now(),
		)
		if strings.TrimSpace(match.MessageID) != "" {
			_ = s.store.RecomputeSMSDelivery(match.MessageID, s.now())
		}
	}
	s.completePendingSMSReport(inReplyTo, callID, rpMR, state, sipCode, rpCause, errText, match)
}

func (s *Service) buildRPAckMESSAGE(inReplyTo *sip.Request, messageRef byte) (*sip.Request, error) {
	if s == nil {
		return nil, ErrNotRegistered
	}
	domain := s.domain
	if domain == "" {
		domain = defaultIMSDomain(s.mcc, s.mnc)
	}
	if domain == "" {
		return nil, fmt.Errorf("IMS domain is empty")
	}
	recipient := inboundReplyRecipient(inReplyTo, domain)
	if strings.TrimSpace(recipient.Host) == "" {
		return nil, fmt.Errorf("IMS inbound sender is empty")
	}
	fromUser := s.publicIdentityUser()
	if fromUser == "" {
		fromUser = s.imsi
	}
	if fromUser == "" {
		fromUser = "anonymous"
	}
	localHost := s.localHost
	if localHost == "" {
		localHost = "0.0.0.0"
	}
	contact := sipkit.SIPURI(fromUser, localHost)
	contactParams := sip.NewParams()
	if imei := s.imeiForSIPInstance(); imei != "" {
		contactParams.Add("+sip.instance", imsheaders.NormalizeSipInstance(imei))
	}
	contactParams.Add("+g.3gpp.smsip", "")

	headers := []sipkit.Header{
		{Name: "Content-Type", Value: smsContentType},
		{Name: "Accept-Contact", Value: "*;+g.3gpp.smsip;explicit;require"},
	}
	if callID := firstHeaderValue(inReplyTo, "Call-ID"); callID != "" {
		headers = append(headers, sipkit.Header{Name: "In-Reply-To", Value: callID})
	}
	if s.icsiRef != "" {
		headers = append(headers, sipkit.Header{Name: "P-Preferred-Service", Value: s.icsiRef})
	}
	if pani := s.pAccessNetworkInfo(); pani != "" {
		headers = append(headers, sipkit.Header{Name: "P-Access-Network-Info", Value: pani})
	}
	return sipkit.BuildIMSRequest(sipkit.IMSRequestConfig{
		Method:        sip.MESSAGE,
		RequestURI:    recipient,
		From:          sipkit.SIPURI(fromUser, domain),
		To:            recipient,
		Contact:       contact,
		ContactParams: contactParams,
		CallID:        "rp-ack-" + strings.TrimPrefix(newMessageID(), "sms-"),
		CSeq:          1,
		LocalHost:     localHost,
		LocalPort:     s.localPort,
		Transport:     s.transport,
		Headers:       headers,
		Body:          smscodec.BuildRPAck(messageRef),
	})
}

func inboundReplyRecipient(req *sip.Request, fallbackDomain string) sip.Uri {
	if req != nil {
		if h := req.From(); h != nil && strings.TrimSpace(h.Address.Host) != "" {
			return h.Address
		}
	}
	return sipkit.SIPURI("", fallbackDomain)
}

func headerContains(req *sip.Request, name, value string) bool {
	got := strings.ToLower(firstHeaderValue(req, name))
	want := strings.ToLower(strings.TrimSpace(value))
	return got != "" && strings.Contains(got, want)
}

func firstHeaderValue(req *sip.Request, name string) string {
	if req == nil {
		return ""
	}
	if h := req.GetHeader(name); h != nil {
		return strings.TrimSpace(h.Value())
	}
	return ""
}

func statusReportDeliveryState(status byte) (state string, cause int, errText string) {
	info := smscodec.MapTPStatus(status)
	cause = 0
	if info.DeliveryState != "acked" {
		cause = int(status)
	}
	return info.DeliveryState, cause, info.ReportText()
}
