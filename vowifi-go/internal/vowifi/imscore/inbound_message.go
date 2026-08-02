package imscore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/smscodec"
	"go.uber.org/zap"
)

const rpAckTransactionTimeout = 5 * time.Second

var rpAckRetrySchedule = [...]time.Duration{
	50 * time.Millisecond,
	time.Second,
	2 * time.Second,
	4 * time.Second,
}

type InboundSMSResult struct {
	Kind           string
	MessageRef     byte
	Sender         string
	Content        smscodec.Content
	Report         smscodec.StatusReport
	DeliveryState  string
	SIPResponse    *sip.Response
	AckRequest     *sip.Request
	AckSIPCode     int
	AckError       string
	fragmentAckKey string
	fragmentAckSeq int
}

func (s *Service) HandleInboundMESSAGE(ctx context.Context, req *sip.Request) (InboundSMSResult, error) {
	return s.handleInboundMESSAGE(ctx, req, true)
}

func (s *Service) handleInboundMESSAGEFromTransport(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	out, err := s.handleInboundMESSAGE(ctx, req, false)
	if err == nil && out.AckRequest != nil {
		if ackErr := s.sendRPAckAsync(rpAckJobFromResult(out)); ackErr != nil {
			res := sip.NewResponseFromRequest(req, sip.StatusServiceUnavailable, "Service Unavailable", nil)
			return res, ackErr
		}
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
	if s.closing.Load() {
		res := sip.NewResponseFromRequest(req, sip.StatusServiceUnavailable, "Service Unavailable", nil)
		return InboundSMSResult{Kind: "service-unavailable", SIPResponse: res}, ErrNotRegistered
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
		errText := formatRPError(int(class.Cause))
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

func formatRPError(cause int) string {
	errText := fmt.Sprintf("RP-ERROR cause %d", cause)
	if causeText := strings.TrimSpace(messaging.RPCauseText(cause)); causeText != "" {
		errText += ": " + causeText
	}
	return errText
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
		if err := s.prepareRPAck(req, &out, rpMR); err != nil {
			return out, err
		}
		state, cause, errText := statusReportDeliveryState(report.Status)
		out.Kind = "status-report"
		out.Report = report
		out.DeliveryState = state
		s.markInboundDeliveryReport(req, int(report.MessageRef), state, sip.StatusOK, cause, errText)
		s.maybeNotifySMSReady(ctx)
		s.completeRPAck(ctx, &out, sendAckSync)
		return out, nil
	}

	message, err := smscodec.DecodeDeliverTPDU(parsed.UserData)
	if err != nil {
		res := sip.NewResponseFromRequest(req, sip.StatusBadRequest, "Bad Request", nil)
		return InboundSMSResult{Kind: "bad-tpdu", SIPResponse: res}, err
	}
	if err := s.prepareRPAck(req, &out, rpMR); err != nil {
		return out, err
	}
	if strings.TrimSpace(message.Sender) == "" {
		message.Sender = parsed.Originator
	}
	if message.Timestamp.IsZero() {
		message.Timestamp = s.now()
	}
	s.maybeNotifySMSReady(ctx)
	var fragmentAckKey string
	var fragmentAckSeq int
	localIdentity := fragmentLocalIdentity(s, req)
	if message.Concat.IsConcat {
		assembled := s.handleSMSFragment(message.Sender, message.Content, message.Concat, parsed.Originator, localIdentity, firstHeaderValue(req, "Call-ID"))
		fragmentAckKey = assembled.Key
		fragmentAckSeq = assembled.Seq
		if !assembled.Complete {
			out.Kind = "fragment"
			out.Sender = message.Sender
			out.Content = smscodec.Content{}
			out.fragmentAckKey = fragmentAckKey
			out.fragmentAckSeq = fragmentAckSeq
			s.completeRPAck(ctx, &out, sendAckSync)
			return out, nil
		}
		message.Content = assembled.Content
	}
	out.Sender = message.Sender
	out.Content = message.Content
	if !s.shouldDispatchMTSMS(message.Sender, parsed.Originator, parsed.Destination, localIdentity, message.Timestamp, message.Content, message.Concat) {
		out.Kind = "duplicate"
		out.fragmentAckKey = fragmentAckKey
		out.fragmentAckSeq = fragmentAckSeq
		s.completeRPAck(ctx, &out, sendAckSync)
		return out, nil
	}
	if s.dispatch != nil {
		s.dispatch.Dispatch(ctx, eventhost.SMSReceived{
			DevID:   s.deviceID,
			Sender:  message.Sender,
			Content: message.Content,
			Time:    message.Timestamp,
		})
	}
	out.fragmentAckKey = fragmentAckKey
	out.fragmentAckSeq = fragmentAckSeq
	s.completeRPAck(ctx, &out, sendAckSync)
	return out, nil
}

func (s *Service) prepareRPAck(req *sip.Request, out *InboundSMSResult, rpMR byte) error {
	ackReq, err := s.buildRPAckMESSAGE(req, rpMR)
	if err == nil {
		out.AckRequest = ackReq
		return nil
	}
	out.Kind = "rp-ack-build-failed"
	out.SIPResponse = sip.NewResponseFromRequest(req, sip.StatusInternalServerError, "Internal Server Error", nil)
	return fmt.Errorf("build IMS MT RP-ACK: %w", err)
}

func (s *Service) completeRPAck(ctx context.Context, out *InboundSMSResult, sendSync bool) {
	if out == nil || out.AckRequest == nil || s.sipTx == nil || !sendSync {
		return
	}
	res, err := s.sendRPAckWithRetry(ctx, out.AckRequest)
	if err != nil || res == nil {
		if err != nil {
			out.AckError = err.Error()
		}
		return
	}
	out.AckSIPCode = res.StatusCode
	s.markFragmentAcked(out.fragmentAckKey, out.fragmentAckSeq)
}

func (s *Service) sendRPAck(ctx context.Context, ackReq *sip.Request) (*sip.Response, error) {
	if s == nil || s.sipTx == nil {
		return nil, ErrNoSIPTransport
	}
	if ctx == nil {
		ctx = context.Background()
	}
	txCtx, cancel := context.WithTimeout(ctx, rpAckTransactionTimeout)
	defer cancel()
	res, err := s.sipTx.Do(txCtx, ackReq)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, errors.New("IMS RP-ACK empty response")
	}
	if !isPositiveSIPCode(res.StatusCode) {
		return res, fmt.Errorf("IMS RP-ACK failed: %d %s", res.StatusCode, strings.TrimSpace(res.Reason))
	}
	s.logger.Info("IMS MT RP-ACK 已获网络确认",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.String("request_uri", ackReq.Recipient.String()),
		zap.String("call_id", firstHeaderValue(ackReq, "Call-ID")),
		zap.String("in_reply_to", firstHeaderValue(ackReq, "In-Reply-To")),
		zap.Int("code", res.StatusCode),
	)
	return res, nil
}

func (s *Service) sendRPAckWithRetry(ctx context.Context, ackReq *sip.Request) (*sip.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var lastErr error
	for _, delay := range s.currentRPAckRetryDelays() {
		if err := waitForRPAckAttempt(ctx, delay); err != nil {
			return nil, err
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
	s.reportRPAckFailure(ackReq, lastErr)
	return nil, lastErr
}

func defaultRPAckRetryDelays() []time.Duration {
	return append([]time.Duration(nil), rpAckRetrySchedule[:]...)
}

func (s *Service) currentRPAckRetryDelays() []time.Duration {
	if s == nil || len(s.rpAckRetryDelays) == 0 {
		return defaultRPAckRetryDelays()
	}
	return append([]time.Duration(nil), s.rpAckRetryDelays...)
}

func waitForRPAckAttempt(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) reportRPAckFailure(ackReq *sip.Request, err error) {
	if s == nil || err == nil || s.closing.Load() {
		return
	}
	requestURI := ""
	callID := ""
	inReplyTo := ""
	if ackReq != nil {
		requestURI = ackReq.Recipient.String()
		callID = firstHeaderValue(ackReq, "Call-ID")
		inReplyTo = firstHeaderValue(ackReq, "In-Reply-To")
	}
	s.logger.Error("IMS MT RP-ACK 重试耗尽",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.String("request_uri", requestURI),
		zap.String("call_id", callID),
		zap.String("in_reply_to", inReplyTo),
		zap.Error(err),
	)
	s.TriggerFastReconnect("mt_rp_ack_failed")
}

type rpAckJob struct {
	request     *sip.Request
	fragmentKey string
	fragmentSeq int
}

func rpAckJobFromResult(out InboundSMSResult) rpAckJob {
	return rpAckJob{
		request:     out.AckRequest,
		fragmentKey: out.fragmentAckKey,
		fragmentSeq: out.fragmentAckSeq,
	}
}

func (s *Service) sendRPAckAsync(job rpAckJob) error {
	if s == nil || s.sipTx == nil || job.request == nil {
		return ErrNoSIPTransport
	}
	s.rpAckMu.Lock()
	if s.rpAckStopped || s.closing.Load() {
		s.rpAckMu.Unlock()
		return ErrNotRegistered
	}
	s.rpAckJobs.Add(1)
	s.rpAckMu.Unlock()
	go func() {
		defer s.rpAckJobs.Done()
		ctx, cancel := s.businessTransactionContext(context.Background())
		defer cancel()
		if _, err := s.sendRPAckWithRetry(ctx, job.request); err == nil {
			s.markFragmentAcked(job.fragmentKey, job.fragmentSeq)
		}
	}()
	return nil
}

func (s *Service) stopRPAckJobs() {
	if s == nil {
		return
	}
	s.rpAckMu.Lock()
	s.rpAckStopped = true
	s.rpAckMu.Unlock()
}

func (s *Service) markInboundDeliveryReport(req *sip.Request, rpMR int, state string, sipCode int, rpCause int, errText string) {
	if s == nil {
		return
	}
	inReplyTo := firstHeaderValue(req, "In-Reply-To")
	callID := firstHeaderValue(req, "Call-ID")
	var match messaging.DeliveryPartMatch
	var storeErr error
	if s.store != nil {
		match, storeErr = s.store.ApplySMSDeliveryPartReport(messaging.DeliveryPartReport{
			InReplyTo: inReplyTo,
			CallID:    callID,
			DeviceID:  s.deviceID,
			RPMR:      rpMR,
			State:     state,
			SIPCode:   sipCode,
			RPCause:   rpCause,
			ErrorText: errText,
			At:        s.now(),
		})
	}
	s.completePendingSMSReport(inReplyTo, callID, rpMR, state, sipCode, rpCause, errText, match, storeErr)
}

func (s *Service) buildRPAckMESSAGE(inReplyTo *sip.Request, messageRef byte) (*sip.Request, error) {
	if s == nil {
		return nil, ErrNotRegistered
	}
	recipient := inboundReplyRecipient(inReplyTo)
	if strings.TrimSpace(recipient.Host) == "" {
		return nil, fmt.Errorf("IMS inbound sender is empty")
	}
	return s.buildSMSMESSAGE(
		recipient,
		smscodec.BuildRPAck(messageRef),
		newSMSCallID(),
		s.nextSIPCSeq(),
		firstHeaderValue(inReplyTo, "Call-ID"),
	)
}

func inboundReplyRecipient(req *sip.Request) sip.Uri {
	if req != nil {
		for _, header := range req.GetHeaders("P-Asserted-Identity") {
			if header == nil {
				continue
			}
			if recipient, ok := parseIdentityURI(header.Value()); ok {
				return recipient
			}
		}
		if h := req.From(); h != nil && strings.TrimSpace(h.Address.Host) != "" {
			return h.Address
		}
	}
	return sip.Uri{}
}

func parseIdentityURI(raw string) (sip.Uri, bool) {
	var uri sip.Uri
	params := sip.NewParams()
	if _, err := sip.ParseAddressValue(strings.TrimSpace(raw), &uri, &params); err != nil {
		return sip.Uri{}, false
	}
	if strings.TrimSpace(uri.Host) == "" {
		return sip.Uri{}, false
	}
	return uri, true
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
