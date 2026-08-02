package ims

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/smscodec"
)

func (s *Service) SendSMSWithOptions(ctx context.Context, to, text string, opts messaging.SendOptions) (messaging.SendOutcome, error) {
	if s == nil {
		return messaging.SendOutcome{}, ErrNotRegistered
	}
	s.smsSendMu.Lock()
	defer s.smsSendMu.Unlock()
	if s.closing.Load() || s.reconnectTriggering.Load() {
		return messaging.SendOutcome{}, ErrNotRegistered
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancelTransaction := s.businessTransactionContext(ctx)
	defer cancelTransaction()
	to = strings.TrimSpace(to)
	if to == "" {
		return messaging.SendOutcome{}, errors.New("SMS target is empty")
	}
	var err error
	to, err = normalizeSMSRecipient(to, s.mcc)
	if err != nil {
		return messaging.SendOutcome{}, err
	}
	if strings.TrimSpace(text) == "" {
		return messaging.SendOutcome{}, errors.New("SMS text is empty")
	}
	tx := s.smsTx
	usingSIPTransport := false
	if tx == nil {
		if s.sipTx == nil {
			return messaging.SendOutcome{}, ErrNoTransport
		}
		if !s.IsRegistered() || !s.registrationStateSnapshot().ContactRegistered {
			return messaging.SendOutcome{}, ErrNotRegistered
		}
		tx = sipSMSTransport{svc: s}
		usingSIPTransport = true
	}
	smsc := normalizeE164(s.smsc)
	if smsc == "" {
		return messaging.SendOutcome{}, ErrSMSCUnavailable
	}

	tpdus, _, err := smscodec.BuildSubmitTPDUsWithOptions(to, text, smscodec.SubmitOptions{
		Encoding: smscodec.SMSEncoding(opts.Encoding),
	})
	if err != nil {
		return messaging.SendOutcome{}, err
	}
	messages := make([]OutboundSMSMessage, 0, len(tpdus))
	for idx, tpdu := range tpdus {
		partNo := idx + 1
		rpMRByte, err := newRPMR()
		if err != nil {
			return messaging.SendOutcome{}, err
		}
		rpMR := int(rpMRByte)
		rpdu, err := smscodec.BuildRPData(byte(rpMR), tpdu, smsc)
		if err != nil {
			return messaging.SendOutcome{}, err
		}
		callID := newSMSCallID()
		msg := OutboundSMSMessage{
			DeviceID:   s.deviceID,
			IMSI:       s.imsi,
			To:         to,
			Text:       text,
			PartNo:     partNo,
			PartsTotal: len(tpdus),
			RPMR:       rpMR,
			CallID:     callID,
			TPDU:       append([]byte(nil), tpdu...),
			RPDU:       rpdu,
			CSeq:       s.nextSIPCSeq(),
		}
		if req, err := s.buildOutboundMESSAGE(msg); err == nil {
			msg.SIPRequest = req
		} else if usingSIPTransport {
			return messaging.SendOutcome{}, err
		}
		messages = append(messages, msg)
	}

	messageID := s.newID()
	if strings.TrimSpace(messageID) == "" {
		messageID = newMessageID()
	}
	messageID = strings.TrimSpace(messageID)
	now := s.now()
	outcome := messaging.SendOutcome{MessageID: messageID, PartsTotal: len(messages), DeliveryState: "pending"}
	for i := range messages {
		messages[i].MessageID = messageID
	}
	if s.store != nil {
		draft := messaging.DeliveryDraft{
			MessageID: messageID,
			IMSI:      s.imsi,
			DeviceID:  s.deviceID,
			Peer:      to,
			Content:   text,
			CreatedAt: now,
			Parts:     make([]messaging.DeliveryPartDraft, 0, len(messages)),
		}
		for _, msg := range messages {
			draft.Parts = append(draft.Parts, messaging.DeliveryPartDraft{
				PartNo: msg.PartNo,
				CallID: msg.CallID,
				RPMR:   msg.RPMR,
				SentAt: now,
			})
		}
		if err := s.store.CreateSMSDelivery(draft); err != nil {
			outcome.DeliveryState = "failed"
			return outcome, fmt.Errorf("create SMS delivery: %w", err)
		}
	}

	acked := 0
	for _, msg := range messages {
		var pending *smsPendingReport
		if usingSIPTransport {
			pending = s.registerPendingSMSReport(messageID, msg.PartNo, msg.CallID, msg.RPMR, now)
		}
		result, err := tx.SendSMSRPData(ctx, msg)
		if err != nil {
			if errors.Is(err, ErrSMSSubmitUnknown) {
				if usingSIPTransport {
					s.maybeNotifySMSReady(ctx)
					report, reportErr := s.waitPendingSMSReport(ctx, pending)
					if reportErr == nil {
						switch report.State {
						case "acked":
							acked++
							if report.StoreError != "" {
								outcome.DeliveryState = smsDeliveryState(acked, len(messages))
								return outcome, errors.New(report.StoreError)
							}
							continue
						case "failed":
							reportErr := errors.New(strings.TrimSpace(report.ErrorText))
							if strings.TrimSpace(report.ErrorText) == "" {
								reportErr = errors.New(formatRPError(report.RPCause))
							}
							outcome.DeliveryState = "failed"
							if report.StoreError != "" {
								reportErr = errors.Join(reportErr, errors.New(report.StoreError))
							}
							return outcome, reportErr
						}
					}
				}
				s.unregisterPendingSMSReport(pending)
				return s.markSMSDeliveryPartUnknown(outcome, msg, result, err)
			}
			s.unregisterPendingSMSReport(pending)
			return s.failSMSDeliveryPart(outcome, msg, result, "failed", 0, err)
		}
		if resultCallID := strings.TrimSpace(result.CallID); resultCallID != "" && resultCallID != msg.CallID {
			s.unregisterPendingSMSReport(pending)
			err := fmt.Errorf("IMS MESSAGE response Call-ID %q does not match request %q", resultCallID, msg.CallID)
			return s.failSMSDeliveryPart(outcome, msg, result, "failed", 0, err)
		}
		if result.SIPCode != 0 && !isPositiveSIPCode(result.SIPCode) {
			err := fmt.Errorf("IMS MESSAGE failed with SIP status %d", result.SIPCode)
			return s.failSMSDeliveryPart(outcome, msg, result, "failed", 0, err)
		}
		if isPositiveSIPCode(result.SIPCode) {
			if len(result.RPDU) == 0 && usingSIPTransport {
				s.maybeNotifySMSReady(ctx)
				report, err := s.waitPendingSMSReport(ctx, pending)
				if err != nil {
					state := "failed"
					if errors.Is(err, ErrSubmitReportTimeout) {
						state = "timeout"
					}
					return s.failSMSDeliveryPart(outcome, msg, result, state, 0, err)
				}
				switch report.State {
				case "acked":
					acked++
					if report.StoreError != "" {
						outcome.DeliveryState = smsDeliveryState(acked, len(messages))
						return outcome, errors.New(report.StoreError)
					}
				case "failed":
					errText := strings.TrimSpace(report.ErrorText)
					if errText == "" {
						errText = formatRPError(report.RPCause)
					}
					err := errors.New(errText)
					outcome.DeliveryState = "failed"
					if report.StoreError != "" {
						err = errors.Join(err, errors.New(report.StoreError))
					}
					return outcome, err
				case "timeout":
					outcome.DeliveryState = "failed"
					return outcome, ErrSubmitReportTimeout
				}
			}
			if len(result.RPDU) > 0 {
				s.unregisterPendingSMSReport(pending)
				rpdu, err := smscodec.DecodeBodyMaybeHex(result.RPDU)
				if err != nil {
					return s.failSMSDeliveryPart(outcome, msg, result, "failed", 0, err)
				}
				class := smscodec.ClassifyRPDU(rpdu)
				switch class.Name {
				case "rp-ack":
					acked++
					if usingSIPTransport {
						s.maybeNotifySMSReady(ctx)
					}
					if err := s.applySMSDeliveryPartReport(msg, result, "acked", 0, ""); err != nil {
						outcome.DeliveryState = smsDeliveryState(acked, len(messages))
						return outcome, err
					}
				case "rp-error":
					err := errors.New(formatRPError(int(class.Cause)))
					return s.failSMSDeliveryPart(outcome, msg, result, "failed", int(class.Cause), err)
				default:
					err := fmt.Errorf("unexpected IMS SMS RPDU type %q", class.Name)
					return s.failSMSDeliveryPart(outcome, msg, result, "failed", 0, err)
				}
			}
		}
	}
	if s.dispatch != nil {
		s.dispatch.Dispatch(ctx, eventhost.SMSSent{
			DevID:      s.deviceID,
			TargetURI:  to,
			Content:    text,
			Time:       s.now(),
			TotalParts: len(tpdus),
		})
	}
	outcome.DeliveryState = smsDeliveryState(acked, len(messages))
	return outcome, nil
}

func (s *Service) failSMSDeliveryPart(outcome messaging.SendOutcome, msg OutboundSMSMessage, result SMSPartResult, state string, rpCause int, sendErr error) (messaging.SendOutcome, error) {
	outcome.DeliveryState = "failed"
	if sendErr == nil {
		sendErr = errors.New("SMS delivery failed")
	}
	errText := ""
	if sendErr != nil {
		errText = sendErr.Error()
	}
	if storeErr := s.applySMSDeliveryPartReport(msg, result, state, rpCause, errText); storeErr != nil {
		sendErr = errors.Join(sendErr, storeErr)
	}
	return outcome, sendErr
}

func (s *Service) markSMSDeliveryPartUnknown(outcome messaging.SendOutcome, msg OutboundSMSMessage, result SMSPartResult, submitErr error) (messaging.SendOutcome, error) {
	outcome.DeliveryState = "unknown"
	errText := ErrSMSSubmitUnknown.Error()
	if submitErr != nil {
		errText = submitErr.Error()
	} else {
		submitErr = ErrSMSSubmitUnknown
	}
	if storeErr := s.applySMSDeliveryPartReport(msg, result, "unknown", 0, errText); storeErr != nil {
		submitErr = errors.Join(submitErr, storeErr)
	}
	return outcome, submitErr
}

func (s *Service) applySMSDeliveryPartReport(msg OutboundSMSMessage, result SMSPartResult, state string, rpCause int, errText string) error {
	if s == nil || s.store == nil {
		return nil
	}
	_, err := s.store.ApplySMSDeliveryPartReport(messaging.DeliveryPartReport{
		MessageID: msg.MessageID,
		PartNo:    msg.PartNo,
		CallID:    msg.CallID,
		DeviceID:  s.deviceID,
		RPMR:      msg.RPMR,
		State:     state,
		SIPCode:   result.SIPCode,
		RPCause:   rpCause,
		ErrorText: errText,
		At:        s.now(),
	})
	if err != nil {
		return fmt.Errorf("persist SMS delivery part %d: %w", msg.PartNo, err)
	}
	return nil
}

func smsDeliveryState(acked, total int) string {
	if total > 0 && acked == total {
		return "acked"
	}
	if acked > 0 {
		return "partial_ack"
	}
	return "pending"
}
