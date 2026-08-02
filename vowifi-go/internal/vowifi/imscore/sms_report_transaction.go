package imscore

import (
	"context"
	"strings"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
)

const (
	defaultMOSubmitReportTimeout = 25 * time.Second
	pendingReportRPMRWindow      = 120 * time.Second
)

type smsPendingReport struct {
	MessageID       string
	PartNo          int
	CallID          string
	NormalizedID    string
	RPMR            int
	CreatedAt       time.Time
	ResponseChannel chan smsPendingReportResult
}

type smsPendingReportResult struct {
	MessageID string
	PartNo    int
	State     string
	SIPCode   int
	RPCause   int
	ErrorText string
}

func (s *Service) registerPendingSMSReport(messageID string, partNo int, callID string, rpMR int, at time.Time) *smsPendingReport {
	if s == nil {
		return nil
	}
	if at.IsZero() {
		at = s.now()
	}
	p := &smsPendingReport{
		MessageID:       strings.TrimSpace(messageID),
		PartNo:          partNo,
		CallID:          strings.TrimSpace(callID),
		NormalizedID:    normalizeSMSCallID(callID),
		RPMR:            rpMR,
		CreatedAt:       at,
		ResponseChannel: make(chan smsPendingReportResult, 1),
	}
	s.pendingReportMu.Lock()
	defer s.pendingReportMu.Unlock()
	s.ensurePendingReportMapsLocked()
	if p.CallID != "" {
		s.pendingReportByCallID[p.CallID] = p
	}
	if p.NormalizedID != "" {
		s.pendingReportByNormID[p.NormalizedID] = p
	}
	s.pendingReportsByRPMR[rpMR] = append(s.pendingReportsByRPMR[rpMR], p)
	return p
}

func (s *Service) updatePendingSMSReportCallID(p *smsPendingReport, callID string) {
	if s == nil || p == nil {
		return
	}
	callID = strings.TrimSpace(callID)
	norm := normalizeSMSCallID(callID)
	s.pendingReportMu.Lock()
	defer s.pendingReportMu.Unlock()
	s.ensurePendingReportMapsLocked()
	if p.CallID != "" && s.pendingReportByCallID[p.CallID] == p {
		delete(s.pendingReportByCallID, p.CallID)
	}
	if p.NormalizedID != "" && s.pendingReportByNormID[p.NormalizedID] == p {
		delete(s.pendingReportByNormID, p.NormalizedID)
	}
	p.CallID = callID
	p.NormalizedID = norm
	if p.CallID != "" {
		s.pendingReportByCallID[p.CallID] = p
	}
	if p.NormalizedID != "" {
		s.pendingReportByNormID[p.NormalizedID] = p
	}
}

func (s *Service) waitPendingSMSReport(ctx context.Context, p *smsPendingReport) (smsPendingReportResult, error) {
	if p == nil {
		return smsPendingReportResult{}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := s.submitReportTimeout
	if timeout < 0 {
		return smsPendingReportResult{MessageID: p.MessageID, PartNo: p.PartNo, State: "pending"}, nil
	}
	if timeout == 0 {
		timeout = defaultMOSubmitReportTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case report := <-p.ResponseChannel:
		return report, nil
	case <-timer.C:
		s.unregisterPendingSMSReport(p)
		return smsPendingReportResult{MessageID: p.MessageID, PartNo: p.PartNo, State: "timeout", ErrorText: ErrSubmitReportTimeout.Error()}, ErrSubmitReportTimeout
	case <-ctx.Done():
		s.unregisterPendingSMSReport(p)
		return smsPendingReportResult{MessageID: p.MessageID, PartNo: p.PartNo, State: "failed", ErrorText: ctx.Err().Error()}, ctx.Err()
	}
}

func (s *Service) completePendingSMSReport(inReplyTo, callID string, rpMR int, state string, sipCode int, rpCause int, errText string, match messaging.DeliveryPartMatch) {
	p := s.takePendingSMSReport(inReplyTo, callID, rpMR)
	if p == nil {
		return
	}
	out := smsPendingReportResult{
		MessageID: strings.TrimSpace(match.MessageID),
		PartNo:    match.PartNo,
		State:     strings.TrimSpace(state),
		SIPCode:   sipCode,
		RPCause:   rpCause,
		ErrorText: strings.TrimSpace(errText),
	}
	if out.MessageID == "" {
		out.MessageID = p.MessageID
	}
	if out.PartNo == 0 {
		out.PartNo = p.PartNo
	}
	if out.State == "" {
		out.State = "failed"
	}
	select {
	case p.ResponseChannel <- out:
	default:
	}
}

func (s *Service) takePendingSMSReport(inReplyTo, callID string, rpMR int) *smsPendingReport {
	if s == nil {
		return nil
	}
	s.pendingReportMu.Lock()
	defer s.pendingReportMu.Unlock()
	var p *smsPendingReport
	for _, id := range []string{strings.TrimSpace(inReplyTo), strings.TrimSpace(callID)} {
		if id == "" {
			continue
		}
		if s.pendingReportByCallID != nil {
			p = s.pendingReportByCallID[id]
		}
		if p == nil && s.pendingReportByNormID != nil {
			p = s.pendingReportByNormID[normalizeSMSCallID(id)]
		}
		if p != nil {
			s.removePendingSMSReportLocked(p)
			return p
		}
	}
	if rpMR >= 0 && s.pendingReportsByRPMR != nil {
		now := s.now()
		for _, candidate := range s.pendingReportsByRPMR[rpMR] {
			if candidate == nil {
				continue
			}
			if now.Sub(candidate.CreatedAt) > pendingReportRPMRWindow {
				continue
			}
			if p == nil || candidate.CreatedAt.After(p.CreatedAt) {
				p = candidate
			}
		}
		if p != nil {
			s.removePendingSMSReportLocked(p)
		}
	}
	return p
}

func (s *Service) unregisterPendingSMSReport(p *smsPendingReport) {
	if s == nil || p == nil {
		return
	}
	s.pendingReportMu.Lock()
	defer s.pendingReportMu.Unlock()
	s.removePendingSMSReportLocked(p)
}

func (s *Service) removePendingSMSReportLocked(p *smsPendingReport) {
	if p == nil {
		return
	}
	if s.pendingReportByCallID != nil && p.CallID != "" && s.pendingReportByCallID[p.CallID] == p {
		delete(s.pendingReportByCallID, p.CallID)
	}
	if s.pendingReportByNormID != nil && p.NormalizedID != "" && s.pendingReportByNormID[p.NormalizedID] == p {
		delete(s.pendingReportByNormID, p.NormalizedID)
	}
	if s.pendingReportsByRPMR == nil {
		return
	}
	list := s.pendingReportsByRPMR[p.RPMR]
	for i := 0; i < len(list); i++ {
		if list[i] == p {
			list = append(list[:i], list[i+1:]...)
			i--
		}
	}
	if len(list) == 0 {
		delete(s.pendingReportsByRPMR, p.RPMR)
	} else {
		s.pendingReportsByRPMR[p.RPMR] = list
	}
}

func (s *Service) ensurePendingReportMapsLocked() {
	if s.pendingReportByCallID == nil {
		s.pendingReportByCallID = make(map[string]*smsPendingReport)
	}
	if s.pendingReportByNormID == nil {
		s.pendingReportByNormID = make(map[string]*smsPendingReport)
	}
	if s.pendingReportsByRPMR == nil {
		s.pendingReportsByRPMR = make(map[int][]*smsPendingReport)
	}
}

func (s *Service) markSMSPartReport(messageID, callID string, rpMR int, state string, sipCode int, rpCause int, errText string) error {
	if s == nil || s.store == nil {
		return nil
	}
	match, err := s.store.MarkSMSDeliveryPartReport("", callID, s.deviceID, rpMR, state, sipCode, rpCause, errText, s.now())
	if err != nil {
		return err
	}
	if strings.TrimSpace(match.MessageID) != "" {
		return s.store.RecomputeSMSDelivery(match.MessageID, s.now())
	}
	if strings.TrimSpace(messageID) != "" {
		return s.store.RecomputeSMSDelivery(messageID, s.now())
	}
	return nil
}

func normalizeSMSCallID(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "<>\"'")
	return strings.ToLower(raw)
}
