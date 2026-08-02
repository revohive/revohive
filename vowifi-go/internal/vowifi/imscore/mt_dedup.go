package imscore

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"github.com/iniwex5/vowifi-go/smscodec"
	"go.uber.org/zap"
)

const (
	mtSMSFingerprintWindow = 30 * time.Minute
	mtSMSFingerprintLimit  = 8192
)

func buildMTSMSFingerprint(deviceID, sender, rpOriginator, rpDestination, local string, timestamp time.Time, content smscodec.Content, concat smscodec.ConcatInfo) string {
	payload := []byte(strings.TrimSpace(content.DisplayText()))
	if content.IsBinary() {
		payload = content.Raw
	}
	payloadHash := sha256.Sum256(payload)

	timestampText := ""
	if !timestamp.IsZero() {
		timestampText = timestamp.UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	concatText := "single"
	if concat.IsConcat {
		concatText = fmt.Sprintf("concat:%d:%d:%d", concat.Ref, concat.Total, concat.Seq)
	}
	canonical := strings.Join([]string{
		normalizeFragmentIdentity(deviceID),
		normalizeFragmentIdentity(sender),
		normalizeFragmentIdentity(rpOriginator),
		normalizeFragmentIdentity(rpDestination),
		normalizeFragmentIdentity(local),
		timestampText,
		concatText,
		fmt.Sprintf("%x", payloadHash),
	}, "|")
	fingerprint := sha256.Sum256([]byte(canonical))
	return fmt.Sprintf("%x", fingerprint)
}

func (s *Service) shouldDispatchMTSMS(sender, rpOriginator, rpDestination, local string, timestamp time.Time, content smscodec.Content, concat smscodec.ConcatInfo) bool {
	if s == nil {
		return false
	}
	fingerprint := buildMTSMSFingerprint(s.deviceID, sender, rpOriginator, rpDestination, local, timestamp, content, concat)
	if s.reserveMTSMSFingerprint(fingerprint, s.now()) {
		return true
	}
	s.logger.Info("IMS MT SMS duplicate suppressed",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.String("sender", strings.TrimSpace(sender)),
		zap.String("fingerprint", fingerprint),
	)
	return false
}

func (s *Service) reserveMTSMSFingerprint(fingerprint string, now time.Time) bool {
	fingerprint = strings.TrimSpace(fingerprint)
	if s == nil || fingerprint == "" {
		return true
	}
	if now.IsZero() {
		now = time.Now()
	}

	s.mtSMSSeenMu.Lock()
	defer s.mtSMSSeenMu.Unlock()
	if s.mtSMSSeen == nil {
		s.mtSMSSeen = make(map[string]time.Time, 128)
	}
	if seenAt, ok := s.mtSMSSeen[fingerprint]; ok && now.Sub(seenAt) <= mtSMSFingerprintWindow {
		s.mtSMSDedupHit.Add(1)
		return false
	}
	if len(s.mtSMSSeen) >= mtSMSFingerprintLimit {
		s.pruneMTSMSFingerprintsLocked(now)
	}
	s.mtSMSSeen[fingerprint] = now
	return true
}

func (s *Service) pruneMTSMSFingerprintsLocked(now time.Time) {
	cutoff := now.Add(-mtSMSFingerprintWindow)
	for fingerprint, seenAt := range s.mtSMSSeen {
		if seenAt.Before(cutoff) {
			delete(s.mtSMSSeen, fingerprint)
		}
	}
	for len(s.mtSMSSeen) >= mtSMSFingerprintLimit {
		var oldestFingerprint string
		var oldest time.Time
		for fingerprint, seenAt := range s.mtSMSSeen {
			if oldestFingerprint == "" || seenAt.Before(oldest) {
				oldestFingerprint = fingerprint
				oldest = seenAt
			}
		}
		if oldestFingerprint == "" {
			return
		}
		delete(s.mtSMSSeen, oldestFingerprint)
	}
}
