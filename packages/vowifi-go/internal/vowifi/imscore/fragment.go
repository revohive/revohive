package imscore

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/smscodec"
)

const fragmentRecentWindow = 6 * time.Minute
const fragmentAuditLimit = 24

type smsFragment struct {
	Seq     int
	Total   int
	Ref     int
	RefBits int
	Sender  string
	Content smscodec.Content
	Arrived time.Time
	CallID  string
	Acked   bool
	AckedAt time.Time
}

type smsFragmentResult struct {
	Complete  bool
	Duplicate bool
	Content   smscodec.Content
	Key       string
	Seq       int
}

type fragmentAuditFailure struct {
	At          time.Time
	Key         string
	Sender      string
	Total       int
	Received    int
	ReceivedSeq string
	MissingSeq  string
	Reason      string
	Text        string
	CallIDs     []string
	AckedSeq    []string
}

type expiredSMSFragment struct {
	Sender  string
	Content smscodec.Content
	Time    time.Time
	Notice  string
}

func (s *Service) handleSMSFragment(sender string, content smscodec.Content, concat smscodec.ConcatInfo, smsc, local, callID string) smsFragmentResult {
	if !concat.IsConcat || concat.Total <= 1 {
		return smsFragmentResult{Complete: true, Content: content}
	}
	if concat.Seq < 1 || concat.Seq > concat.Total {
		return smsFragmentResult{}
	}
	key := buildFragmentSessionKey(sender, concat, smsc, local)
	now := s.now()

	s.fragmentMu.Lock()
	defer s.fragmentMu.Unlock()
	s.fragmentArrivedTotal++

	if s.fragmentCache == nil {
		s.fragmentCache = make(map[string][]smsFragment)
	}
	if s.fragmentRecent == nil {
		s.fragmentRecent = make(map[string]time.Time)
	}
	if completedAt, ok := s.fragmentRecent[key]; ok && now.Sub(completedAt) <= fragmentRecentWindow {
		s.fragmentOrphanLate++
		return smsFragmentResult{Duplicate: true, Key: key, Seq: concat.Seq}
	}

	fragments := s.fragmentCache[key]
	for _, frag := range fragments {
		if frag.Seq == concat.Seq {
			s.fragmentDup++
			return smsFragmentResult{Duplicate: true, Key: key, Seq: concat.Seq}
		}
	}
	fragments = append(fragments, smsFragment{
		Seq:     concat.Seq,
		Total:   concat.Total,
		Ref:     concat.Ref,
		RefBits: concat.RefBits,
		Sender:  strings.TrimSpace(sender),
		Content: content,
		Arrived: now,
		CallID:  strings.TrimSpace(callID),
	})
	s.fragmentCache[key] = fragments
	if len(fragments) < concat.Total || missingFragmentSeq(fragments, concat.Total) {
		return smsFragmentResult{Key: key, Seq: concat.Seq}
	}

	sort.Slice(fragments, func(i, j int) bool {
		return fragments[i].Seq < fragments[j].Seq
	})
	parts := make([]smscodec.Content, 0, len(fragments))
	for _, frag := range fragments {
		parts = append(parts, frag.Content)
	}
	delete(s.fragmentCache, key)
	s.fragmentRecent[key] = now
	s.fragmentAssembledOK++
	return smsFragmentResult{Complete: true, Content: smscodec.AssembleContents(parts), Key: key, Seq: concat.Seq}
}

func missingFragmentSeq(fragments []smsFragment, total int) bool {
	if total <= 0 || len(fragments) < total {
		return true
	}
	seen := make([]bool, total+1)
	for _, frag := range fragments {
		if frag.Seq < 1 || frag.Seq > total {
			return true
		}
		seen[frag.Seq] = true
	}
	for seq := 1; seq <= total; seq++ {
		if !seen[seq] {
			return true
		}
	}
	return false
}

func (s *Service) markFragmentAcked(key string, seq int) {
	key = strings.TrimSpace(key)
	if s == nil || key == "" || seq <= 0 {
		return
	}
	now := s.now()
	s.fragmentMu.Lock()
	defer s.fragmentMu.Unlock()
	fragments := s.fragmentCache[key]
	for i := range fragments {
		if fragments[i].Seq == seq {
			fragments[i].Acked = true
			fragments[i].AckedAt = now
			return
		}
	}
}

func (s *Service) cleanupExpiredFragments(timeout time.Duration) {
	s.dispatchExpiredFragments(context.Background(), s.cleanupExpiredFragmentsAt(s.now(), timeout))
}

func (s *Service) cleanupExpiredFragmentsAt(now time.Time, timeout time.Duration) []expiredSMSFragment {
	if s == nil {
		return nil
	}
	if timeout <= 0 {
		timeout = fragmentRecentWindow
	}
	cutoff := now.Add(-timeout)
	var expired []expiredSMSFragment

	s.fragmentMu.Lock()
	if s.fragmentRecent == nil {
		s.fragmentRecent = make(map[string]time.Time)
	}
	for key, fragments := range s.fragmentCache {
		if len(fragments) == 0 {
			delete(s.fragmentCache, key)
			continue
		}
		_, latest := fragmentBounds(fragments)
		if latest.IsZero() || !latest.Before(cutoff) {
			continue
		}
		failure, degraded := buildFragmentTimeoutFailure(now, key, fragments)
		s.fragmentTimeoutDegrade++
		s.appendFragmentAuditFailureLocked(failure)
		s.fragmentRecent[key] = now
		delete(s.fragmentCache, key)
		expired = append(expired, degraded)
	}
	recentCutoff := now.Add(-fragmentRecentWindow)
	for key, at := range s.fragmentRecent {
		if at.Before(recentCutoff) {
			delete(s.fragmentRecent, key)
		}
	}
	s.fragmentMu.Unlock()
	return expired
}

func (s *Service) dispatchExpiredFragments(ctx context.Context, expired []expiredSMSFragment) {
	if s == nil || s.dispatch == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, item := range expired {
		s.dispatch.Dispatch(ctx, eventhost.SMSReceived{
			DevID:   s.deviceID,
			Sender:  item.Sender,
			Content: item.Content,
			Time:    item.Time,
		})
		if strings.TrimSpace(item.Notice) != "" {
			s.dispatch.Dispatch(ctx, eventhost.LogNotify{
				DevID:   s.deviceID,
				Message: item.Notice,
			})
		}
	}
}

func buildFragmentSessionKey(sender string, concat smscodec.ConcatInfo, smsc, local string) string {
	refBits := 8
	if concat.RefBits == 16 {
		refBits = 16
	}
	return fmt.Sprintf("sender=%s|ref=%d|bits=%d|sc=%s|local=%s",
		normalizeFragmentIdentity(sender),
		concat.Ref,
		refBits,
		normalizeFragmentIdentity(smsc),
		normalizeFragmentIdentity(local),
	)
}

func normalizeFragmentIdentity(v string) string {
	v = strings.Trim(strings.ToLower(strings.TrimSpace(v)), "<>\"")
	for _, prefix := range []string{"sip:", "sips:", "tel:"} {
		if strings.HasPrefix(v, prefix) {
			v = strings.TrimPrefix(v, prefix)
			break
		}
	}
	if i := strings.IndexAny(v, ";?>"); i >= 0 {
		v = v[:i]
	}
	v = strings.ReplaceAll(v, " ", "")
	return strings.TrimSpace(v)
}

func buildFragmentTimeoutFailure(now time.Time, key string, fragments []smsFragment) (fragmentAuditFailure, expiredSMSFragment) {
	fragments = append([]smsFragment(nil), fragments...)
	sort.Slice(fragments, func(i, j int) bool {
		return fragments[i].Seq < fragments[j].Seq
	})
	total := fragmentTotal(fragments)
	receivedSeqs := fragmentSeqStrings(fragments, false)
	missingSeqs := missingSeqStrings(fragments, total)
	ackedSeqs := fragmentSeqStrings(fragments, true)
	callIDs := fragmentCallIDs(fragments)
	first, _ := fragmentBounds(fragments)
	if first.IsZero() {
		first = now
	}
	sender := fragmentSender(key, fragments)
	assembled := assembleFragmentContent(fragments)
	text := assembled.DisplayText()
	missing := strings.Join(missingSeqs, ",")
	received := len(receivedSeqs)
	content := smscodec.NewTextContent(fmt.Sprintf("[incomplete %d/%d missing=%s] %s", received, total, missing, text))
	notice := formatVoWiFiIncompleteSMSMessage(sender, first, received, total, missing)
	failure := fragmentAuditFailure{
		At:          now,
		Key:         key,
		Sender:      sender,
		Total:       total,
		Received:    received,
		ReceivedSeq: strings.Join(receivedSeqs, ","),
		MissingSeq:  missing,
		Reason:      "timeout_degraded",
		Text:        text,
		CallIDs:     callIDs,
		AckedSeq:    ackedSeqs,
	}
	return failure, expiredSMSFragment{Sender: sender, Content: content, Time: first, Notice: notice}
}

func (s *Service) appendFragmentAuditFailureLocked(failure fragmentAuditFailure) {
	s.fragmentAuditFailures = append(s.fragmentAuditFailures, failure)
	if len(s.fragmentAuditFailures) > fragmentAuditLimit {
		s.fragmentAuditFailures = append([]fragmentAuditFailure(nil), s.fragmentAuditFailures[len(s.fragmentAuditFailures)-fragmentAuditLimit:]...)
	}
}

func (s *Service) fragmentAuditSnapshot() map[string]any {
	if s == nil {
		return map[string]any{}
	}
	s.fragmentMu.Lock()
	defer s.fragmentMu.Unlock()
	failures := append([]fragmentAuditFailure(nil), s.fragmentAuditFailures...)
	return map[string]any{
		"arrived_total":        s.fragmentArrivedTotal,
		"assembled_ok":         s.fragmentAssembledOK,
		"timeout_degraded":     s.fragmentTimeoutDegrade,
		"orphan_late_fragment": s.fragmentOrphanLate,
		"dup_fragment":         s.fragmentDup,
		"mt_sms_dedup_hit":     s.mtSMSDedupHit.Load(),
		"recent_failures":      failures,
	}
}

func fragmentTotal(fragments []smsFragment) int {
	for _, frag := range fragments {
		if frag.Total > 0 {
			return frag.Total
		}
	}
	return len(fragments)
}

func fragmentSeqStrings(fragments []smsFragment, ackedOnly bool) []string {
	seqs := make([]int, 0, len(fragments))
	for _, frag := range fragments {
		if frag.Seq <= 0 || (ackedOnly && !frag.Acked) {
			continue
		}
		seqs = append(seqs, frag.Seq)
	}
	sort.Ints(seqs)
	out := make([]string, 0, len(seqs))
	for _, seq := range seqs {
		out = append(out, strconv.Itoa(seq))
	}
	return out
}

func missingSeqStrings(fragments []smsFragment, total int) []string {
	if total <= 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(fragments))
	for _, frag := range fragments {
		if frag.Seq > 0 {
			seen[frag.Seq] = struct{}{}
		}
	}
	missing := make([]string, 0)
	for seq := 1; seq <= total; seq++ {
		if _, ok := seen[seq]; !ok {
			missing = append(missing, strconv.Itoa(seq))
		}
	}
	return missing
}

func fragmentCallIDs(fragments []smsFragment) []string {
	seen := make(map[string]struct{}, len(fragments))
	out := make([]string, 0, len(fragments))
	for _, frag := range fragments {
		callID := strings.TrimSpace(frag.CallID)
		if callID == "" {
			continue
		}
		if _, ok := seen[callID]; ok {
			continue
		}
		seen[callID] = struct{}{}
		out = append(out, callID)
	}
	sort.Strings(out)
	return out
}

func fragmentBounds(fragments []smsFragment) (time.Time, time.Time) {
	var first, latest time.Time
	for _, frag := range fragments {
		if frag.Arrived.IsZero() {
			continue
		}
		if first.IsZero() || frag.Arrived.Before(first) {
			first = frag.Arrived
		}
		if latest.IsZero() || frag.Arrived.After(latest) {
			latest = frag.Arrived
		}
	}
	return first, latest
}

func assembleFragmentContent(fragments []smsFragment) smscodec.Content {
	fragments = append([]smsFragment(nil), fragments...)
	sort.Slice(fragments, func(i, j int) bool {
		return fragments[i].Seq < fragments[j].Seq
	})
	parts := make([]smscodec.Content, 0, len(fragments))
	for _, frag := range fragments {
		parts = append(parts, frag.Content)
	}
	return smscodec.AssembleContents(parts)
}

func fragmentSender(key string, fragments []smsFragment) string {
	for _, frag := range fragments {
		if sender := strings.TrimSpace(frag.Sender); sender != "" {
			return sender
		}
	}
	return senderFromFragmentKey(key)
}

func senderFromFragmentKey(key string) string {
	for _, part := range strings.Split(key, "|") {
		if strings.HasPrefix(part, "sender=") {
			return strings.TrimPrefix(part, "sender=")
		}
	}
	return strings.TrimSpace(key)
}

func formatVoWiFiIncompleteSMSMessage(sender string, at time.Time, received, total int, missing string) string {
	if at.IsZero() {
		at = time.Now()
	}
	return fmt.Sprintf("VoWiFi incomplete SMS from %s at %s: received %d/%d fragments, missing=%s",
		strings.TrimSpace(sender),
		at.Format("2006-01-02 15:04:05"),
		received,
		total,
		strings.TrimSpace(missing),
	)
}

func (s *Service) fragmentCacheCleanupLoop(ctx context.Context, timeout time.Duration) {
	if timeout <= 0 {
		timeout = fragmentRecentWindow
	}
	tick := fragmentCleanupInterval(timeout)
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.dispatchExpiredFragments(ctx, s.cleanupExpiredFragmentsAt(s.now(), timeout))
		}
	}
}

func fragmentCleanupInterval(timeout time.Duration) time.Duration {
	switch {
	case timeout >= 2*time.Minute:
		return 30 * time.Second
	case timeout >= 30*time.Second:
		return 5 * time.Second
	default:
		return time.Second
	}
}

func fragmentLocalIdentity(s *Service, req *sip.Request) string {
	if req != nil {
		if to := req.To(); to != nil {
			if to.Address.User != "" && to.Address.Host != "" {
				return to.Address.User + "@" + to.Address.Host
			}
			if to.Address.User != "" {
				return to.Address.User
			}
			if to.Address.Host != "" {
				return to.Address.Host
			}
		}
	}
	if s == nil {
		return ""
	}
	switch {
	case strings.TrimSpace(s.publicID) != "":
		return s.publicID
	case strings.TrimSpace(s.imsi) != "":
		return s.imsi
	default:
		return s.localHost
	}
}
