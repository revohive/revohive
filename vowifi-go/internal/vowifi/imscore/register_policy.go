package imscore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iniwex5/vowifi-go/internal/vowifi/sipkit"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"go.uber.org/zap"
)

const statusIntervalTooBrief = 423

var defaultInitialRejectFallbackStatusCodes = []int{
	400,
	403,
	480,
	500,
}

func cloneRegisterPolicy(in RegisterPolicy) RegisterPolicy {
	in.ID = strings.TrimSpace(in.ID)
	in.TemporaryStatusCodes = append([]int(nil), in.TemporaryStatusCodes...)
	in.ForbiddenStatusCodes = append([]int(nil), in.ForbiddenStatusCodes...)
	in.InitialRejectFallbackStatusCodes = append([]int(nil), in.InitialRejectFallbackStatusCodes...)
	return in
}

func intSliceContains(values []int, target int) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func normalizedRegistrarCandidates(current string, candidates []string) []string {
	out := make([]string, 0, len(candidates)+1)
	seen := make(map[string]struct{}, len(candidates)+1)
	for _, candidate := range append([]string{current}, candidates...) {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		key := strings.ToLower(candidate)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, candidate)
	}
	return out
}

type sipRegistrarSelector interface {
	SelectRegistrar(context.Context, string) error
}

func (s *Service) advanceRegistrarForNextRetry(ctx context.Context, err error) (bool, error) {
	var responseErr *RegisterResponseError
	var transportErr *RegisterTransportError
	if s == nil {
		return false, nil
	}
	status := 0
	eligible := errors.As(err, &transportErr)
	if errors.As(err, &responseErr) && responseErr.StatusCode > 0 {
		status = responseErr.StatusCode
		initialFallbackStatuses := s.registerPolicy.InitialRejectFallbackStatusCodes
		if len(initialFallbackStatuses) == 0 {
			initialFallbackStatuses = defaultInitialRejectFallbackStatusCodes
		}
		isInitialFallback := responseErr.Operation == registerInitial.String() &&
			s.enableInitialRejectFallback &&
			intSliceContains(initialFallbackStatuses, responseErr.StatusCode)
		eligible = s.isTemporaryRegisterStatus(responseErr.StatusCode) || isInitialFallback
	}
	if !eligible {
		return false, nil
	}
	selector, ok := s.sipTx.(sipRegistrarSelector)
	s.registrarMu.RLock()
	candidates := append([]string(nil), s.registrarCandidates...)
	current := s.registrarIndex
	s.registrarMu.RUnlock()
	if !ok || len(candidates) < 2 {
		return false, nil
	}

	now := s.now()
	retryAt := now.Add(s.registerRetryDelay(err, s.registerRetryInterval))
	s.registrarMu.Lock()
	if current < 0 || current >= len(candidates) {
		current = 0
	}
	s.registrarUnavailableUntil[strings.ToLower(candidates[current])] = retryAt
	next := -1
	for offset := 1; offset < len(candidates); offset++ {
		candidate := (current + offset) % len(candidates)
		unavailableUntil := s.registrarUnavailableUntil[strings.ToLower(candidates[candidate])]
		if unavailableUntil.IsZero() || !now.Before(unavailableUntil) {
			next = candidate
			break
		}
	}
	s.registrarMu.Unlock()
	if next < 0 {
		return false, nil
	}

	s.smsSendMu.Lock()
	defer s.smsSendMu.Unlock()
	s.registerMu.Lock()
	defer s.registerMu.Unlock()
	if err := s.closeIPSec3GPP(); err != nil {
		return false, fmt.Errorf("remove protected registrar path: %w", err)
	}
	nextRegistrar := candidates[next]
	if err := selector.SelectRegistrar(ctx, nextRegistrar); err != nil {
		return false, fmt.Errorf("select registrar %s: %w", nextRegistrar, err)
	}

	s.registrarMu.Lock()
	previous := s.remoteAddr
	s.remoteAddr = nextRegistrar
	s.registrarIndex = next
	s.transport = "udp"
	if s.autoRegisterRoute {
		s.routeSet = DefaultRegisterRouteSet(nextRegistrar, s.transport)
	}
	s.registrarMu.Unlock()
	s.registerCallID = sipkit.NewCallID(s.localHost)
	s.registerFromTag = sipkit.NewTag()
	s.registerCSeq = 0
	if strings.EqualFold(strings.TrimSpace(s.contactUserMode), "uuid") {
		s.contactUser = newContactUUID()
	}
	s.securityClientSPI = 0
	s.securityClientSPIs = 0
	s.securityClientPort = 0
	s.securityClientPortS = 0
	s.ensureSecurityClientParameters()
	s.registered.Store(false)
	s.contactRegistered.Store(false)
	s.smsReady.Store(false)
	s.clearRegisterAuthorization()
	s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
	s.lifecycleMu.Lock()
	s.associatedPublicAOR = ""
	s.registerRefreshAt = time.Time{}
	s.registrationExpiresAt = time.Time{}
	s.nextRegisterAttemptAt = time.Time{}
	s.subscription = registrationEventSubscription{}
	s.lifecycleMu.Unlock()
	if s.dispatch != nil {
		s.dispatch.Dispatch(context.Background(), eventhost.IMSRecoveryNeeded{
			DevID: s.deviceID, Reason: "register_registrar_switch", Time: now,
		})
	}
	s.logger.Warn("IMS REGISTER 切换 P-CSCF 候选",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.String("previous_registrar", previous),
		zap.String("next_registrar", nextRegistrar),
		zap.Int("status", status),
		zap.Time("previous_unavailable_until", retryAt),
	)
	return true, nil
}

func (s *Service) currentRegistrar() string {
	if s == nil {
		return ""
	}
	s.registrarMu.RLock()
	defer s.registrarMu.RUnlock()
	return strings.TrimSpace(s.remoteAddr)
}

func (s *Service) registerRouteSetSnapshot() []string {
	if s == nil {
		return nil
	}
	s.registrarMu.RLock()
	defer s.registrarMu.RUnlock()
	return append([]string(nil), s.routeSet...)
}
