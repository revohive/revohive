package ims

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"go.uber.org/zap"
)

func (s *Service) registrationDue(now time.Time) bool {
	if s == nil || s.closing.Load() || s.reconnectTriggering.Load() {
		return false
	}
	s.expireRegistrationIfNeeded(now)
	state := s.registrationStateSnapshot()
	if !state.NextAttemptAt.IsZero() {
		return !now.Before(state.NextAttemptAt)
	}
	if !state.Registered {
		return !s.closing.Load() && !s.reconnectTriggering.Load()
	}
	return !state.RefreshAt.IsZero() && !now.Before(state.RefreshAt)
}

func (s *Service) subscriptionDue(now time.Time) bool {
	if s == nil {
		return false
	}
	s.expireRegistrationIfNeeded(now)
	state := s.registrationStateSnapshot()
	return state.Registered && state.ContactRegistered && !state.Subscription.InFlight &&
		(state.Subscription.RefreshAt.IsZero() || !now.Before(state.Subscription.RefreshAt))
}

func (s *Service) nextLifecycleWait(fallback time.Duration) time.Duration {
	if fallback <= 0 {
		fallback = defaultRegisterRetryInterval
	}
	if s == nil {
		return fallback
	}
	now := s.now()
	state := s.registrationStateSnapshot()
	wait := fallback
	for _, refreshAt := range []time.Time{state.RefreshAt, state.ExpiresAt, state.NextAttemptAt, state.Subscription.RefreshAt} {
		if refreshAt.IsZero() {
			continue
		}
		until := refreshAt.Sub(now)
		if until <= 0 {
			return time.Millisecond
		}
		if until < wait {
			wait = until
		}
	}
	return wait
}

func (s *Service) recordRegisterSuccess(res *sip.Response) bool {
	expires := registerExpiresSeconds(res)
	if expires <= 0 {
		expires = s.expiresSeconds
	}
	now := s.now()
	refreshAt := now.Add(registerRefreshDuration(expires))
	aor := associatedPublicAOR(res, s.registerRealm())
	before, _ := s.updateRegistrationState(func(state *registrationState) {
		state.Registered = true
		state.ContactRegistered = true
		state.RefreshAt = refreshAt
		state.ExpiresAt = now.Add(time.Duration(expires) * time.Second)
		state.NextAttemptAt = time.Time{}
		state.Subscription.RefreshAt = time.Time{}
		if aor != "" {
			state.AssociatedPublicAOR = aor
		}
	})
	return !before.Registered
}

func (s *Service) deferRegisterRetry(err error, interval time.Duration) {
	interval = s.registerRetryDelay(err, interval)
	now := s.now()
	s.updateRegistrationState(func(state *registrationState) {
		state.RefreshAt = time.Time{}
		state.NextAttemptAt = now.Add(interval)
	})
	var responseErr *RegisterResponseError
	if errors.As(err, &responseErr) && responseErr.StatusCode == statusIntervalTooBrief && responseErr.MinExpires > s.requestedRegisterExpires() {
		s.registerMinExpires.Store(int64(responseErr.MinExpires))
	}
}

func (s *Service) registerRetryDelay(err error, fallback time.Duration) time.Duration {
	if fallback <= 0 {
		fallback = defaultRegisterRetryInterval
	}
	var responseErr *RegisterResponseError
	if !errors.As(err, &responseErr) {
		return fallback
	}
	if responseErr.RetryAfter > 0 {
		return responseErr.RetryAfter
	}
	if responseErr.StatusCode == statusIntervalTooBrief && responseErr.MinExpires > 0 {
		return time.Millisecond
	}
	if s.isTemporaryRegisterStatus(responseErr.StatusCode) {
		if seconds := s.registerPolicy.TemporaryRetrySeconds; seconds > 0 {
			return time.Duration(seconds) * time.Second
		}
		if strings.TrimSpace(s.registerPolicy.ID) != "" {
			return time.Second
		}
		return fallback
	}
	if intSliceContains(s.registerPolicy.ForbiddenStatusCodes, responseErr.StatusCode) {
		return 5 * time.Minute
	}
	if responseErr.StatusCode >= 400 {
		return 10 * time.Minute
	}
	return fallback
}

func (s *Service) isTemporaryRegisterStatus(status int) bool {
	if intSliceContains(s.registerPolicy.TemporaryStatusCodes, status) {
		return true
	}
	switch status {
	case sip.StatusRequestTimeout, sip.StatusTemporarilyUnavailable, sip.StatusInternalServerError,
		sip.StatusBadGateway, sip.StatusServiceUnavailable, sip.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func (s *Service) expireRegistrationIfNeeded(now time.Time) bool {
	if s == nil {
		return false
	}
	expired := false
	before, _ := s.updateRegistrationState(func(state *registrationState) {
		if state.ExpiresAt.IsZero() || now.Before(state.ExpiresAt) {
			return
		}
		expired = true
		state.Registered = false
		state.ContactRegistered = false
		state.SMSReady = false
		state.ExpiresAt = time.Time{}
		state.RefreshAt = time.Time{}
		state.Subscription = registrationEventSubscription{}
	})
	if !expired {
		return false
	}
	expiresAt := before.ExpiresAt
	wasRegistered := before.Registered
	s.clearRegisterAuthorization()
	s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
	if wasRegistered {
		s.logger.Warn("IMS REGISTER 授权已到期，readiness 已撤销",
			zap.String("trace_id", s.traceID),
			zap.String("device_id", s.deviceID),
			zap.Time("expired_at", expiresAt),
		)
		if s.reconnectHandler != nil && !s.closing.Load() {
			s.TriggerFastReconnect("registration_expired")
		} else if s.dispatch != nil {
			s.dispatch.Dispatch(context.Background(), eventhost.IMSRecoveryNeeded{
				DevID: s.deviceID, Reason: "registration_expired", Time: now,
			})
		}
	}
	return wasRegistered
}

func (s *Service) recordSubscriptionSuccess(code, expires int) {
	if expires <= 0 {
		expires = s.expiresSeconds
	}
	now := s.now()
	refreshAfter := time.Duration(expires) * time.Second
	if refreshAfter > registrationSubscriptionRefreshLeeway {
		refreshAfter -= registrationSubscriptionRefreshLeeway
	}
	s.updateRegistrationState(func(state *registrationState) {
		state.Subscription.SentAt = now
		state.Subscription.Expires = expires
		state.Subscription.RefreshAt = now.Add(refreshAfter)
		state.Subscription.LastCode = code
		state.Subscription.LastError = ""
	})
}

func (s *Service) recordSubscriptionFailure(err error) {
	interval := s.registerRetryInterval
	if interval <= 0 {
		interval = defaultRegisterRetryInterval
	}
	now := s.now()
	s.updateRegistrationState(func(state *registrationState) {
		state.Subscription.SentAt = now
		state.Subscription.RefreshAt = now.Add(interval)
		state.Subscription.LastCode = 0
		if err != nil {
			state.Subscription.LastError = err.Error()
		}
	})
}

func (s *Service) clearRegistrationSubscription() {
	s.updateRegistrationState(func(state *registrationState) {
		state.Subscription = registrationEventSubscription{}
	})
}

func (s *Service) signalLifecycleWake() {
	if s == nil || s.lifecycleWake == nil {
		return
	}
	select {
	case s.lifecycleWake <- struct{}{}:
	default:
	}
}

func (s *Service) scheduleRegistrationRecovery() {
	if s == nil || !s.registrationRecoveryPending.CompareAndSwap(false, true) {
		return
	}
	s.startMu.Lock()
	ctx := s.runCtx
	s.startMu.Unlock()
	if ctx == nil {
		s.registrationRecoveryPending.Store(false)
		return
	}
	delay := s.registrationRecoveryDelay
	go func() {
		defer s.registrationRecoveryPending.Store(false)
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		s.resetRegistrationState(false)
		s.clearRegisterAuthorization()
		if s.dispatch != nil {
			s.dispatch.Dispatch(context.Background(), eventhost.IMSRecoveryNeeded{
				DevID: s.deviceID, Reason: "registration_contact_terminated", Time: s.now(),
			})
		}
		s.signalLifecycleWake()
	}()
}

func headerValue(req *sip.Request, name string) string {
	if req == nil {
		return ""
	}
	if h := req.GetHeader(name); h != nil {
		return strings.TrimSpace(h.Value())
	}
	return ""
}

func newSubscriptionCallID() string {
	var b [10]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%x", time.Now().UnixNano())
}
