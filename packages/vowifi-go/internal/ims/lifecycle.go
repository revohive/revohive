package ims

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/emiago/sipgo/sip"
	"go.uber.org/zap"
)

const (
	defaultRegisterRetryInterval  = 30 * time.Second
	defaultDeregisterTimeout      = 8 * time.Second
	deregisterFirstAttemptTimeout = 3500 * time.Millisecond
	deregisterRetryDelay          = 250 * time.Millisecond
	deregisterMaxAttempts         = 2
)

func (s *Service) Start(ctx context.Context) error {
	if s == nil {
		return ErrNotRegistered
	}
	if s.sipTx == nil {
		return nil
	}
	if s.closing.Load() {
		return ErrNotRegistered
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.startMu.Lock()
	defer s.startMu.Unlock()
	if s.cancel != nil {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	inboundCtx, inboundCancel := context.WithCancel(context.WithoutCancel(ctx))
	s.runCtx = runCtx
	s.cancel = cancel
	s.inboundCancel = inboundCancel
	s.done = make(chan struct{})
	if monitor, ok := s.sipTx.(sipInboundTransportMonitor); ok {
		monitor.SetInboundTransportHandler(s.handleInboundTransportState)
	}
	if inbound, ok := s.sipTx.(SIPInboundTransport); ok {
		inbound.SetInboundHandler(sip.MESSAGE, s.handleInboundMESSAGEFromTransport)
		inbound.SetInboundHandler(sip.NOTIFY, s.handleInboundNOTIFYFromTransport)
		if err := inbound.StartInbound(inboundCtx); err != nil {
			cancel()
			inboundCancel()
			s.runCtx = nil
			s.cancel = nil
			s.inboundCancel = nil
			s.done = nil
			return err
		}
	}
	interval := s.registerRetryInterval
	if interval <= 0 {
		interval = defaultRegisterRetryInterval
	}
	go s.runServiceLoops(runCtx, interval, s.done)
	return nil
}

func (s *Service) Close() error {
	return s.CloseContext(context.Background())
}

func (s *Service) CloseContext(ctx context.Context) error {
	return s.closeContext(ctx, true)
}

// CloseForNetworkChange tears down the IMS userspace network without trying to
// deregister its Contact. Once SWu reauthentication assigns a different inner
// address, the old source address is no longer routable through the new Child
// SA, so a deregistration attempt can only consume its timeout.
func (s *Service) CloseForNetworkChange(ctx context.Context) error {
	return s.closeContext(ctx, false)
}

func (s *Service) closeContext(ctx context.Context, deregister bool) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.closeOnce.Do(func() {
		s.closeErr = s.shutdown(ctx, deregister)
		if s.closeDone != nil {
			close(s.closeDone)
		}
	})
	if s.closeDone != nil {
		<-s.closeDone
	}
	return s.closeErr
}

func (s *Service) shutdown(ctx context.Context, deregister bool) error {
	s.closing.Store(true)
	s.stopRPAckJobs()
	if s.businessCancel != nil {
		s.businessCancel()
	}
	s.rpAckJobs.Wait()
	s.startMu.Lock()
	cancel := s.cancel
	inboundCancel := s.inboundCancel
	done := s.done
	s.runCtx = nil
	s.cancel = nil
	s.inboundCancel = nil
	s.startMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	s.startMu.Lock()
	if s.done == done {
		s.done = nil
	}
	s.startMu.Unlock()

	// Stop new business transactions and wait for any in-flight MO SMS before
	// withdrawing the Contact on the still-protected client flow.
	s.smsSendMu.Lock()
	var deregisterErr error
	if deregister && s.registrationStateSnapshot().ContactRegistered && s.sipTx != nil {
		timeout := s.deregisterTimeout
		if timeout <= 0 {
			timeout = defaultDeregisterTimeout
		}
		deregisterCtx, cancelDeregister := context.WithTimeout(ctx, timeout)
		deregisterErr = s.deregisterWithRetry(deregisterCtx)
		cancelDeregister()
		if deregisterErr != nil {
			s.logger.Warn("IMS 主动去注册失败，网络注册可能残留",
				zap.String("trace_id", s.traceID),
				zap.String("device_id", s.deviceID),
				zap.Duration("timeout", timeout),
				zap.String("outcome", deregisterFailureOutcome(deregisterErr)),
				zap.Error(deregisterErr),
			)
		}
	}
	s.resetRegistrationState(false)
	s.clearRegisterAuthorization()
	s.smsSendMu.Unlock()

	var cleanupErr error
	if closer, ok := s.sipTx.(interface{ Close() error }); ok {
		cleanupErr = closer.Close()
	}
	if inboundCancel != nil {
		inboundCancel()
	}
	cleanupErr = errors.Join(cleanupErr, s.closeIPSec3GPP())
	return errors.Join(deregisterErr, cleanupErr)
}

func (s *Service) deregisterWithRetry(ctx context.Context) error {
	firstCtx, cancelFirst := context.WithTimeout(ctx, deregisterFirstAttemptTimeout)
	firstErr := s.deregister(firstCtx)
	cancelFirst()
	if firstErr == nil || !shouldRetryDeregister(ctx, firstErr) {
		return firstErr
	}

	remaining := contextRemaining(ctx)
	s.logger.Warn("IMS 主动去注册请求未发送，将重试",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.Int("attempt", 1),
		zap.Int("max_attempts", deregisterMaxAttempts),
		zap.Duration("retry_in", deregisterRetryDelay),
		zap.Duration("remaining_budget", remaining),
		zap.Error(firstErr),
	)

	timer := time.NewTimer(deregisterRetryDelay)
	select {
	case <-timer.C:
	case <-ctx.Done():
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		return errors.Join(firstErr, ctx.Err())
	}

	secondErr := s.deregister(ctx)
	if secondErr == nil {
		s.logger.Info("IMS 主动去注册重试成功",
			zap.String("trace_id", s.traceID),
			zap.String("device_id", s.deviceID),
			zap.Int("attempt", deregisterMaxAttempts),
		)
	}
	return secondErr
}

func shouldRetryDeregister(ctx context.Context, err error) bool {
	if err == nil || ctx == nil || ctx.Err() != nil || !errors.Is(err, ErrSIPRequestNotSent) {
		return false
	}
	return !errors.Is(err, context.Canceled) &&
		!errors.Is(err, net.ErrClosed) &&
		!errors.Is(err, ErrNoSIPTransport)
}

func deregisterFailureOutcome(err error) string {
	if errors.Is(err, ErrSIPRequestNotSent) {
		return "not_sent"
	}
	var responseErr *RegisterResponseError
	if errors.As(err, &responseErr) {
		return "response_rejected"
	}
	return "outcome_unknown"
}

func contextRemaining(ctx context.Context) time.Duration {
	if ctx == nil {
		return 0
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0
	}
	remaining := time.Until(deadline)
	if remaining < 0 {
		return 0
	}
	return remaining
}

func (s *Service) runServiceLoops(ctx context.Context, registerInterval time.Duration, done chan struct{}) {
	defer func() {
		if done != nil {
			close(done)
		}
	}()
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		s.registrationLoop(ctx, registerInterval)
	}()
	go func() {
		defer wg.Done()
		s.fragmentCacheCleanupLoop(ctx, fragmentRecentWindow)
	}()
	go func() {
		defer wg.Done()
		s.sipKeepaliveLoop(ctx)
	}()
	wg.Wait()
}

func (s *Service) registrationLoop(ctx context.Context, interval time.Duration) {
	consecutiveTransportFailures := 0
	for {
		now := s.now()
		if s.registrationDue(now) {
			err := s.Register(ctx)
			if err == nil {
				consecutiveTransportFailures = 0
			} else if ctx.Err() == nil {
				if errors.Is(err, ErrRegisterAuthorizationUnavailable) {
					consecutiveTransportFailures = 0
					s.notifyRegisterError(err)
					s.TriggerFastReconnect("register_authorization_unavailable")
					continue
				}
				if s.registerTransportFailuresExhausted(err, &consecutiveTransportFailures) {
					s.notifyRegisterError(err)
					s.deferRegisterRetry(err, interval)
					s.TriggerFastReconnect("register_transport_candidates_exhausted")
					consecutiveTransportFailures = 0
					continue
				}
				switched, switchErr := s.advanceRegistrarForNextRetry(ctx, err)
				if switchErr != nil {
					s.logger.Warn("IMS REGISTER P-CSCF 候选切换失败",
						zap.String("trace_id", s.traceID),
						zap.String("device_id", s.deviceID),
						zap.Error(switchErr),
					)
					s.deferRegisterRetry(err, interval)
					s.TriggerFastReconnect("register_registrar_switch_failed")
				} else if switched {
					s.deferRegisterRetry(nil, time.Millisecond)
				} else {
					s.deferRegisterRetry(err, interval)
				}
				s.notifyRegisterError(err)
			}
		}
		if s.subscriptionDue(s.now()) {
			if err := s.SubscribeRegistration(ctx); err != nil && ctx.Err() == nil {
				s.logger.Warn("IMS 注册事件订阅失败，将重试",
					zap.String("trace_id", s.traceID),
					zap.String("device_id", s.deviceID),
					zap.Error(err),
				)
			}
		}
		timer := time.NewTimer(s.nextLifecycleWait(interval))
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-s.lifecycleWake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}
}

func (s *Service) registerTransportFailuresExhausted(err error, failures *int) bool {
	if failures == nil {
		return false
	}
	var transportErr *RegisterTransportError
	if !errors.As(err, &transportErr) {
		*failures = 0
		return false
	}
	*failures++
	s.registrarMu.RLock()
	candidateCount := len(s.registrarCandidates)
	s.registrarMu.RUnlock()
	// A single registrar gets one retry for a transient packet loss. With
	// multiple registrars, exhaust each candidate once before rebuilding SWu.
	budget := candidateCount
	if budget < 2 {
		budget = 2
	}
	return *failures >= budget
}

func (s *Service) notifyRegisterError(err error) {
	if s == nil || err == nil || s.registerErrorHandler == nil {
		return
	}
	s.registerErrorHandler(err)
}
