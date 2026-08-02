package imscore

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/emiago/sipgo/sip"
	"go.uber.org/zap"
)

const (
	defaultRegisterRetryInterval = 30 * time.Second
	defaultDeregisterTimeout     = 5 * time.Second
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
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.closeOnce.Do(func() {
		s.closeErr = s.shutdown(ctx)
		if s.closeDone != nil {
			close(s.closeDone)
		}
	})
	if s.closeDone != nil {
		<-s.closeDone
	}
	return s.closeErr
}

func (s *Service) shutdown(ctx context.Context) error {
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
	if s.contactRegistered.Load() && s.sipTx != nil {
		timeout := s.deregisterTimeout
		if timeout <= 0 {
			timeout = defaultDeregisterTimeout
		}
		deregisterCtx, cancelDeregister := context.WithTimeout(ctx, timeout)
		deregisterErr = s.deregister(deregisterCtx)
		cancelDeregister()
		if deregisterErr != nil {
			s.logger.Warn("IMS 主动去注册失败，网络注册可能残留",
				zap.String("trace_id", s.traceID),
				zap.String("device_id", s.deviceID),
				zap.Duration("timeout", timeout),
				zap.Error(deregisterErr),
			)
		}
	}
	s.registered.Store(false)
	s.contactRegistered.Store(false)
	s.smsReady.Store(false)
	s.clearRegisterAuthorization()
	s.lifecycleMu.Lock()
	s.registerRefreshAt = time.Time{}
	s.registrationExpiresAt = time.Time{}
	s.nextRegisterAttemptAt = time.Time{}
	s.subscription = registrationEventSubscription{}
	s.lifecycleMu.Unlock()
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
	for {
		now := s.now()
		s.expireRegistrationIfNeeded(now)
		if s.registrationDue(now) {
			if err := s.Register(ctx); err != nil && ctx.Err() == nil {
				if errors.Is(err, ErrRegisterAuthorizationUnavailable) {
					s.notifyRegisterError(err)
					s.TriggerFastReconnect("register_authorization_unavailable")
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

func (s *Service) notifyRegisterError(err error) {
	if s == nil || err == nil || s.registerErrorHandler == nil {
		return
	}
	s.registerErrorHandler(err)
}
