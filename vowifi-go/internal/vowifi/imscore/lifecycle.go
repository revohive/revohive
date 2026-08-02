package imscore

import (
	"context"
	"sync"
	"time"
)

const defaultRegisterRetryInterval = 30 * time.Second

func (s *Service) Start(ctx context.Context) error {
	if s == nil {
		return ErrNotRegistered
	}
	if s.sipTx == nil {
		return nil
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
	s.cancel = cancel
	s.done = make(chan struct{})
	if inbound, ok := s.sipTx.(SIPInboundTransport); ok {
		inbound.SetInboundMESSAGEHandler(s.handleInboundMESSAGEFromTransport)
		if err := inbound.StartInbound(runCtx); err != nil {
			cancel()
			s.cancel = nil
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
	if s == nil {
		return nil
	}
	s.startMu.Lock()
	cancel := s.cancel
	done := s.done
	s.cancel = nil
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
	if err := s.closeIPSec3GPP(); err != nil {
		return err
	}
	if closer, ok := s.sipTx.(interface{ Close() error }); ok {
		return closer.Close()
	}
	return nil
}

func (s *Service) runServiceLoops(ctx context.Context, registerInterval time.Duration, done chan struct{}) {
	defer func() {
		if done != nil {
			close(done)
		}
	}()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.keepaliveLoop(ctx, registerInterval)
	}()
	go func() {
		defer wg.Done()
		s.fragmentCacheCleanupLoop(ctx, fragmentRecentWindow)
	}()
	wg.Wait()
}

func (s *Service) keepaliveLoop(ctx context.Context, interval time.Duration) {
	for {
		if !s.IsRegistered() {
			if err := s.Register(ctx); err != nil && ctx.Err() == nil {
				s.notifyRegisterError(err)
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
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
