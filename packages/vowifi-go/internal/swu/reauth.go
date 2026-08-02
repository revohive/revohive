package swu

import (
	"context"
	"github.com/iniwex5/vowifi-go/internal/eapaka"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"go.uber.org/zap"
	"time"
)

func (s *Session) Reauthenticate() {
	if s == nil {
		return
	}
	s.mu.RLock()
	ch := s.reauthTrigger
	closed := s.closed
	s.mu.RUnlock()
	if closed || ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Session) StartIKEReauth(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	return s.startIKEReauth(ctx, secondsDuration(s.reauthIntervalSeconds()))
}

func (s *Session) startIKEReauth(ctx context.Context, interval time.Duration) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	timerCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		return context.Canceled
	}
	if s.reauthTrigger == nil {
		s.reauthTrigger = make(chan struct{}, 1)
	}
	if s.reauthCancel != nil {
		s.mu.Unlock()
		cancel()
		return nil
	}
	s.reauthCancel = cancel
	s.mu.Unlock()
	go s.runIKEReauthLoop(timerCtx, interval)
	return nil
}

func (s *Session) runIKEReauthLoop(ctx context.Context, interval time.Duration) {
	var timer *time.Timer
	var timerC <-chan time.Time
	if interval > 0 {
		timer = time.NewTimer(ikeReauthDelay(interval))
		timerC = timer.C
		defer timer.Stop()
	}
	resetTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(ikeReauthDelay(interval))
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timerC:
			if err := s.performIKEReauthentication(ctx); err != nil {
				if ctx.Err() == nil {
					s.logger.Warn("IKE 重认证失败，触发会话恢复", s.swuLogFields(zap.Error(err))...)
					s.triggerSessionDown()
				}
				return
			}
			resetTimer()
		case <-s.reauthTrigger:
			if err := s.performIKEReauthentication(ctx); err != nil {
				if ctx.Err() == nil {
					s.logger.Warn("IKE 重认证失败，触发会话恢复", s.swuLogFields(zap.Error(err))...)
					s.triggerSessionDown()
				}
				return
			}
			resetTimer()
		}
	}
}

func (s *Session) performIKEReauthentication(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.reauthMu.Lock()
	defer s.reauthMu.Unlock()
	s.ikeMaintenanceMu.Lock()
	defer s.ikeMaintenanceMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	expectedNetwork := s.CPConfig()
	// G4: quiesce the old SA's timers before re-handshaking (so DPD doesn't fire
	// against keys that resetForReauthentication is about to wipe), then
	// re-handshake + re-bring-up the established phase. The IKE runtime and the
	// inner-packet endpoint persist across reauth: both are Session resources,
	// while their IKE/Child SA state is replaced underneath them.
	s.stopEstablishedTimers()
	_ = s.SendDeleteIKESA(ctx)
	s.resetForReauthentication()
	return s.connectOnce(ctx, &expectedNetwork)
}

func (s *Session) resetForReauthentication() {
	if s == nil {
		return
	}
	// Keep the endpoint object stable. runtimehost's IMS netstack binds this
	// endpoint once for the Session lifetime, and WritePacket/ReadPacket resolve
	// the active Child SA through Session on every packet. Closing and replacing
	// it here strands the still-live IMS bridge on a permanently closed object.
	s.mu.Lock()
	oldKeys := s.keys
	s.spii = randomUint64()
	s.spir = 0
	s.childSPIi = s.cfg.ChildSPIi
	s.childSPIr = 0
	s.ni = nil
	s.nr = nil
	s.dh = nil
	s.keys = nil
	s.childSAIn = nil
	s.childSAOut = nil
	s.cpConfig = ikev2.CPConfig{}
	s.tsi = nil
	s.tsr = nil
	s.msgBuffer = nil
	s.respMsgBuffer = nil
	s.responderIDr = nil
	s.eapKeys = eapaka.Keys{}
	s.eapKeySet = false
	s.eapIdentity = ""
	s.akaIdentityTranscript = nil
	s.established = false
	s.natDetected = false
	s.nextMessageID = 0
	s.lastRekeyTime = time.Time{}
	s.lastIKERekeyTime = time.Time{}
	// Drop stale IKE_SA_INIT cookie and any half-reassembled SKF set from the
	// prior SA so they cannot leak into the fresh exchange.
	s.cookie = nil
	s.sendCookie = false
	s.fragments = newFragmentBuffer()
	if s.ikeFrags != nil {
		s.ikeFrags.reset()
	}
	s.mu.Unlock()
	wipeIKESAKeys(oldKeys)
	// Drain a pending reauth signal so the fresh SA isn't immediately re-kicked.
	select {
	case <-s.reauthTrigger:
	default:
	}
}
