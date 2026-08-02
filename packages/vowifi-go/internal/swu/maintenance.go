package swu

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	mathrand "math/rand"
	"sync"
	"time"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
	"go.uber.org/zap"
)

// maintenanceState owns all session timers and serializes SA maintenance.
type maintenanceState struct {
	natCancel        context.CancelFunc
	dpdCancel        context.CancelFunc
	childRekeyCancel context.CancelFunc
	ikeRekeyCancel   context.CancelFunc
	reauthCancel     context.CancelFunc
	reauthTrigger    chan struct{}
	ikeMaintenanceMu sync.Mutex
	reauthMu         sync.Mutex
	lastRekeyTime    time.Time
	lastIKERekeyTime time.Time
	authLifetime     int
}

// DPDProbe sends an empty encrypted INFORMATIONAL and waits for the peer's
// response. The TaskManager retransmits it; if the retransmission budget is
// exhausted the peer is unreachable and the session is signalled down.
func (s *Session) DPDProbe(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	maintenanceWaitStarted := time.Now()
	s.ikeMaintenanceMu.Lock()
	maintenanceWait := time.Since(maintenanceWaitStarted)
	defer s.ikeMaintenanceMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	probeStarted := time.Now()
	reply, err := s.sendEncryptedWithRetry(ctx, ikev2.ExchangeINFORMATIONAL, nil)
	if err != nil {
		if errors.Is(err, ErrRetransmissionExhausted) {
			s.mu.RLock()
			spii, spir := s.spii, s.spir
			lastInbound := s.lastInboundTime
			s.mu.RUnlock()
			lastInboundAge := time.Duration(0)
			if !lastInbound.IsZero() {
				lastInboundAge = time.Since(lastInbound)
			}
			s.logger.Warn("DPD probe exhausted retransmissions; signalling session down",
				s.swuLogFields(
					zap.Uint64("spi_i", spii),
					zap.Uint64("spi_r", spir),
					zap.Duration("maintenance_wait", maintenanceWait),
					zap.Duration("elapsed", time.Since(probeStarted)),
					zap.Duration("last_inbound_age", lastInboundAge),
				)...,
			)
			s.triggerSessionDown()
		}
		return err
	}
	for _, datagram := range reply {
		header, err := ikev2.DecodeHeader(datagram)
		if err != nil {
			return fmt.Errorf("decode DPD response header: %w", err)
		}
		if header.NextPayload != ikev2.PayloadSK && header.NextPayload != ikev2.PayloadSKF {
			return errors.New("DPD response is not integrity protected")
		}
	}
	packet, _, err := s.decryptReply(reply)
	if err != nil {
		return fmt.Errorf("authenticate DPD response: %w", err)
	}
	if packet == nil || packet.Header == nil || packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL || packet.Header.Flags&ikev2.FlagResponse == 0 {
		return errors.New("invalid DPD response")
	}
	return nil
}

func (s *Session) StartDPD(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	interval := secondsDuration(s.dpdIntervalSeconds())
	if interval <= 0 {
		return nil
	}
	return s.startDPD(ctx, interval)
}

func (s *Session) startDPD(ctx context.Context, interval time.Duration) error {
	if s == nil {
		return ErrNotImplemented
	}
	if interval <= 0 {
		return nil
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
	if s.dpdCancel != nil {
		s.mu.Unlock()
		cancel()
		return nil
	}
	s.dpdCancel = cancel
	s.mu.Unlock()
	go s.runDPDLoop(timerCtx, interval)
	return nil
}

func (s *Session) runDPDLoop(ctx context.Context, interval time.Duration) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := s.DPDProbe(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, ErrRetransmissionExhausted) {
				s.logger.Warn("DPD probe failed", s.swuLogFields(zap.Error(err))...)
			}
			timer.Reset(interval)
		}
	}
}

func (s *Session) SendNATKeepalive() error {
	if s == nil {
		return ErrNotImplemented
	}
	socket, err := s.requireSocket()
	if err != nil {
		return err
	}
	return socket.SendNATKeepalive()
}

func (s *Session) StartNATKeepalive(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	interval := secondsDuration(s.natKeepaliveSeconds())
	if interval <= 0 {
		return nil
	}
	return s.startNATKeepalive(ctx, interval)
}

func (s *Session) startNATKeepalive(ctx context.Context, interval time.Duration) error {
	if s == nil {
		return ErrNotImplemented
	}
	if interval <= 0 {
		return nil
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
	if s.natCancel != nil {
		s.mu.Unlock()
		cancel()
		return nil
	}
	s.natCancel = cancel
	s.mu.Unlock()
	go s.runNATKeepaliveLoop(timerCtx, interval)
	return nil
}

func (s *Session) runNATKeepaliveLoop(ctx context.Context, interval time.Duration) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			_ = s.SendNATKeepalive()
			timer.Reset(interval)
		}
	}
}

func (s *Session) requireSocket() (swutransport.OuterTransport, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, context.Canceled
	}
	if s.socket == nil {
		return nil, errors.New("SWu socket unavailable")
	}
	return s.socket, nil
}

func (s *Session) nextIKEMessageID() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextMessageID
	s.nextMessageID++
	return id
}

func (s *Session) dpdIntervalSeconds() int {
	if s == nil || s.cfg == nil {
		return 0
	}
	return s.cfg.DPDIntervalSeconds
}

func (s *Session) natKeepaliveSeconds() int {
	if s == nil || s.cfg == nil {
		return 0
	}
	return s.cfg.NATKeepaliveSeconds
}

func (s *Session) childSARekeyIntervalSeconds() int {
	if s == nil || s.cfg == nil {
		return 0
	}
	if lifetime := s.authLifetimeIntervalSeconds(); lifetime > 0 {
		return int(0.8 * float64(lifetime))
	}
	if s.cfg.ChildSARekeyIntervalSeconds > 0 {
		return s.cfg.ChildSARekeyIntervalSeconds
	}
	return int(0.8 * float64(defaultSALifetimeSeconds))
}

func (s *Session) ikeSARekeyIntervalSeconds() int {
	if s == nil || s.cfg == nil {
		return 0
	}
	if lifetime := s.authLifetimeIntervalSeconds(); lifetime > 0 {
		return int(0.875 * float64(lifetime))
	}
	if s.cfg.IKESARekeyIntervalSeconds > 0 {
		return s.cfg.IKESARekeyIntervalSeconds
	}
	return int(0.875 * float64(defaultSALifetimeSeconds))
}

func (s *Session) reauthIntervalSeconds() int {
	if s == nil || s.cfg == nil {
		return 0
	}
	if lifetime := s.authLifetimeIntervalSeconds(); lifetime > 0 {
		// start at 90%; ikeReauthDelay adds less than 10% positive jitter, keeping
		// the actual attempt strictly before the advertised hard deadline.
		deadlineSafe := lifetime * 9 / 10
		if deadlineSafe <= 0 {
			deadlineSafe = 1
		}
		if s.cfg.ReauthIntervalSeconds == 0 || s.cfg.ReauthIntervalSeconds > deadlineSafe {
			return deadlineSafe
		}
	}
	if s.cfg.ReauthIntervalSeconds > 0 {
		return s.cfg.ReauthIntervalSeconds
	}
	return defaultSALifetimeSeconds * 9 / 10
}

func (s *Session) authLifetimeIntervalSeconds() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.authLifetime
}

func (s *Session) applyAuthLifetime(lifetime int, source string, rearm bool) error {
	if s == nil || lifetime <= 0 {
		return errors.New("AUTH_LIFETIME must be positive")
	}
	s.mu.Lock()
	s.authLifetime = lifetime
	established := s.established
	ctx := s.sessionCtx
	if ctx == nil {
		ctx = context.Background()
	}
	var cancels []context.CancelFunc
	if rearm && established {
		cancels = []context.CancelFunc{s.childRekeyCancel, s.ikeRekeyCancel, s.reauthCancel}
		s.childRekeyCancel = nil
		s.ikeRekeyCancel = nil
		s.reauthCancel = nil
	}
	s.mu.Unlock()
	s.logAuthLifetimeUpdated(lifetime, source)
	for _, cancel := range cancels {
		if cancel != nil {
			cancel()
		}
	}
	if !rearm || !established {
		return nil
	}
	if err := s.StartChildSARekey(ctx); err != nil {
		return err
	}
	if err := s.StartIKESARekey(ctx); err != nil {
		return err
	}
	if err := s.StartIKEReauth(ctx); err != nil {
		return err
	}
	s.logSARekeyTimerParams()
	return nil
}

func secondsDuration(seconds int) time.Duration {
	if seconds <= 0 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

func childRekeyDelay(interval time.Duration) time.Duration {
	if interval <= 10*time.Second {
		return interval
	}
	return interval - time.Duration(mathrand.Int63n(int64(10*time.Second)))
}

func ikeReauthDelay(interval time.Duration) time.Duration {
	if interval <= 0 {
		return 0
	}
	jitterBase := interval / 10
	if jitterBase <= 0 {
		return interval
	}
	return interval + time.Duration(mathrand.Int63n(int64(jitterBase)))
}

func optionalContext(ctxs ...context.Context) context.Context {
	for _, ctx := range ctxs {
		if ctx != nil {
			return ctx
		}
	}
	return context.Background()
}

func uint32Bytes(v uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, v)
	return out
}
