package imscore

import (
	"context"
	"fmt"
	mathrand "math/rand/v2"
	"strconv"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"go.uber.org/zap"
)

const (
	defaultSIPKeepalivePongTimeout = 10 * time.Second
	defaultSIPKeepaliveMinInterval = 95 * time.Second
	defaultSIPKeepaliveMaxInterval = 120 * time.Second
)

type sipInboundTransportMonitor interface {
	SetInboundTransportHandler(func(bool, error))
	InboundTransportReady() bool
}

type sipCRLFKeepaliveTransport interface {
	SendCRLFKeepalive(context.Context) error
}

type sipKeepalivePolicy struct {
	minInterval time.Duration
	maxInterval time.Duration
}

func (p sipKeepalivePolicy) enabled() bool {
	return p.minInterval > 0 && p.maxInterval >= p.minInterval
}

func (p sipKeepalivePolicy) nextDelay() time.Duration {
	if !p.enabled() || p.minInterval == p.maxInterval {
		return p.maxInterval
	}
	return p.minInterval + time.Duration(mathrand.Int64N(int64(p.maxInterval-p.minInterval)+1))
}

func (s *Service) configureRegistrationKeepalive(res *sip.Response) {
	policy, negotiated, err := registrationKeepalivePolicy(res)
	if err != nil {
		s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
		s.logger.Warn("IMS REGISTER 返回无效 Via keep 参数，未启用 SIP keepalive",
			zap.String("trace_id", s.traceID),
			zap.String("device_id", s.deviceID),
			zap.Error(err),
		)
		return
	}
	if !negotiated {
		s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
		s.logger.Debug("IMS SIP keepalive 未由网络协商启用",
			zap.String("trace_id", s.traceID),
			zap.String("device_id", s.deviceID),
		)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(s.transport), "tcp") {
		s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
		s.logger.Warn("IMS Via keep 已协商但当前注册流不是 TCP",
			zap.String("trace_id", s.traceID),
			zap.String("device_id", s.deviceID),
			zap.String("transport", s.transport),
		)
		return
	}
	if _, ok := s.sipTx.(sipCRLFKeepaliveTransport); !ok {
		s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
		s.logger.Warn("IMS Via keep 已协商但 SIP transport 不支持 CRLF keepalive",
			zap.String("trace_id", s.traceID),
			zap.String("device_id", s.deviceID),
		)
		return
	}
	s.setSIPKeepalivePolicy(policy)
	s.logger.Info("IMS SIP keepalive 已通过 REGISTER Via keep 协商",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.Duration("min_interval", policy.minInterval),
		zap.Duration("max_interval", policy.maxInterval),
		zap.Duration("pong_timeout", defaultSIPKeepalivePongTimeout),
	)
}

func registrationKeepalivePolicy(res *sip.Response) (sipKeepalivePolicy, bool, error) {
	if res == nil || res.Via() == nil {
		return sipKeepalivePolicy{}, false, nil
	}
	value, present := headerParamFold(res.Via().Params, "keep")
	value = strings.TrimSpace(value)
	if !present || value == "" {
		return sipKeepalivePolicy{}, false, nil
	}
	seconds, err := strconv.ParseUint(value, 10, 31)
	if err != nil {
		return sipKeepalivePolicy{}, false, fmt.Errorf("invalid Via keep value %q: %w", value, err)
	}
	if seconds == 0 {
		return sipKeepalivePolicy{
			minInterval: defaultSIPKeepaliveMinInterval,
			maxInterval: defaultSIPKeepaliveMaxInterval,
		}, true, nil
	}
	maxInterval := time.Duration(seconds) * time.Second
	return sipKeepalivePolicy{
		minInterval: maxInterval * 4 / 5,
		maxInterval: maxInterval,
	}, true, nil
}

func headerParamFold(params sip.HeaderParams, name string) (string, bool) {
	for _, param := range params {
		if strings.EqualFold(param.K, name) {
			return param.V, true
		}
	}
	return "", false
}

func (s *Service) setSIPKeepalivePolicy(policy sipKeepalivePolicy) {
	if s == nil {
		return
	}
	s.sipKeepaliveMu.Lock()
	s.sipKeepalivePolicy = policy
	s.sipKeepaliveMu.Unlock()
	select {
	case s.sipKeepaliveWake <- struct{}{}:
	default:
	}
}

func (s *Service) currentSIPKeepalivePolicy() sipKeepalivePolicy {
	if s == nil {
		return sipKeepalivePolicy{}
	}
	s.sipKeepaliveMu.RLock()
	defer s.sipKeepaliveMu.RUnlock()
	return s.sipKeepalivePolicy
}

func (s *Service) sipKeepaliveLoop(ctx context.Context) {
	for {
		policy := s.currentSIPKeepalivePolicy()
		if !policy.enabled() {
			select {
			case <-ctx.Done():
				return
			case <-s.sipKeepaliveWake:
				continue
			}
		}

		timer := time.NewTimer(policy.nextDelay())
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-s.sipKeepaliveWake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			continue
		case <-timer.C:
		}

		if !s.IsRegistered() || s.closing.Load() || s.reconnectTriggering.Load() {
			continue
		}
		transport, ok := s.sipTx.(sipCRLFKeepaliveTransport)
		if !ok {
			s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
			continue
		}
		pingCtx, cancel := context.WithTimeout(ctx, defaultSIPKeepalivePongTimeout)
		startedAt := time.Now()
		err := transport.SendCRLFKeepalive(pingCtx)
		cancel()
		if err == nil {
			s.logger.Debug("IMS SIP CRLF keepalive 成功",
				zap.String("trace_id", s.traceID),
				zap.String("device_id", s.deviceID),
				zap.Duration("elapsed", time.Since(startedAt)),
			)
			continue
		}
		if ctx.Err() != nil || s.closing.Load() {
			return
		}
		s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
		s.logger.Warn("IMS SIP CRLF keepalive 失败",
			zap.String("trace_id", s.traceID),
			zap.String("device_id", s.deviceID),
			zap.Duration("elapsed", time.Since(startedAt)),
			zap.Error(err),
		)
		s.TriggerFastReconnect("sip_keepalive_failed")
	}
}

func (s *Service) handleInboundTransportState(ready bool, err error) {
	if s == nil || s.closing.Load() {
		return
	}
	if ready {
		if s.IsRegistered() {
			s.notifySMSReady(context.Background(), "inbound_transport_ready")
		}
		return
	}
	s.smsReady.Store(false)
	s.TriggerFastReconnect("inbound_transport_failed")
}

func (s *Service) TriggerFastReconnect(reason string) {
	if s == nil || s.closing.Load() || !s.reconnectTriggering.CompareAndSwap(false, true) {
		return
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "ims_health_failed"
	}
	s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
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
	s.logger.Error("IMS 健康检查失败，触发快速重连",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.String("reason", reason),
	)
	if s.dispatch != nil {
		s.dispatch.Dispatch(context.Background(), eventhost.IMSRecoveryNeeded{
			DevID:  s.deviceID,
			Reason: reason,
			Time:   s.now(),
		})
	}

	handler := s.reconnectHandler
	if handler == nil {
		s.reconnectTriggering.Store(false)
		s.signalLifecycleWake()
		return
	}
	go func() {
		defer s.reconnectTriggering.Store(false)
		handler(reason)
	}()
}
