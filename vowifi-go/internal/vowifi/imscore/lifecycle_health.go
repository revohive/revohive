package imscore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/vowifi/imsheaders"
	"github.com/iniwex5/vowifi-go/internal/vowifi/sipkit"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"go.uber.org/zap"
)

type sipServerFlowMonitor interface {
	SetServerFlowHandler(func(bool, error))
	ServerFlowReady() bool
}

func (s *Service) optionsLoop(ctx context.Context) {
	interval := s.optionsPingInterval
	if interval <= 0 {
		interval = defaultOptionsPingInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !s.IsRegistered() || s.closing.Load() || s.reconnectTriggering.Load() {
			failures = 0
			continue
		}
		if err := s.sendOPTIONS(ctx); err != nil {
			if ctx.Err() != nil || s.closing.Load() {
				return
			}
			failures++
			s.logger.Warn("IMS OPTIONS 健康检查失败",
				zap.String("trace_id", s.traceID),
				zap.String("device_id", s.deviceID),
				zap.Int("consecutive_failures", failures),
				zap.Error(err),
			)
			threshold := s.optionsFailureThreshold
			if threshold <= 0 {
				threshold = defaultOptionsFailureThreshold
			}
			if failures >= threshold {
				failures = 0
				s.TriggerFastReconnect("options_failed")
			}
			continue
		}
		if failures > 0 {
			s.logger.Info("IMS OPTIONS 健康检查已恢复",
				zap.String("trace_id", s.traceID),
				zap.String("device_id", s.deviceID),
				zap.Int("previous_failures", failures),
			)
		}
		failures = 0
	}
}

func (s *Service) sendOPTIONS(ctx context.Context) error {
	if s == nil || s.sipTx == nil {
		return ErrNoSIPTransport
	}
	req, err := s.buildOPTIONS(s.nextSIPCSeq())
	if err != nil {
		return err
	}
	timeout := s.optionsTransactionTimeout
	if timeout <= 0 {
		timeout = defaultOptionsTransactionTimeout
	}
	txCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	startedAt := time.Now()
	res, err := s.sipTx.Do(txCtx, req)
	if err != nil {
		return err
	}
	if res == nil {
		return errors.New("IMS OPTIONS empty response")
	}
	if !res.IsSuccess() {
		return fmt.Errorf("IMS OPTIONS failed: %d %s", res.StatusCode, strings.TrimSpace(res.Reason))
	}
	s.logger.Debug("IMS OPTIONS 健康检查成功",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.Int("code", res.StatusCode),
		zap.Duration("elapsed", time.Since(startedAt)),
	)
	return nil
}

func (s *Service) buildOPTIONS(cseq uint32) (*sip.Request, error) {
	if s == nil {
		return nil, ErrNotRegistered
	}
	aor, err := s.registrationPublicAOR()
	if err != nil {
		return nil, err
	}
	localHost := strings.Trim(strings.TrimSpace(s.localHost), "[]")
	if localHost == "" {
		return nil, errors.New("IMS OPTIONS local host unavailable")
	}
	localPort := s.localPort
	contactPort := s.registerContactPort()
	transport := strings.TrimSpace(s.transport)
	protectedMode := false
	if protected, ok := s.protectedSIPRoute(); ok {
		localPort = protected.LocalPortC
		contactPort = protected.LocalPortS
		transport = "tcp"
		protectedMode = true
	}
	if localPort <= 0 {
		return nil, errors.New("IMS OPTIONS local client port unavailable")
	}
	if transport == "" {
		transport = "udp"
	}

	contact := sipkit.SIPURI(s.registerContactUser(), localHost)
	contact.Port = contactPort
	contact.UriParams = registerContactURIParams(transport)
	contactParams := sip.NewParams()
	if imei := s.imeiForSIPInstance(); imei != "" {
		contactParams.Add("+sip.instance", quoteContactParamValue(imsheaders.NormalizeSipInstance(imei)))
	}

	headers := make([]sipkit.Header, 0, 10)
	if route := s.subscriptionRouteHeaderValue(); route != "" {
		headers = append(headers, sipkit.Header{Name: "Route", Value: route})
	}
	if protectedMode {
		headers = append(headers,
			sipkit.Header{Name: "Require", Value: "sec-agree"},
			sipkit.Header{Name: "Proxy-Require", Value: "sec-agree"},
		)
	}
	if pani := s.pAccessNetworkInfo(); pani != "" {
		headers = append(headers, sipkit.Header{Name: "P-Access-Network-Info", Value: pani})
	}
	headers = append(headers, sipkit.Header{Name: "P-Preferred-Identity", Value: "<" + aor.String() + ">"})
	if verify := strings.TrimSpace(s.securityVerifyHeader); protectedMode && verify != "" {
		headers = append(headers, sipkit.Header{Name: "Security-Verify", Value: verify})
	}
	if userAgent := strings.TrimSpace(s.userAgent); userAgent != "" {
		headers = append(headers, sipkit.Header{Name: "User-Agent", Value: userAgent})
	}
	supported := defaultSMSMESSAGESupportedHeader
	if protectedMode {
		supported += ", sec-agree"
	}
	headers = append(headers,
		sipkit.Header{Name: "Supported", Value: supported},
		sipkit.Header{Name: "Allow", Value: defaultSMSMESSAGEAllowHeader},
	)

	return sipkit.BuildIMSRequest(sipkit.IMSRequestConfig{
		Method:        sip.OPTIONS,
		RequestURI:    aor,
		From:          aor,
		To:            aor,
		Contact:       contact,
		ContactParams: contactParams,
		CSeq:          cseq,
		LocalHost:     localHost,
		LocalPort:     localPort,
		Transport:     transport,
		Headers:       headers,
	})
}

func (s *Service) handleServerFlowState(ready bool, err error) {
	if s == nil || s.closing.Load() {
		return
	}
	if ready {
		if s.IsRegistered() {
			s.notifySMSReady(context.Background(), "server_flow_accepted")
		}
		return
	}
	s.smsReady.Store(false)
	s.TriggerFastReconnect("server_flow_closed")
}

func (s *Service) TriggerFastReconnect(reason string) {
	if s == nil || s.closing.Load() || !s.reconnectTriggering.CompareAndSwap(false, true) {
		return
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "ims_health_failed"
	}
	s.registered.Store(false)
	s.smsReady.Store(false)
	s.lifecycleMu.Lock()
	s.registerRefreshAt = time.Time{}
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
