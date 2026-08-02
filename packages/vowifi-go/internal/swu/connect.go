package swu

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"go.uber.org/zap"
)

// Connect runs one IKE_SA_INIT + IKE_AUTH handshake over the provided transport
// using the resident dispatcher and TaskManager (so the exchange is retransmitted
// and responses are routed by message ID). It does not bring up the established
// data plane — that is ConnectUDP/connectOnce's job. Connect is the injected-
// transport entry used by tests; ConnectUDP is the production UDP entry.
func (s *Session) Connect(ctx context.Context, transport IKETransport) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if transport == nil {
		return errors.New("IKE transport unavailable")
	}
	if err := s.startSessionRuntime(transport); err != nil {
		return err
	}
	if err := s.handshake(ctx); err != nil {
		s.stopSessionRuntime()
		return err
	}
	return nil
}

// handshake performs the IKE_SA_INIT and IKE_AUTH exchanges. Every request goes
// through sendEncryptedWithRetry/awaitReply, so retransmission (G1) and response
// routing by the dispatcher (G2/G3) apply to the handshake too.
func (s *Session) handshake(ctx context.Context) error {
	initStartedAt := time.Now()
	if err := s.runIKESAInitExchange(ctx); err != nil {
		if s.logger != nil {
			s.logger.Warn("IKE SA_INIT 阶段失败",
				s.swuLogFields(
					zap.Int64("elapsed_ms", time.Since(initStartedAt).Milliseconds()),
					zap.Any("outer_transport", s.outerTransportStats()),
					zap.Error(err),
				)...,
			)
		}
		return err
	}
	if s.logger != nil {
		s.logger.Info("IKE SA_INIT 阶段完成",
			s.swuLogFields(
				zap.Int64("elapsed_ms", time.Since(initStartedAt).Milliseconds()),
				zap.Any("outer_transport", s.outerTransportStats()),
			)...,
		)
	}
	authStartedAt := time.Now()
	if err := s.runIKEAuthLoop(ctx); err != nil {
		if s.logger != nil {
			s.logger.Warn("IKE_AUTH/EAP 阶段失败",
				s.swuLogFields(
					zap.Int64("elapsed_ms", time.Since(authStartedAt).Milliseconds()),
					zap.Error(err),
				)...,
			)
		}
		return err
	}
	if s.logger != nil {
		s.logger.Info("IKE_AUTH/EAP 阶段完成",
			s.swuLogFields(zap.Int64("elapsed_ms", time.Since(authStartedAt).Milliseconds()))...,
		)
	}
	return nil
}

// connectOnce is the single lifecycle entry shared by the initial ConnectUDP and
// the reauth path (binary connectOnce 0x1322660): it runs the full handshake and
// then brings up the established data plane and timers. Reauthentication passes
// the network configuration already bound to the upper-layer userspace stack;
// if the ePDG assigns different addresses, runtimehost rebinds IMS to the new
// configuration while this established SWu session remains active. A failed
// upper-layer rebind is returned so the normal full-session recovery can run.
func (s *Session) connectOnce(ctx context.Context, expectedNetwork *ikev2.CPConfig) error {
	startedAt := time.Now()
	if err := s.handshake(ctx); err != nil {
		return err
	}
	var networkChange *InnerNetworkChange
	if expectedNetwork != nil {
		negotiated := s.CPConfig()
		if !sameCPNetworkConfig(*expectedNetwork, negotiated) {
			networkChange = &InnerNetworkChange{Previous: cloneCPConfig(*expectedNetwork), Current: negotiated}
		}
	}
	s.logSessionEstablished(time.Since(startedAt))
	if err := s.bringUpEstablished(ctx); err != nil {
		return err
	}
	if networkChange == nil {
		return nil
	}
	s.logger.Info("IKE 重认证内层网络配置变化，正在重建上层服务",
		s.swuLogFields(
			zap.String("old_ipv4", fmt.Sprint(networkChange.Previous.IPv4Addrs)),
			zap.String("new_ipv4", fmt.Sprint(networkChange.Current.IPv4Addrs)),
			zap.String("old_ipv6", fmt.Sprint(networkChange.Previous.IPv6Addrs)),
			zap.String("new_ipv6", fmt.Sprint(networkChange.Current.IPv6Addrs)),
			zap.String("old_dns", fmt.Sprint(networkChange.Previous.DNS)),
			zap.String("new_dns", fmt.Sprint(networkChange.Current.DNS)),
		)...,
	)
	if s.cfg.OnInnerNetworkChange == nil {
		return errors.New("SWu internal network configuration changed during IKE reauthentication without an upper-layer rebind handler")
	}
	if err := s.cfg.OnInnerNetworkChange(ctx, *networkChange); err != nil {
		return fmt.Errorf("rebind upper layer after SWu internal network change: %w", err)
	}
	s.logger.Info("IKE 重认证后的上层服务重建完成", s.swuLogFields()...)
	return nil
}

// runIKEAuthLoop sends the IKE_AUTH init and walks the EAP challenge rounds until
// the responder's final AUTH response arrives (and is verified + Child SA
// installed). Mirrors the binary's runIKEAuthLoop (0x131f7c0): each round-trip
// is a sendEncryptedWithRetry request whose response the dispatcher routes back.
func (s *Session) runIKEAuthLoop(ctx context.Context) error {
	initPayloads, err := s.buildIKEAuthInitPayloads()
	if err != nil {
		return err
	}
	reply, err := s.sendEncryptedWithRetry(ctx, ikev2.ExchangeIKE_AUTH, initPayloads)
	if err != nil {
		return err
	}
	for round := 0; round < maxIKEAuthRounds; round++ {
		packet, raw, err := s.decryptReply(reply)
		if err != nil {
			return err
		}
		if packet == nil {
			return errors.New("IKE_AUTH response incomplete")
		}
		if packet.Header == nil || packet.Header.ExchangeType != ikev2.ExchangeIKE_AUTH {
			return errors.New("unexpected IKE_AUTH exchange packet")
		}
		if hasPayloadType(packet, ikev2.PayloadAUTH) {
			return s.handleParsedIKEAuthFinalResp(packet, raw)
		}
		payloads, err := s.buildIKEAuthEAPPayloads(packet)
		if err != nil {
			return err
		}
		reply, err = s.sendEncryptedWithRetry(ctx, ikev2.ExchangeIKE_AUTH, payloads)
		if err != nil {
			return err
		}
	}
	return errors.New("IKE_AUTH EAP round limit exceeded")
}

const maxIKEAuthRounds = 8

// maxIKESAInitAttempts bounds IKE_SA_INIT rebuilds across recoverable
// rejections (a cookie challenge plus one or more INVALID_KE_PAYLOAD group
// switches) before giving up.
const maxIKESAInitAttempts = 4
