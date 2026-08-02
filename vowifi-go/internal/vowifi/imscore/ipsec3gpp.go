package imscore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/iniwex5/vowifi-go/internal/vowifi/ipsec3gpp"
	"go.uber.org/zap"
)

var ErrIPSec3GPPInstallerUnavailable = errors.New("ipsec3gpp: installer not configured")

type protectedSIPRoute struct {
	RemoteIP    string
	LocalPortC  int
	LocalPortS  int
	RemotePortS int
}

type IPSec3GPPInstaller interface {
	InstallIPSec3GPP(context.Context, ipsec3gpp.Policy) (func() error, error)
}

func (s *Service) installIPSec3GPP(ctx context.Context, auth AKAChallengeResult, securityServerHeader string) error {
	if s == nil || !s.secAgreeEnabled() {
		return nil
	}
	securityServerHeader = strings.TrimSpace(securityServerHeader)
	s.securityInstallMu.Lock()
	defer s.securityInstallMu.Unlock()
	if s.ipsec3gppInstalled {
		return nil
	}
	if securityServerHeader == "" {
		return errors.New("ipsec3gpp: Security-Server unavailable")
	}
	if s.ipsec3gppInstaller == nil {
		return ErrIPSec3GPPInstallerUnavailable
	}
	if len(auth.CK) == 0 || len(auth.IK) == 0 {
		return errors.New("ipsec3gpp: AKA CK/IK unavailable")
	}
	clientHeader := s.securityClientHeaderValue()
	clientOffers, err := ipsec3gpp.ParseSecurityMechanisms(clientHeader)
	if err != nil {
		return err
	}
	if len(clientOffers) == 0 {
		return errors.New("ipsec3gpp: Security-Client unavailable")
	}
	serverOffers, err := ipsec3gpp.ParseSecurityMechanisms(securityServerHeader)
	if err != nil {
		return err
	}
	client, server, err := ipsec3gpp.SelectSecurityMechanismPair(clientOffers, serverOffers)
	if err != nil {
		return err
	}
	localIP, err := parseIPFromAddr(s.localHost)
	if err != nil {
		return err
	}
	remoteIP, err := parseIPFromAddr(s.ipsec3gppRemoteAddr())
	if err != nil {
		return err
	}
	policy, err := ipsec3gpp.NewPolicy(ipsec3gpp.PolicyConfig{
		LocalIP:     localIP,
		RemoteIP:    remoteIP,
		ClientOffer: client,
		ServerOffer: server,
		CK:          auth.CK,
		IK:          auth.IK,
		Replay:      32,
	})
	if err != nil {
		return err
	}
	s.logIPSec3GPPPolicy("IMS IPSec3GPP 准备安装策略", policy)
	cleanup, err := s.ipsec3gppInstaller.InstallIPSec3GPP(ctx, policy)
	if err != nil {
		return err
	}
	s.transport = "tcp"
	s.securityVerifyHeader = securityServerHeader
	s.ipsec3gppCleanup = cleanup
	s.ipsec3gppInstalled = true
	s.protectedRoute = protectedSIPRoute{
		RemoteIP:    policy.RemoteIP.String(),
		LocalPortC:  policy.LocalPortC,
		LocalPortS:  policy.LocalPortS,
		RemotePortS: policy.RemotePortS,
	}
	s.logIPSec3GPPPolicy("IMS IPSec3GPP 策略已安装", policy)
	s.logIPSec3GPPReceiverReady(policy)
	return nil
}

func (s *Service) closeIPSec3GPP() error {
	if s == nil {
		return nil
	}
	s.securityInstallMu.Lock()
	cleanup := s.ipsec3gppCleanup
	s.ipsec3gppCleanup = nil
	s.ipsec3gppInstalled = false
	s.securityVerifyHeader = ""
	s.protectedRoute = protectedSIPRoute{}
	s.securityInstallMu.Unlock()
	if cleanup != nil {
		return cleanup()
	}
	return nil
}

func (s *Service) protectedSIPRoute() (protectedSIPRoute, bool) {
	if s == nil {
		return protectedSIPRoute{}, false
	}
	s.securityInstallMu.Lock()
	defer s.securityInstallMu.Unlock()
	return s.protectedRoute, s.ipsec3gppInstalled
}

func (s *Service) IPSec3GPPInstalled() bool {
	if s == nil {
		return false
	}
	s.securityInstallMu.Lock()
	defer s.securityInstallMu.Unlock()
	return s.ipsec3gppInstalled
}

func (s *Service) GetSecurityVerify() string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(s.securityVerifyHeader)
}

func (s *Service) ipsec3gppRemoteAddr() string {
	if s == nil {
		return ""
	}
	if addr := strings.TrimSpace(s.remoteAddr); addr != "" {
		return addr
	}
	if tx, ok := s.sipTx.(interface{ RemoteAddr() string }); ok {
		return strings.TrimSpace(tx.RemoteAddr())
	}
	return ""
}

func parseIPFromAddr(raw string) (net.IP, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("ipsec3gpp: remote/local IP unavailable")
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return nil, fmt.Errorf("ipsec3gpp: invalid IP %q", raw)
	}
	return ip, nil
}

func (s *Service) logIPSec3GPPPolicy(message string, policy ipsec3gpp.Policy) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info(message,
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.String("local_ip", policy.LocalIP.String()),
		zap.String("remote_ip", policy.RemoteIP.String()),
		zap.Int("local_port_c", policy.LocalPortC),
		zap.Int("local_port_s", policy.LocalPortS),
		zap.Int("remote_port_c", policy.RemotePortC),
		zap.Int("remote_port_s", policy.RemotePortS),
		zap.String("alg", policy.FlowC.AuthAlg),
		zap.String("ealg", policy.FlowC.EncAlg),
		zap.Uint32("flow_c_outbound_spi", policy.FlowC.OutboundSPI),
		zap.Uint32("flow_c_inbound_spi", policy.FlowC.InboundSPI),
		zap.Uint32("flow_s_outbound_spi", policy.FlowS.OutboundSPI),
		zap.Uint32("flow_s_inbound_spi", policy.FlowS.InboundSPI),
		zap.Int("replay", policy.Replay),
	)
}

func (s *Service) logIPSec3GPPReceiverReady(policy ipsec3gpp.Policy) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("IMS Core IPSec3GPP 双向传输策略已就绪",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.Int("client_port", policy.LocalPortC),
		zap.Int("server_port", policy.LocalPortS),
		zap.String("local_ip", policy.LocalIP.String()),
		zap.String("remote_ip", policy.RemoteIP.String()),
	)
}
