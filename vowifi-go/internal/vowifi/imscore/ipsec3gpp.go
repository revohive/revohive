package imscore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/iniwex5/vowifi-go/engine/driver"
	"github.com/iniwex5/vowifi-go/internal/vowifi/ipsec3gpp"
	"go.uber.org/zap"
)

var ErrIPSec3GPPInstallerUnavailable = errors.New("ipsec3gpp: installer not configured")

type IPSec3GPPInstaller interface {
	InstallIPSec3GPP(context.Context, ipsec3gpp.Policy) (func() error, error)
}

type IPSec3GPPPolicySetter interface {
	SetIPSec3GPPPolicy(ipsec3gpp.Policy) error
}

type MissingIPSec3GPPInstaller struct{}

func (MissingIPSec3GPPInstaller) InstallIPSec3GPP(context.Context, ipsec3gpp.Policy) (func() error, error) {
	return nil, ErrIPSec3GPPInstallerUnavailable
}

type SystemIPSec3GPPInstaller struct {
	XFRMOps driver.XFRMOps
}

func (i SystemIPSec3GPPInstaller) InstallIPSec3GPP(ctx context.Context, policy ipsec3gpp.Policy) (func() error, error) {
	return ipsec3gpp.InstallPolicy(ctx, policy, i.XFRMOps)
}

func (s *Service) installIPSec3GPP(ctx context.Context, auth AKAChallengeResult) error {
	if s == nil || !s.secAgreeEnabled() {
		return nil
	}
	if strings.TrimSpace(s.securityVerifyHeader) == "" {
		if s.secAgreeRequired() {
			return errors.New("ipsec3gpp: Security-Server unavailable")
		}
		return nil
	}
	s.securityInstallMu.Lock()
	defer s.securityInstallMu.Unlock()
	if s.ipsec3gppInstalled {
		return nil
	}
	if s.ipsec3gppInstaller == nil {
		if s.secAgreeRequired() {
			return ErrIPSec3GPPInstallerUnavailable
		}
		return nil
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
	serverOffers, err := ipsec3gpp.ParseSecurityMechanisms(s.securityVerifyHeader)
	if err != nil {
		return err
	}
	client, server, err := ipsec3gpp.SelectSecurityMechanismPair(clientOffers, serverOffers, s.strictSecurityServer)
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
		LocalPort:   s.localPort,
		RemotePort:  defaultSIPPort(s.ipsec3gppRemoteAddr()),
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
	if setter, ok := s.sipTx.(IPSec3GPPPolicySetter); ok {
		if err := setter.SetIPSec3GPPPolicy(policy); err != nil {
			if cleanup != nil {
				_ = cleanup()
			}
			return err
		}
	}
	s.ipsec3gppCleanup = cleanup
	s.ipsec3gppInstalled = true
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
	s.securityInstallMu.Unlock()
	if cleanup != nil {
		return cleanup()
	}
	return nil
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

func (s *Service) secAgreeRequired() bool {
	if s == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(s.secAgreeMode)) {
	case "required", "force", "forced", "strict":
		return true
	default:
		return false
	}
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

func defaultSIPPort(raw string) int {
	_, port, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return 5060
	}
	v, err := strconv.Atoi(port)
	if err != nil || v <= 0 {
		return 5060
	}
	return v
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
		zap.Int("local_port", policy.LocalPort),
		zap.Int("remote_port", policy.RemotePort),
		zap.String("alg", policy.ServerOffer.Alg),
		zap.String("ealg", policy.ServerOffer.EAlg),
		zap.Uint32("spi_c", policy.InboundSPI),
		zap.Uint32("spi_s", policy.OutboundSPI),
		zap.Int("replay", policy.Replay),
	)
}

func (s *Service) logIPSec3GPPReceiverReady(policy ipsec3gpp.Policy) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("IMS Core IPSec3GPP 模式启用 UDP 接收器",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.String("transport", "udp"),
		zap.Int("port", policy.LocalPort),
		zap.String("local_ip", policy.LocalIP.String()),
		zap.String("remote_ip", policy.RemoteIP.String()),
	)
}
