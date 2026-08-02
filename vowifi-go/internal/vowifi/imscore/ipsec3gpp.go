package imscore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/emiago/sipgo/sip"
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

// IPSec3GPPRekey is a staged authenticated re-registration path. REGISTER
// challenge responses use the new SAs through Do, while ordinary SIP traffic
// remains on the old active SAs until Commit.
type IPSec3GPPRekey interface {
	SIPTransport
	Commit() error
	Abort() error
}

type IPSec3GPPRekeyer interface {
	BeginIPSec3GPPRekey(context.Context, ipsec3gpp.Policy) (IPSec3GPPRekey, error)
}

type pendingIPSec3GPPRekey struct {
	handle IPSec3GPPRekey
	policy ipsec3gpp.Policy
	verify string
	client securityClientProposal
}

func (p *pendingIPSec3GPPRekey) Do(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	if p == nil || p.handle == nil {
		return nil, ErrNoSIPTransport
	}
	return p.handle.Do(ctx, req)
}

func (p *pendingIPSec3GPPRekey) Abort() error {
	if p == nil || p.handle == nil {
		return nil
	}
	return p.handle.Abort()
}

func (s *Service) installIPSec3GPP(ctx context.Context, auth AKAChallengeResult, securityServerHeader string) error {
	proposal, err := s.newRegisterSecurityProposal(registerInitial)
	if err != nil {
		return err
	}
	return s.installIPSec3GPPForProposal(ctx, auth, securityServerHeader, proposal)
}

func (s *Service) installIPSec3GPPForProposal(ctx context.Context, auth AKAChallengeResult, securityServerHeader string, proposal securityClientProposal) error {
	if s == nil || !s.secAgreeEnabled() {
		return nil
	}
	securityServerHeader = strings.TrimSpace(securityServerHeader)
	s.securityInstallMu.Lock()
	defer s.securityInstallMu.Unlock()
	if s.ipsec3gppInstalled {
		return nil
	}
	if s.ipsec3gppInstaller == nil {
		return ErrIPSec3GPPInstallerUnavailable
	}
	policy, err := s.buildIPSec3GPPPolicy(auth, securityServerHeader, proposal)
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
	s.activeSecurityClient = proposal
	s.logIPSec3GPPPolicy("IMS IPSec3GPP 策略已安装", policy)
	s.logIPSec3GPPReceiverReady(policy)
	return nil
}

func (s *Service) beginIPSec3GPPRekey(ctx context.Context, auth AKAChallengeResult, securityServerHeader string, proposal securityClientProposal) (*pendingIPSec3GPPRekey, error) {
	if s == nil || !s.secAgreeEnabled() {
		return nil, errors.New("ipsec3gpp: security agreement unavailable")
	}
	rekeyer, ok := s.ipsec3gppInstaller.(IPSec3GPPRekeyer)
	if !ok {
		return nil, errors.New("ipsec3gpp: installer does not support authenticated re-registration")
	}
	policy, err := s.buildIPSec3GPPPolicy(auth, securityServerHeader, proposal)
	if err != nil {
		return nil, err
	}
	active, installed := s.protectedSIPRoute()
	if !installed {
		return nil, errors.New("ipsec3gpp: active security association unavailable")
	}
	if policy.LocalPortS != active.LocalPortS {
		return nil, fmt.Errorf("ipsec3gpp: re-registration changed protected server port from %d to %d", active.LocalPortS, policy.LocalPortS)
	}
	if policy.LocalPortC == active.LocalPortC {
		return nil, fmt.Errorf("ipsec3gpp: re-registration reused protected client port %d", policy.LocalPortC)
	}
	s.logIPSec3GPPPolicy("IMS IPSec3GPP 准备认证重注册策略", policy)
	handle, err := rekeyer.BeginIPSec3GPPRekey(ctx, policy)
	if err != nil {
		return nil, err
	}
	return &pendingIPSec3GPPRekey{handle: handle, policy: policy, verify: strings.TrimSpace(securityServerHeader), client: proposal}, nil
}

func (s *Service) commitIPSec3GPPRekey(pending *pendingIPSec3GPPRekey) error {
	if s == nil || pending == nil || pending.handle == nil {
		return errors.New("ipsec3gpp: pending re-registration unavailable")
	}
	if err := pending.handle.Commit(); err != nil {
		return err
	}
	s.securityInstallMu.Lock()
	s.securityVerifyHeader = pending.verify
	s.protectedRoute = protectedSIPRoute{
		RemoteIP:    pending.policy.RemoteIP.String(),
		LocalPortC:  pending.policy.LocalPortC,
		LocalPortS:  pending.policy.LocalPortS,
		RemotePortS: pending.policy.RemotePortS,
	}
	s.activeSecurityClient = pending.client
	s.ipsec3gppInstalled = true
	s.securityInstallMu.Unlock()
	s.transport = "tcp"
	s.logIPSec3GPPPolicy("IMS IPSec3GPP 认证重注册策略已启用", pending.policy)
	return nil
}

func (s *Service) buildIPSec3GPPPolicy(auth AKAChallengeResult, securityServerHeader string, proposal securityClientProposal) (ipsec3gpp.Policy, error) {
	securityServerHeader = strings.TrimSpace(securityServerHeader)
	if securityServerHeader == "" {
		return ipsec3gpp.Policy{}, errors.New("ipsec3gpp: Security-Server unavailable")
	}
	if len(auth.CK) == 0 || len(auth.IK) == 0 {
		return ipsec3gpp.Policy{}, errors.New("ipsec3gpp: AKA CK/IK unavailable")
	}
	clientOffers, err := ipsec3gpp.ParseSecurityMechanisms(proposal.Header)
	if err != nil {
		return ipsec3gpp.Policy{}, err
	}
	if len(clientOffers) == 0 {
		return ipsec3gpp.Policy{}, errors.New("ipsec3gpp: Security-Client unavailable")
	}
	serverOffers, err := ipsec3gpp.ParseSecurityMechanisms(securityServerHeader)
	if err != nil {
		return ipsec3gpp.Policy{}, err
	}
	client, server, err := ipsec3gpp.SelectSecurityMechanismPair(clientOffers, serverOffers, s.strictSecurityServerOffer)
	if err != nil {
		return ipsec3gpp.Policy{}, err
	}
	localIP, err := parseIPFromAddr(s.localHost)
	if err != nil {
		return ipsec3gpp.Policy{}, err
	}
	remoteIP, err := parseIPFromAddr(s.ipsec3gppRemoteAddr())
	if err != nil {
		return ipsec3gpp.Policy{}, err
	}
	return ipsec3gpp.NewPolicy(ipsec3gpp.PolicyConfig{
		LocalIP:     localIP,
		RemoteIP:    remoteIP,
		ClientOffer: client,
		ServerOffer: server,
		CK:          auth.CK,
		IK:          auth.IK,
		Replay:      32,
	})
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
	s.activeSecurityClient = securityClientProposal{}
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

func (s *Service) activeIPSec3GPPState() (protectedSIPRoute, securityClientProposal, bool) {
	if s == nil {
		return protectedSIPRoute{}, securityClientProposal{}, false
	}
	s.securityInstallMu.Lock()
	defer s.securityInstallMu.Unlock()
	return s.protectedRoute, s.activeSecurityClient, s.ipsec3gppInstalled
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
	s.securityInstallMu.Lock()
	defer s.securityInstallMu.Unlock()
	return strings.TrimSpace(s.securityVerifyHeader)
}

func (s *Service) ipsec3gppRemoteAddr() string {
	if s == nil {
		return ""
	}
	if addr := s.currentRegistrar(); addr != "" {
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
