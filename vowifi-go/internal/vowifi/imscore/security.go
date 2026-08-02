package imscore

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/emiago/sipgo/sip"
)

type SecurityMechanism struct {
	Alg   string
	EAlg  string
	Prot  string
	Mode  string
	SPIc  uint32
	SPIs  uint32
	PortC int
	PortS int
}

// securityClientProposal is the set of UE-side IPsec parameters advertised by
// one REGISTER procedure.  A re-registration keeps the protected server port
// stable, but proposes fresh SPIs and a fresh protected client port so a new
// pair of SAs can be installed if the S-CSCF decides to authenticate it.
type securityClientProposal struct {
	Header string
	SPIc   uint32
	SPIs   uint32
	PortC  int
	PortS  int
}

func (s *Service) secAgreeEnabled() bool {
	if s == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(s.secAgreeMode)) {
	case "off", "false", "disabled", "disable", "none", "no":
		return false
	case "on", "true", "enabled", "enable", "required", "force":
		return true
	}
	return len(s.securityClient) > 0 || strings.TrimSpace(s.securityVerifyHeader) != ""
}

func (s *Service) newRegisterSecurityProposal(op registerOperation) (securityClientProposal, error) {
	if s == nil || !s.secAgreeEnabled() || len(s.securityClient) == 0 {
		return securityClientProposal{}, nil
	}
	if op == registerInitial {
		s.ensureSecurityClientParameters()
		proposal := securityClientProposal{
			SPIc:  s.securityClientSPI,
			SPIs:  s.securityClientSPIs,
			PortC: s.securityClientPort,
			PortS: s.securityClientPortS,
		}
		proposal.Header = securityClientHeaderFor(s.securityClient, proposal)
		return proposal, nil
	}

	active, activeProposal, ok := s.activeIPSec3GPPState()
	if !ok || active.LocalPortC <= 0 || active.LocalPortS <= 0 {
		return securityClientProposal{}, fmt.Errorf("ipsec3gpp: active security association unavailable for %s", op)
	}
	proposal := securityClientProposal{PortS: active.LocalPortS}
	for proposal.SPIc == 0 || proposal.SPIc == activeProposal.SPIc || proposal.SPIc == activeProposal.SPIs {
		proposal.SPIc = randomSecuritySPI()
	}
	for proposal.SPIs == 0 || proposal.SPIs == proposal.SPIc || proposal.SPIs == activeProposal.SPIc || proposal.SPIs == activeProposal.SPIs {
		proposal.SPIs = randomSecuritySPI()
	}
	for proposal.PortC <= 0 || proposal.PortC == active.LocalPortC || proposal.PortC == proposal.PortS {
		proposal.PortC = randomSecurityPort(proposal.PortS)
	}
	proposal.Header = securityClientHeaderFor(s.securityClient, proposal)
	return proposal, nil
}

func securityClientHeaderFor(mechanisms []SecurityMechanism, proposal securityClientProposal) string {
	parts := make([]string, 0, len(mechanisms))
	for _, mech := range mechanisms {
		mech.SPIc = proposal.SPIc
		mech.SPIs = proposal.SPIs
		mech.PortC = proposal.PortC
		mech.PortS = proposal.PortS
		if value := securityClientMechanismHeaderValue(mech); value != "" {
			parts = append(parts, value)
		}
	}
	return strings.Join(parts, ",")
}

func (s *Service) ensureSecurityClientParameters() {
	if s == nil {
		return
	}
	if s.securityClientSPI == 0 {
		s.securityClientSPI = randomSecuritySPI()
	}
	if s.securityClientSPIs == 0 {
		for s.securityClientSPIs == 0 || s.securityClientSPIs == s.securityClientSPI {
			s.securityClientSPIs = randomSecuritySPI()
		}
	}
	if s.securityClientPort <= 0 {
		s.securityClientPort = randomSecurityPort(0)
	}
	if s.securityClientPortS <= 0 {
		s.securityClientPortS = randomSecurityPort(s.securityClientPort)
	}
}

func securityClientMechanismHeaderValue(mech SecurityMechanism) string {
	var b strings.Builder
	b.WriteString("ipsec-3gpp")
	if alg := strings.TrimSpace(mech.Alg); alg != "" && !strings.EqualFold(alg, "null") {
		b.WriteString("; alg=")
		b.WriteString(alg)
	}
	if ealg := strings.TrimSpace(mech.EAlg); ealg != "" {
		b.WriteString("; ealg=")
		b.WriteString(ealg)
	}
	b.WriteString(fmt.Sprintf("; spi-c=%d; spi-s=%d; port-c=%d; port-s=%d", mech.SPIc, mech.SPIs, mech.PortC, mech.PortS))
	return b.String()
}

func securityVerifyHeaderValue(res *sip.Response) string {
	if res == nil {
		return ""
	}
	for _, h := range res.GetHeaders("Security-Server") {
		if v := strings.TrimSpace(h.Value()); v != "" {
			return v
		}
	}
	return ""
}

func randomSecuritySPI() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		if spi := binary.BigEndian.Uint32(b[:]); spi != 0 {
			return spi
		}
	}
	return 1
}

func randomSecurityPort(exclude int) int {
	const first, count = 49152, 65535 - 49152 + 1
	var b [2]byte
	port := first
	if _, err := rand.Read(b[:]); err == nil {
		port += int(binary.BigEndian.Uint16(b[:])) % count
	}
	if port == exclude {
		port = first + (port-first+1)%count
	}
	return port
}

func GenerateRandomSIPPort() int {
	return randomSecurityPort(0)
}
