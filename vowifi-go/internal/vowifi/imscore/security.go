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

func (s *Service) securityClientHeaderValue() string {
	if s == nil || !s.secAgreeEnabled() || len(s.securityClient) == 0 {
		return ""
	}
	if strings.TrimSpace(s.securityClientHeader) != "" {
		return s.securityClientHeader
	}
	spi := s.securityClientSPI
	if spi == 0 {
		spi = randomSecuritySPI()
		s.securityClientSPI = spi
	}
	port := s.securityClientPort
	if port <= 0 {
		port = s.localPort
	}
	if port <= 0 {
		port = 5060
	}
	parts := make([]string, 0, len(s.securityClient))
	for i, mech := range s.securityClient {
		mech.SPIc = spi
		mech.PortC = port
		s.securityClient[i].SPIc = spi
		s.securityClient[i].PortC = port
		if v := securityClientMechanismHeaderValue(mech); v != "" {
			parts = append(parts, v)
		}
	}
	s.securityClientHeader = strings.Join(parts, ", ")
	return s.securityClientHeader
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
	if prot := strings.TrimSpace(mech.Prot); prot != "" {
		b.WriteString("; prot=")
		b.WriteString(prot)
	}
	if mode := strings.TrimSpace(mech.Mode); mode != "" && !strings.EqualFold(mode, "trans") {
		b.WriteString("; mod=")
		b.WriteString(mode)
	}
	b.WriteString(fmt.Sprintf("; spi-c=%d; port-c=%d", mech.SPIc, mech.PortC))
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
