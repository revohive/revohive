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
	s.ensureSecurityClientParameters()
	parts := make([]string, 0, len(s.securityClient))
	for i, mech := range s.securityClient {
		mech.SPIc = s.securityClientSPI
		mech.SPIs = s.securityClientSPIs
		mech.PortC = s.securityClientPort
		mech.PortS = s.securityClientPortS
		s.securityClient[i] = mech
		if v := securityClientMechanismHeaderValue(mech, s.securityClientFullParams); v != "" {
			parts = append(parts, v)
		}
	}
	s.securityClientHeader = strings.Join(parts, ", ")
	return s.securityClientHeader
}

func (s *Service) ensureSecurityClientParameters() {
	if s == nil {
		return
	}
	if s.securityClientSPI == 0 {
		s.securityClientSPI = randomSecuritySPI()
	}
	if s.securityClientFullParams && s.securityClientSPIs == 0 {
		for s.securityClientSPIs == 0 || s.securityClientSPIs == s.securityClientSPI {
			s.securityClientSPIs = randomSecuritySPI()
		}
	}
	if s.securityClientPort <= 0 {
		if s.securityClientFullParams {
			s.securityClientPort = randomSecurityPort(0)
		} else {
			s.securityClientPort = registerContactPort(s.localPort)
		}
	}
	if s.securityClientFullParams && s.securityClientPortS <= 0 {
		s.securityClientPortS = randomSecurityPort(s.securityClientPort)
	}
}

func securityClientMechanismHeaderValue(mech SecurityMechanism, fullParams bool) string {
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
	if prot := strings.TrimSpace(mech.Prot); prot != "" && !fullParams {
		b.WriteString("; prot=")
		b.WriteString(prot)
	}
	if mode := strings.TrimSpace(mech.Mode); mode != "" && !strings.EqualFold(mode, "trans") && !fullParams {
		b.WriteString("; mod=")
		b.WriteString(mode)
	}
	if fullParams {
		b.WriteString(fmt.Sprintf("; spi-c=%d; spi-s=%d; port-c=%d; port-s=%d", mech.SPIc, mech.SPIs, mech.PortC, mech.PortS))
	} else {
		b.WriteString(fmt.Sprintf("; spi-c=%d; port-c=%d", mech.SPIc, mech.PortC))
	}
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
