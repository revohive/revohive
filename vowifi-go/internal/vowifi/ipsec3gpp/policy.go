package ipsec3gpp

import (
	"fmt"
	"net"
	"strings"
)

type PolicyConfig struct {
	LocalIP     net.IP
	RemoteIP    net.IP
	ClientOffer SecurityMechanism
	ServerOffer SecurityMechanism
	CK          []byte
	IK          []byte
	Replay      int
}

type FlowPolicy struct {
	LocalPort   int
	RemotePort  int
	OutboundSPI uint32
	InboundSPI  uint32
	AuthAlg     string
	EncAlg      string
	CK          []byte
	IK          []byte
}

type Policy struct {
	LocalIP     net.IP
	RemoteIP    net.IP
	LocalPortC  int
	LocalPortS  int
	RemotePortC int
	RemotePortS int
	FlowC       FlowPolicy
	FlowS       FlowPolicy
	Replay      int
}

func NewPolicy(cfg PolicyConfig) (Policy, error) {
	localIP, remoteIP, err := normalizeIPPair(cfg.LocalIP, cfg.RemoteIP)
	if err != nil {
		return Policy{}, err
	}
	client := withSecurityMechanismDefaults(cfg.ClientOffer)
	server := withSecurityMechanismDefaults(cfg.ServerOffer)
	if err := validatePolicyMechanism("Security-Client", client); err != nil {
		return Policy{}, err
	}
	if err := validatePolicyMechanism("Security-Server", server); err != nil {
		return Policy{}, err
	}
	if normalizeAuthAlg(client.Alg) != normalizeAuthAlg(server.Alg) ||
		normalizeEncAlg(client.EAlg) != normalizeEncAlg(server.EAlg) ||
		normalizeProt(client.Prot) != normalizeProt(server.Prot) ||
		normalizeMode(client.Mode) != normalizeMode(server.Mode) {
		return Policy{}, fmt.Errorf("ipsec3gpp: Security-Client and Security-Server mechanisms do not match")
	}
	if len(cfg.CK) == 0 || len(cfg.IK) == 0 {
		return Policy{}, fmt.Errorf("ipsec3gpp: AKA CK/IK unavailable")
	}
	if cfg.Replay <= 0 {
		return Policy{}, fmt.Errorf("ipsec3gpp: replay window unavailable")
	}
	if _, _, err := DeriveSecureChannelKeys(cfg.CK, cfg.IK, server.Alg, server.EAlg); err != nil {
		return Policy{}, err
	}
	flowC := FlowPolicy{
		LocalPort:   client.PortC,
		RemotePort:  server.PortS,
		OutboundSPI: server.SPIs,
		InboundSPI:  client.SPIc,
		AuthAlg:     server.Alg,
		EncAlg:      server.EAlg,
		CK:          cloneBytes(cfg.CK),
		IK:          cloneBytes(cfg.IK),
	}
	flowS := FlowPolicy{
		LocalPort:   client.PortS,
		RemotePort:  server.PortC,
		OutboundSPI: server.SPIc,
		InboundSPI:  client.SPIs,
		AuthAlg:     server.Alg,
		EncAlg:      server.EAlg,
		CK:          cloneBytes(cfg.CK),
		IK:          cloneBytes(cfg.IK),
	}
	return Policy{
		LocalIP:     localIP,
		RemoteIP:    remoteIP,
		LocalPortC:  client.PortC,
		LocalPortS:  client.PortS,
		RemotePortC: server.PortC,
		RemotePortS: server.PortS,
		FlowC:       flowC,
		FlowS:       flowS,
		Replay:      cfg.Replay,
	}, nil
}

func validatePolicyMechanism(name string, mech SecurityMechanism) error {
	if !isIPSec3GPP(mech) {
		return fmt.Errorf("ipsec3gpp: %s is not ipsec-3gpp", name)
	}
	if strings.TrimSpace(mech.Alg) == "" || strings.TrimSpace(mech.EAlg) == "" {
		return fmt.Errorf("ipsec3gpp: %s algorithm unavailable", name)
	}
	if mech.SPIc == 0 || mech.SPIs == 0 {
		return fmt.Errorf("ipsec3gpp: %s requires spi-c and spi-s", name)
	}
	if mech.SPIc == mech.SPIs {
		return fmt.Errorf("ipsec3gpp: %s spi-c and spi-s must differ", name)
	}
	if mech.PortC <= 0 || mech.PortS <= 0 {
		return fmt.Errorf("ipsec3gpp: %s requires port-c and port-s", name)
	}
	if mech.PortC == mech.PortS {
		return fmt.Errorf("ipsec3gpp: %s port-c and port-s must differ", name)
	}
	return nil
}

func validateFlowPolicy(flow FlowPolicy) error {
	if flow.LocalPort <= 0 || flow.RemotePort <= 0 {
		return fmt.Errorf("ipsec3gpp: flow ports unavailable")
	}
	if flow.OutboundSPI == 0 || flow.InboundSPI == 0 {
		return fmt.Errorf("ipsec3gpp: flow SPI unavailable")
	}
	if strings.TrimSpace(flow.AuthAlg) == "" || strings.TrimSpace(flow.EncAlg) == "" {
		return fmt.Errorf("ipsec3gpp: flow algorithms unavailable")
	}
	if len(flow.CK) == 0 || len(flow.IK) == 0 {
		return fmt.Errorf("ipsec3gpp: flow CK/IK unavailable")
	}
	return nil
}

func normalizeIPPair(local, remote net.IP) (net.IP, net.IP, error) {
	if local == nil || remote == nil {
		return nil, nil, fmt.Errorf("ipsec3gpp: local/remote IP must not be nil")
	}
	if local4, remote4 := local.To4(), remote.To4(); local4 != nil && remote4 != nil {
		return cloneIP(local4), cloneIP(remote4), nil
	}
	local16, remote16 := local.To16(), remote.To16()
	if local16 == nil || remote16 == nil || local.To4() != nil || remote.To4() != nil {
		return nil, nil, fmt.Errorf("ipsec3gpp: local/remote IP family mismatch")
	}
	return cloneIP(local16), cloneIP(remote16), nil
}

func cloneIP(ip net.IP) net.IP {
	if len(ip) == 0 {
		return nil
	}
	out := make(net.IP, len(ip))
	copy(out, ip)
	return out
}

func cloneBytes(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
