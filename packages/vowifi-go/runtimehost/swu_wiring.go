package runtimehost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"github.com/iniwex5/vowifi-go/internal/swu"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	swusim "github.com/iniwex5/vowifi-go/simauth"
	proxytransport "github.com/iniwex5/vowifi-go/transport/socks5"
	"go.uber.org/zap"
)

func imsSIPNetworkForStart(session *swu.Session, preferredStack string) (string, []string) {
	if session == nil {
		return "", nil
	}
	return selectIMSSIPNetwork(session.CPConfig(), preferredStack)
}

func selectIMSSIPNetwork(cp ikev2.CPConfig, preferredStack string) (string, []string) {
	registrarsByFamily := map[int][]string{4: {}, 6: {}}
	seen := make(map[string]struct{})
	for _, attr := range cp.Raw {
		var ip net.IP
		family := 0
		switch attr.Type {
		case 20:
			if len(attr.Value) >= net.IPv4len {
				ip = net.IP(attr.Value[:net.IPv4len])
				family = 4
			}
		case 21:
			if len(attr.Value) >= net.IPv6len {
				ip = net.IP(attr.Value[:net.IPv6len])
				family = 6
			}
		}
		if family == 0 || ip == nil || ip.IsUnspecified() {
			continue
		}
		addr := net.JoinHostPort(ip.String(), "5060")
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		registrarsByFamily[family] = append(registrarsByFamily[family], addr)
	}
	localByFamily := map[int][]net.IP{4: cp.IPv4Addrs, 6: cp.IPv6Addrs}
	families := []int{4, 6}
	if strings.EqualFold(strings.TrimSpace(preferredStack), "ipv6") {
		families = []int{6, 4}
	}
	localForFamily := func(family int) string {
		for _, ip := range localByFamily[family] {
			if family == 4 {
				if ip4 := ip.To4(); ip4 != nil {
					return ip4.String()
				}
				continue
			}
			if ip.To4() == nil && ip.To16() != nil {
				return ip.String()
			}
		}
		return ""
	}
	for _, family := range families {
		if len(registrarsByFamily[family]) == 0 {
			continue
		}
		if local := localForFamily(family); local != "" {
			return local, registrarsByFamily[family]
		}
	}
	for _, family := range families {
		if local := localForFamily(family); local != "" {
			return local, nil
		}
	}
	return "", nil
}

func firstRegistrarForStart(session *swu.Session) string {
	_, registrars := imsSIPNetworkForStart(session, "")
	if len(registrars) == 0 {
		return ""
	}
	return registrars[0]
}

func connectSWUUDP(ctx context.Context, cfg *swu.Config, logger *zap.Logger) (*swu.Session, error) {
	session := swu.NewSession(cfg, logger)
	if err := session.ConnectUDP(ctx); err != nil {
		_ = session.Close()
		return nil, err
	}
	return session, nil
}

func buildSWUConfig(req StartRequest) (*swu.Config, error) {
	prepared := req.Prepared
	if prepared == nil {
		p, err := identity.PrepareStart(identity.PrepareStartInput{
			DeviceID: req.DeviceID,
			Profile:  req.Profile,
			Access:   req.Access,
		})
		if err != nil {
			return nil, err
		}
		prepared = &p
	}
	profile := prepared.Profile
	if strings.TrimSpace(profile.IMSI) == "" {
		profile = req.Profile
	}
	remoteAddr := normalizeEPDGUDPAddr(prepared.EPDGAddr)
	if remoteAddr == "" {
		return nil, errors.New("SWu ePDG address unavailable")
	}
	var akaProvider swusim.AKAProvider
	if req.SIM != nil {
		akaProvider = req.SIM.runtimeSIMAdapter()
	}
	if akaProvider == nil {
		return nil, errors.New("SWu AKA provider unavailable")
	}
	carrierCfg := prepared.EffectiveCarrier
	ikeProposals := append([]string(nil), carrierCfg.IKEProposals...)
	if len(ikeProposals) == 0 {
		// No carrier preset: use the engine's 4-proposal default (offers DH group 2
		// so carriers like Telekom that mandate modp1024 can match). Mirrors the
		// binary's engine_swu.buildIKEProposals empty-branch.
		ikeProposals = append([]string(nil), swu.DefaultIKEProposals...)
	}
	espProposals := append([]string(nil), carrierCfg.ESPProposals...)
	if len(espProposals) == 0 {
		espProposals = append([]string(nil), swu.DefaultESPProposals...)
	}
	var onSessionDown func()
	if reconnectHandler := req.ReconnectHandler; reconnectHandler != nil {
		onSessionDown = func() {
			reconnectHandler("swu_session_down")
		}
	}
	transport := swutransport.TransportConfig{Mode: swutransport.TransportModeDirect}
	if req.Proxy != nil {
		if !req.Proxy.Enabled {
			return nil, fmt.Errorf("selected upstream proxy %q is disabled", strings.TrimSpace(req.Proxy.ID))
		}
		proxyAddr := strings.TrimSpace(req.Proxy.Addr)
		if proxyAddr == "" {
			return nil, fmt.Errorf("selected upstream proxy %q has no address", strings.TrimSpace(req.Proxy.ID))
		}
		dnsServers, err := proxytransport.DNSServerStrings(req.Proxy.DNSServers)
		if err != nil {
			return nil, fmt.Errorf("selected upstream proxy %q DNS configuration: %w", strings.TrimSpace(req.Proxy.ID), err)
		}
		transport = swutransport.TransportConfig{
			Mode: swutransport.TransportModeSOCKS5,
			SOCKS5: &swutransport.Socks5Config{
				ID:         strings.TrimSpace(req.Proxy.ID),
				Addr:       proxyAddr,
				Username:   req.Proxy.Username,
				Password:   req.Proxy.Password,
				DNSServers: dnsServers,
			},
		}
	}
	return &swu.Config{
		SessionID:             req.TraceID,
		DeviceID:              req.DeviceID,
		LocalAddr:             "0.0.0.0:0",
		RemoteAddr:            remoteAddr,
		Transport:             transport,
		IMSI:                  profile.IMSI,
		MCC:                   profile.MCC,
		MNC:                   profile.MNC,
		APN:                   firstNonEmpty(carrierCfg.APN, "ims"),
		IKEProposals:          ikeProposals,
		ESPProposals:          espProposals,
		IPStack:               carrierCfg.IPStack,
		AKAChallengeMode:      carrierCfg.AKAChallengeMode,
		AllowEncryption:       true,
		AKAProvider:           akaProvider,
		DPDIntervalSeconds:    carrierCfg.DPDIntervalSeconds,
		NATKeepaliveSeconds:   carrierCfg.NATKeepaliveSeconds,
		ReauthIntervalSeconds: carrierCfg.ReauthIntervalSeconds,
		OnSessionDown:         onSessionDown,
	}, nil
}

func normalizeEPDGUDPAddr(epdg string) string {
	epdg = strings.TrimSpace(epdg)
	if epdg == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(epdg); err == nil && strings.TrimSpace(host) != "" && strings.TrimSpace(port) != "" {
		return net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	if ip := net.ParseIP(strings.Trim(epdg, "[]")); ip != nil {
		return net.JoinHostPort(ip.String(), "500")
	}
	if strings.Contains(epdg, ":") && strings.Count(epdg, ":") > 1 {
		return net.JoinHostPort(strings.Trim(epdg, "[]"), "500")
	}
	return net.JoinHostPort(epdg, "500")
}
