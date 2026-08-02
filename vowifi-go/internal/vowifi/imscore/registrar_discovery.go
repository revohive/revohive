package imscore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	imsnet "github.com/iniwex5/vowifi-go/internal/vowifi/netstack"
)

const defaultSIPRegistrarPort = 5060

type registrarDNSResolver interface {
	LookupIP(context.Context, string, string) ([]net.IP, error)
	LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error)
}

type registrarDiscoveryResult struct {
	Candidates []string
	Source     string
}

func discoverRegistrarViaSWuDNS(
	ctx context.Context,
	network *imsnet.Network,
	localIP net.IP,
	dnsServers []net.IP,
	domain string,
) (registrarDiscoveryResult, error) {
	domain = strings.Trim(strings.TrimSpace(domain), ".")
	if domain == "" {
		return registrarDiscoveryResult{}, errors.New("IMS SIP registrar domain unavailable")
	}
	servers := dnsServersForIPFamily(dnsServers, localIP)
	if len(servers) == 0 {
		return registrarDiscoveryResult{}, errors.New("IMS SIP CP DNS server unavailable for local address family")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var lookupErrors []error
	for _, server := range servers {
		result, err := discoverRegistrarWithResolver(ctx, swuDNSResolver(network, server), localIP, domain)
		if err == nil && len(result.Candidates) > 0 {
			return result, nil
		}
		if err != nil {
			lookupErrors = append(lookupErrors, fmt.Errorf("CP DNS %s: %w", server, err))
		}
		if ctx.Err() != nil {
			break
		}
	}
	if len(lookupErrors) == 0 {
		return registrarDiscoveryResult{}, fmt.Errorf("IMS SIP registrar not found for %s", domain)
	}
	return registrarDiscoveryResult{}, errors.Join(lookupErrors...)
}

func discoverRegistrarWithResolver(ctx context.Context, resolver registrarDNSResolver, localIP net.IP, domain string) (registrarDiscoveryResult, error) {
	var lookupErrors []error
	for _, host := range []string{"pcscf." + domain, domain} {
		ips, err := lookupRegistrarIPs(ctx, resolver, localIP, host)
		if len(ips) > 0 {
			return registrarDiscoveryResult{
				Candidates: registrarAddresses(ips, defaultSIPRegistrarPort),
				Source:     "dns-host",
			}, nil
		}
		if err != nil {
			lookupErrors = append(lookupErrors, fmt.Errorf("resolve %s: %w", host, err))
		}
	}

	_, records, err := resolver.LookupSRV(ctx, "sip", "udp", domain)
	if err != nil {
		lookupErrors = append(lookupErrors, fmt.Errorf("resolve _sip._udp.%s: %w", domain, err))
	} else {
		candidates := make([]string, 0, len(records))
		seen := make(map[string]struct{})
		for _, record := range records {
			if record == nil {
				continue
			}
			target := strings.Trim(strings.TrimSpace(record.Target), ".")
			if target == "" {
				continue
			}
			ips, resolveErr := lookupRegistrarIPs(ctx, resolver, localIP, target)
			if resolveErr != nil {
				lookupErrors = append(lookupErrors, fmt.Errorf("resolve SRV target %s: %w", target, resolveErr))
				continue
			}
			port := int(record.Port)
			if port == 0 {
				port = defaultSIPRegistrarPort
			}
			for _, candidate := range registrarAddresses(ips, port) {
				key := strings.ToLower(candidate)
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
				candidates = append(candidates, candidate)
			}
		}
		if len(candidates) > 0 {
			return registrarDiscoveryResult{Candidates: candidates, Source: "dns-srv"}, nil
		}
	}
	if len(lookupErrors) == 0 {
		return registrarDiscoveryResult{}, fmt.Errorf("IMS SIP registrar not found for %s", domain)
	}
	return registrarDiscoveryResult{}, errors.Join(lookupErrors...)
}

func lookupRegistrarIPs(ctx context.Context, resolver registrarDNSResolver, localIP net.IP, host string) ([]net.IP, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if parsed := net.ParseIP(host); parsed != nil {
		if sameIPFamily(parsed, localIP) {
			return []net.IP{append(net.IP(nil), parsed...)}, nil
		}
		return nil, errors.New("resolved address family differs from IMS local address")
	}
	network := "ip6"
	if localIP.To4() != nil {
		network = "ip4"
	}
	ips, err := resolver.LookupIP(ctx, network, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		if ip == nil || ip.IsUnspecified() || !sameIPFamily(ip, localIP) {
			continue
		}
		key := ip.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, append(net.IP(nil), ip...))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no %s answer for %s", network, host)
	}
	return out, nil
}

func swuDNSResolver(network *imsnet.Network, server net.IP) *net.Resolver {
	family := "6"
	if server.To4() != nil {
		family = "4"
	}
	return &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(ctx context.Context, protocol, _ string) (net.Conn, error) {
			protocol = strings.ToLower(strings.TrimSpace(protocol))
			switch {
			case strings.HasPrefix(protocol, "udp"):
				return network.DialContext(ctx, "udp"+family, nil, &net.UDPAddr{IP: server, Port: 53})
			case strings.HasPrefix(protocol, "tcp"):
				return network.DialContext(ctx, "tcp"+family, nil, &net.TCPAddr{IP: server, Port: 53})
			default:
				return nil, fmt.Errorf("IMS DNS unsupported protocol %q", protocol)
			}
		},
	}
}

func dnsServersForIPFamily(servers []net.IP, localIP net.IP) []net.IP {
	out := make([]net.IP, 0, len(servers))
	seen := make(map[string]struct{}, len(servers))
	for _, server := range servers {
		if server == nil || server.IsUnspecified() || !sameIPFamily(server, localIP) {
			continue
		}
		key := server.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, append(net.IP(nil), server...))
	}
	return out
}

func sameIPFamily(left, right net.IP) bool {
	return left != nil && right != nil && (left.To4() != nil) == (right.To4() != nil)
}

func registrarAddresses(ips []net.IP, port int) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		out = append(out, net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	}
	return out
}

func validateRegistrarCandidates(localIP net.IP, candidates []string) ([]string, error) {
	out := make([]string, 0, len(candidates))
	for _, candidate := range normalizedRegistrarCandidates("", candidates) {
		ip, port, err := parseRequiredSIPAddr(candidate)
		if err != nil {
			return nil, err
		}
		if !sameIPFamily(ip, localIP) {
			return nil, errors.New("IMS SIP registrar address family differs from local address")
		}
		out = append(out, net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	}
	return out, nil
}
