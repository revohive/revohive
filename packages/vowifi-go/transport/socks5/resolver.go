package socks5

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var DefaultDNSServers = []string{"1.1.1.1:53", "8.8.8.8:53"}

const (
	defaultDNSQueryTimeout  = 2 * time.Second
	defaultDNSResolveBudget = 8 * time.Second
	maxCNAMEHops            = 8
)

type ResolveResult struct {
	IP        net.IP
	All       []net.IP
	Server    Address
	Canonical string
}

func NormalizeDNSServers(raw []string) ([]Address, error) {
	if len(raw) == 0 {
		raw = DefaultDNSServers
	}
	if len(raw) > 4 {
		return nil, errors.New("at most 4 DNS servers are allowed")
	}
	out := make([]Address, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		addr, err := ParseAddress(item, 53)
		if err != nil {
			return nil, fmt.Errorf("invalid DNS server %q: %w", item, err)
		}
		if net.ParseIP(strings.Trim(addr.Host, "[]")) == nil {
			return nil, fmt.Errorf("DNS server must be an IP literal: %q", item)
		}
		key := addr.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, addr)
	}
	if len(out) == 0 {
		return nil, errors.New("at least one DNS server is required")
	}
	return out, nil
}

func DNSServerStrings(raw []string) ([]string, error) {
	servers, err := NormalizeDNSServers(raw)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(servers))
	for _, server := range servers {
		out = append(out, server.String())
	}
	return out, nil
}

// Resolve resolves hostname by sending DNS packets through association. IPv4
// is preferred; AAAA is queried only when no A record is available.
func Resolve(ctx context.Context, association *Association, hostname string, rawServers []string) (ResolveResult, error) {
	if association == nil {
		return ResolveResult{}, stageError(StageDNS, errors.New("SOCKS5 association unavailable"))
	}
	hostname = strings.TrimSuffix(strings.TrimSpace(hostname), ".")
	if hostname == "" {
		return ResolveResult{}, stageError(StageDNS, errors.New("empty DNS name"))
	}
	if ip := net.ParseIP(strings.Trim(hostname, "[]")); ip != nil {
		return ResolveResult{IP: cloneIP(ip), All: []net.IP{cloneIP(ip)}, Canonical: hostname}, nil
	}
	servers, err := NormalizeDNSServers(rawServers)
	if err != nil {
		return ResolveResult{}, stageError(StageDNS, err)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	resolveCtx, cancel := boundedContext(ctx, defaultDNSResolveBudget)
	defer cancel()

	var failures []error
	for _, server := range servers {
		result, err := resolveWithServer(resolveCtx, association, hostname, server)
		if err == nil {
			return result, nil
		}
		var rcodeErr *dnsRCodeError
		if errors.As(err, &rcodeErr) && rcodeErr.Code == dnsmessage.RCodeNameError {
			return ResolveResult{}, stageError(StageDNS, err)
		}
		failures = append(failures, fmt.Errorf("%s: %w", server.String(), err))
		if resolveCtx.Err() != nil {
			break
		}
	}
	return ResolveResult{}, stageError(StageDNS, errors.Join(failures...))
}

func resolveWithServer(ctx context.Context, association *Association, hostname string, server Address) (ResolveResult, error) {
	current := hostname
	for hop := 0; hop <= maxCNAMEHops; hop++ {
		ipv4, cname, err := queryDNS(ctx, association, server, current, dnsmessage.TypeA)
		if err != nil {
			return ResolveResult{}, err
		}
		if len(ipv4) > 0 {
			return ResolveResult{IP: cloneIP(ipv4[0]), All: cloneIPs(ipv4), Server: server, Canonical: current}, nil
		}
		if cname != "" && !strings.EqualFold(strings.TrimSuffix(cname, "."), strings.TrimSuffix(current, ".")) {
			current = strings.TrimSuffix(cname, ".")
			continue
		}

		ipv6, cname6, err := queryDNS(ctx, association, server, current, dnsmessage.TypeAAAA)
		if err != nil {
			return ResolveResult{}, err
		}
		if len(ipv6) > 0 {
			return ResolveResult{IP: cloneIP(ipv6[0]), All: cloneIPs(ipv6), Server: server, Canonical: current}, nil
		}
		if cname6 != "" && !strings.EqualFold(strings.TrimSuffix(cname6, "."), strings.TrimSuffix(current, ".")) {
			current = strings.TrimSuffix(cname6, ".")
			continue
		}
		return ResolveResult{}, fmt.Errorf("DNS name %s has no A or AAAA records", current)
	}
	return ResolveResult{}, fmt.Errorf("DNS CNAME chain exceeds %d hops", maxCNAMEHops)
}

func queryDNS(ctx context.Context, association *Association, server Address, hostname string, recordType dnsmessage.Type) ([]net.IP, string, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(hostname, ".") + ".")
	if err != nil {
		return nil, "", fmt.Errorf("invalid DNS name %q: %w", hostname, err)
	}
	id := randomDNSID()
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		return nil, "", err
	}
	question := dnsmessage.Question{Name: name, Type: recordType, Class: dnsmessage.ClassINET}
	if err := builder.Question(question); err != nil {
		return nil, "", err
	}
	query, err := builder.Finish()
	if err != nil {
		return nil, "", err
	}
	queryCtx, cancel := boundedContext(ctx, defaultDNSQueryTimeout)
	defer cancel()
	if err := association.SendTo(server, query); err != nil {
		return nil, "", err
	}

	for {
		source, response, err := association.ReceiveFrom(queryCtx)
		if err != nil {
			return nil, "", err
		}
		if !source.Equal(server) {
			continue
		}
		ips, cname, matched, err := parseDNSResponse(response, id, question)
		if err != nil {
			return nil, "", err
		}
		if !matched {
			continue
		}
		return ips, cname, nil
	}
}

type dnsRCodeError struct {
	Code dnsmessage.RCode
}

func (e *dnsRCodeError) Error() string {
	return fmt.Sprintf("DNS response code %s", e.Code)
}

func parseDNSResponse(message []byte, id uint16, question dnsmessage.Question) ([]net.IP, string, bool, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(message)
	if err != nil {
		return nil, "", false, fmt.Errorf("parse DNS header: %w", err)
	}
	if header.ID != id {
		return nil, "", false, nil
	}
	if !header.Response {
		return nil, "", true, errors.New("DNS packet is not a response")
	}
	if header.Truncated {
		return nil, "", true, errors.New("truncated UDP DNS response")
	}
	if header.RCode != dnsmessage.RCodeSuccess {
		return nil, "", true, &dnsRCodeError{Code: header.RCode}
	}
	questions, err := parser.AllQuestions()
	if err != nil {
		return nil, "", true, fmt.Errorf("parse DNS questions: %w", err)
	}
	if len(questions) != 1 || questions[0].Type != question.Type || questions[0].Class != question.Class || !strings.EqualFold(questions[0].Name.String(), question.Name.String()) {
		return nil, "", false, nil
	}
	answers, err := parser.AllAnswers()
	if err != nil {
		return nil, "", true, fmt.Errorf("parse DNS answers: %w", err)
	}
	if err := parser.SkipAllAuthorities(); err != nil {
		return nil, "", true, fmt.Errorf("parse DNS authorities: %w", err)
	}
	additionals, err := parser.AllAdditionals()
	if err != nil {
		return nil, "", true, fmt.Errorf("parse DNS additionals: %w", err)
	}
	resources := append(answers, additionals...)
	var ips []net.IP
	var cname string
	for _, resource := range resources {
		switch body := resource.Body.(type) {
		case *dnsmessage.AResource:
			ips = append(ips, net.IPv4(body.A[0], body.A[1], body.A[2], body.A[3]))
		case *dnsmessage.AAAAResource:
			ip := make(net.IP, net.IPv6len)
			copy(ip, body.AAAA[:])
			ips = append(ips, ip)
		case *dnsmessage.CNAMEResource:
			if cname == "" {
				cname = body.CNAME.String()
			}
		}
	}
	return ips, cname, true, nil
}

func randomDNSID() uint16 {
	var buf [2]byte
	if _, err := cryptorand.Read(buf[:]); err == nil {
		return binary.BigEndian.Uint16(buf[:])
	}
	return uint16(time.Now().UnixNano())
}

func boundedContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	if deadline, ok := parent.Deadline(); ok && time.Until(deadline) <= timeout {
		return context.WithCancel(parent)
	}
	return context.WithTimeout(parent, timeout)
}

func cloneIP(ip net.IP) net.IP {
	return append(net.IP(nil), ip...)
}

func cloneIPs(ips []net.IP) []net.IP {
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		out = append(out, cloneIP(ip))
	}
	return out
}
