package swu

import (
	"net"
	"strconv"
	"strings"
	"time"
)

// natDetectionAddrs returns the (local, remote) IP:port pairs the IKE SA's NAT-D
// hashes should cover, mirroring the binary's buildIKESAInitPacket (0x134eac0):
//
//   - remote = the DNS-resolved logical ePDG address exposed by the active outer
//     transport — not the raw FQDN or a SOCKS5 relay address.
//   - local  = the socket's bound address; when bound to the wildcard (0.0.0.0),
//     a route probe (detectOutboundIPv4) discovers the egress IP toward the ePDG.
//
// When no socket is attached (unit tests), it falls back to cfg.LocalAddr /
// cfg.RemoteAddr. Safe to call without s.mu (socket getters are concurrency-safe).
func (s *Session) natDetectionAddrs() (localIP net.IP, localPort uint16, remoteIP net.IP, remotePort uint16) {
	rip, rp := parseAddrIPPort(s.cfg.RemoteAddr, 500)
	lip, lp := parseAddrIPPort(s.cfg.LocalAddr, 500)
	remoteIP, remotePort = rip, uint16(rp)
	localIP, localPort = lip, uint16(lp)
	if s.socket == nil {
		return
	}
	if r := s.socket.RemoteIP(); r != nil {
		remoteIP = r
	}
	if rp := s.socket.RemotePort(); rp > 0 {
		remotePort = uint16(rp)
	}
	if l := s.socket.LocalIP(); l != nil && !l.IsUnspecified() {
		localIP = l
	}
	if lp := s.socket.LocalPort(); lp > 0 {
		localPort = uint16(lp)
	}
	// Socket bound to wildcard: probe the kernel's chosen source IP toward the
	// ePDG (binary detectOutboundIPv4 0x134e6a0) so the source NAT-D is correct.
	if remoteIP != nil && (localIP == nil || localIP.IsUnspecified()) {
		if probed := detectOutboundIPv4(remoteIP, int(remotePort)); probed != nil {
			localIP = probed
		}
	}
	return
}

// detectOutboundIPv4 discovers the local source IP the kernel would use to reach
// remoteIP:port by opening a throwaway UDP "connection" and reading its
// LocalAddr. No packets are sent. Mirrors the binary's detectOutboundIPv4
// (0x134e6a0, 2-second timeout).
func detectOutboundIPv4(remoteIP net.IP, port int) net.IP {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(remoteIP.String(), strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if u, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		if v4 := u.IP.To4(); v4 != nil {
			return v4
		}
		return u.IP
	}
	return nil
}

func parseAddrIPPort(addr string, defaultPort int) (net.IP, int) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, defaultPort
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	} else if port, err := strconv.Atoi(portText); err == nil && port > 0 && port <= 65535 {
		defaultPort = port
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return nil, defaultPort
	}
	if v4 := ip.To4(); v4 != nil {
		return v4, defaultPort
	}
	return ip.To16(), defaultPort
}
