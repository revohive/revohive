package imscore

import (
	"net"
	"strconv"
	"strings"

	"github.com/iniwex5/vowifi-go/internal/vowifi/sipkit"
)

func DefaultRegisterRouteSet(remoteAddr, transport string) []string {
	route := DefaultRegisterRoute(remoteAddr, transport)
	if route == "" {
		return nil
	}
	return []string{route}
}

func DefaultRegisterRoute(remoteAddr, transport string) string {
	host, port, ok := splitSIPHostPort(remoteAddr)
	if !ok {
		return ""
	}
	routeURI := sipkit.RouteURI(host, port, transport)
	return "<" + routeURI.String() + ">"
}

func normalizedRegisterRouteSet(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, route := range in {
		if route = strings.TrimSpace(route); route != "" {
			out = append(out, route)
		}
	}
	return out
}

func splitSIPHostPort(addr string) (string, int, bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", 0, false
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		host = strings.Trim(addr, "[]")
		if host == "" {
			return "", 0, false
		}
		return host, 5060, true
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 {
		port = 5060
	}
	return strings.Trim(host, "[]"), port, true
}
