package transport

import (
	"context"
	"errors"
	"net"
	"strings"

	proxytransport "github.com/iniwex5/vowifi-go/transport/socks5"
)

type TransportMode string

const (
	TransportModeDirect TransportMode = "direct"
	TransportModeSOCKS5 TransportMode = "socks5"
)

type Socks5Config struct {
	ID         string
	Addr       string
	Username   string
	Password   string
	DNSServers []string
}

type TransportConfig struct {
	Mode   TransportMode
	SOCKS5 *Socks5Config
}

// OuterTransport carries both IKE control packets and UDP-encapsulated ESP on
// one outer flow. Implementations must keep the logical ePDG peer distinct from
// any physical relay used to reach it.
type OuterTransport interface {
	Start(context.Context) error
	Stop() error
	SendIKE([]byte) error
	ReceiveIKE(context.Context) (Packet, error)
	SendESP([]byte) error
	ReceiveESP(context.Context) (Packet, error)
	SendNATKeepalive() error
	SetRemotePort(int)
	LocalIP() net.IP
	LocalPort() int
	RemoteIP() net.IP
	RemotePort() int
	Stats() map[string]any
}

func NewOuterTransport(cfg TransportConfig, localAddr, remoteAddr string) (OuterTransport, error) {
	mode := cfg.Mode
	if mode == "" {
		mode = TransportModeDirect
	}
	switch mode {
	case TransportModeDirect:
		return NewSocketManager(localAddr, remoteAddr)
	case TransportModeSOCKS5:
		if cfg.SOCKS5 == nil {
			return nil, errors.New("SOCKS5 transport config unavailable")
		}
		if strings.TrimSpace(cfg.SOCKS5.Addr) == "" {
			return nil, errors.New("SOCKS5 transport address unavailable")
		}
		return NewSocks5Transport(*cfg.SOCKS5, remoteAddr)
	default:
		return nil, errors.New("unsupported outer transport mode: " + string(mode))
	}
}

func TransportErrorStage(err error) string {
	return string(proxytransport.ErrorStage(err))
}
