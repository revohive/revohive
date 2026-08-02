package runtimehost

import (
	"context"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/runtimehost/voicehost"
)

type Phase string

const (
	PhaseInit     Phase = "init"
	PhaseSIMReady Phase = "sim_ready"
	PhaseReady    Phase = "ready"
	PhaseStopped  Phase = "stopped"
)

type StartMode string

const StartModeMain StartMode = "main"

const DataplaneModeUserspace = "userspace"

// socks5InnerMTU reserves enough room for ESP, the largest SOCKS5 UDP address
// header, and an IPv6 outer path without relying on IP fragmentation.
const socks5InnerMTU = 1340

type SIPDiagnostics struct {
	Mode         string
	Path         string
	MaxFileBytes int64
	MaxBackups   int
}

type ProxyConfig struct {
	ID         string
	Addr       string
	Username   string
	Password   string
	DNSServers []string
	Enabled    bool
}

type SessionConfig struct {
	DeviceID    string
	TraceID     string
	NetworkMode string
	Proxy       *ProxyConfig
}

type State struct {
	DeviceID       string
	Phase          Phase
	DataplaneMode  string
	SIMReady       bool
	AccessReady    bool
	TunnelReady    bool
	IMSReady       bool
	SMSReady       bool
	RegStatus      int
	RegStatusText  string
	NetworkMode    string
	LastErrorClass string
	LastError      string
	LastReason     string
	UpdatedAt      time.Time
}

type Event struct {
	Type  string
	State State
	Time  time.Time
	Data  map[string]any
}

type Observer interface {
	OnRuntimeHostEvent(ctx context.Context, ev Event)
}

type ObserverFunc func(context.Context, Event)

func (f ObserverFunc) OnRuntimeHostEvent(ctx context.Context, ev Event) {
	if f != nil {
		f(ctx, ev)
	}
}

type Service = messaging.Service

type StartRequest struct {
	Mode             StartMode
	DeviceID         string
	TraceID          string
	Profile          identity.Profile
	Prepared         *identity.PreparedSession
	NetworkMode      string
	VoiceGateway     *voicehost.Gateway
	SIM              SIMAdapter
	Access           ModemAccess
	SIPDiagnostics   SIPDiagnostics
	Proxy            *ProxyConfig
	DeliveryStore    messaging.DeliveryStore
	Dispatch         eventhost.Dispatcher
	BeforeStart      func(context.Context, SessionConfig) error
	ShouldRun        func() bool
	ReconnectHandler func(string)
}
