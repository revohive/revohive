package siptransport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
	imsnet "github.com/iniwex5/vowifi-go/internal/netstack"
	"go.uber.org/zap"
)

const (
	sipServeReadyTimeout              = time.Second
	defaultProtectedTCPConnectTimeout = 5 * time.Second
	sipTCPKeepalivePeriod             = 30 * time.Second
	securityAssociationRetireDelay    = 32 * time.Second
	registrarDiscoveryTimeout         = 5 * time.Second
)

type InboundHandler = func(context.Context, *sip.Request) (*sip.Response, error)

type outerTransportStatsProvider interface {
	OuterTransportStats() map[string]any
}

type SIPNetworkTransportConfig struct {
	UserAgent                  string
	LocalHost                  string
	LocalPort                  int
	RemoteAddr                 string
	RegistrarCandidates        []string
	RegistrarDomain            string
	DNSServers                 []net.IP
	MTU                        int
	Timeout                    time.Duration
	ProtectedTCPConnectTimeout time.Duration
	InnerPacketEndpoint        imsnet.PacketEndpoint
	Diagnostics                SIPDiagnosticConfig
	Logger                     *zap.Logger
}

// SIPNetworkTransport owns the single userspace IP stack attached to the SWu
// inner-packet endpoint. The initial REGISTER uses UDP. Once sec-agree has
// selected a policy, the active SIP client is replaced with the protected TCP
// flow and a second TCP listener is opened for network-originated requests.
type SIPNetworkTransport struct {
	ua      *sipgo.UserAgent
	server  *sipgo.Server
	network *imsnet.Network

	localIP             net.IP
	remoteIP            net.IP
	bootstrapRemoteAddr string
	// Immutable discovery output; Service owns candidate health and selection.
	registrarCandidates        []string
	bootstrapConn              net.PacketConn
	bootstrapClient            *sipgo.Client
	timeout                    time.Duration
	protectedTCPConnectTimeout time.Duration
	sipDump                    *sipDiagnosticLogger
	outerStats                 outerTransportStatsProvider

	mu                      sync.RWMutex
	installMu               sync.Mutex
	clientFlowMu            sync.Mutex
	activeClient            *sipgo.Client
	activeRemoteAddr        string
	activeNetwork           string
	inboundHandlers         map[sip.RequestMethod]InboundHandler
	inboundAddr             string
	started                 bool
	serveCancel             context.CancelFunc
	bootstrapServeDone      chan struct{}
	protectedFlow           *protectedClientFlow
	protectedFlowID         uint64
	protectedClientPort     int
	protectedRemotePort     int
	activeTransformCleanup  func() error
	transformCleanups       []func() error
	retiredProtectedFlows   []*protectedClientFlow
	pendingRekey            *sipNetworkIPSecRekey
	installCleanup          func() error
	installed               bool
	closed                  bool
	inboundTransportHandler func(bool, error)
	inboundTransportReady   bool
	serverFlowActive        bool
	serverFlowID            uint64
	serverFlowAccepted      time.Time
	serverFlowLastRead      time.Time
	serverFlowLastMsg       time.Time
	serverFlowRemote        string
	serverFlows             map[uint64]*serverFlowConn
	logger                  *zap.Logger

	closeOnce sync.Once
	closeErr  error
}

func NewSIPNetworkTransport(cfg SIPNetworkTransportConfig) (*SIPNetworkTransport, error) {
	if cfg.InnerPacketEndpoint == nil {
		return nil, errors.New("IMS SIP network packet endpoint unavailable")
	}
	uaName := strings.TrimSpace(cfg.UserAgent)
	if uaName == "" {
		return nil, errors.New("IMS SIP user agent unavailable")
	}
	localIP, err := parseRequiredSIPIP(cfg.LocalHost, "local")
	if err != nil {
		return nil, err
	}
	if cfg.LocalPort <= 0 || cfg.LocalPort > 65535 {
		return nil, fmt.Errorf("IMS SIP invalid bootstrap local port %d", cfg.LocalPort)
	}
	registrarCandidates := normalizedRegistrarCandidates(cfg.RemoteAddr, cfg.RegistrarCandidates)
	if len(registrarCandidates) > 0 {
		registrarCandidates, err = validateRegistrarCandidates(localIP, registrarCandidates)
		if err != nil {
			return nil, err
		}
	}

	logger := cfg.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	var sipDump *sipDiagnosticLogger
	if cfg.Diagnostics.enabled() {
		sipDump, err = newSIPDiagnosticLogger(cfg.Diagnostics, func(err error) {
			logger.Warn("IMS SIP diagnostic logger disabled after failure", zap.Error(err))
		})
		if err != nil {
			logger.Warn("IMS SIP diagnostic logger unavailable; continuing without packet logging", zap.Error(err))
			sipDump = nil
		} else if cfg.Diagnostics.normalizedMode() == SIPDiagnosticModeFull {
			logger.Warn("IMS SIP full diagnostic logging enabled; output contains credentials, identities and message bodies",
				zap.String("path", sipDump.path),
			)
		}
	}

	networkCfg := imsnet.Config{Endpoint: cfg.InnerPacketEndpoint, MTU: cfg.MTU}
	if localIP.To4() != nil {
		networkCfg.LocalIPv4 = localIP
	} else {
		networkCfg.LocalIPv6 = localIP
	}
	network, err := imsnet.NewNetwork(context.Background(), networkCfg)
	if err != nil {
		_ = closeSIPDiagnosticLogger(sipDump)
		return nil, err
	}
	if len(registrarCandidates) == 0 {
		discoveryCtx, cancelDiscovery := context.WithTimeout(context.Background(), registrarDiscoveryTimeout)
		discovery, discoveryErr := discoverRegistrarViaSWuDNS(
			discoveryCtx, network, localIP, cfg.DNSServers, cfg.RegistrarDomain,
		)
		cancelDiscovery()
		if discoveryErr != nil {
			_ = network.Close()
			_ = closeSIPDiagnosticLogger(sipDump)
			return nil, discoveryErr
		}
		registrarCandidates = discovery.Candidates
		logger.Info("IMS SIP registrar discovered through SWu DNS",
			zap.String("domain", strings.TrimSpace(cfg.RegistrarDomain)),
			zap.String("source", discovery.Source),
			zap.Strings("candidates", registrarCandidates),
		)
	}
	remoteIP, remotePort, err := parseRequiredSIPAddr(registrarCandidates[0])
	if err != nil {
		_ = network.Close()
		_ = closeSIPDiagnosticLogger(sipDump)
		return nil, err
	}
	bootstrapConn, err := network.ListenPacket(context.Background(), udpNetworkForIP(localIP), &net.UDPAddr{
		IP: localIP, Port: cfg.LocalPort,
	})
	if err != nil {
		_ = network.Close()
		_ = closeSIPDiagnosticLogger(sipDump)
		return nil, err
	}
	if sipDump != nil {
		bootstrapConn = &observedPacketConn{PacketConn: bootstrapConn, observer: sipDump.observe}
	}

	ua, err := sipgo.NewUA(
		sipgo.WithUserAgent(uaName),
		sipgo.WithUserAgentHostname(localIP.String()),
	)
	if err != nil {
		_ = bootstrapConn.Close()
		_ = network.Close()
		_ = closeSIPDiagnosticLogger(sipDump)
		return nil, err
	}
	bootstrapClient, err := sipgo.NewClient(ua,
		sipgo.WithClientHostname(localIP.String()),
		sipgo.WithClientPort(cfg.LocalPort),
		sipgo.WithClientConnectionAddr(bootstrapConn.LocalAddr().String()),
		sipgo.WithClientNAT(),
	)
	if err != nil {
		_ = ua.Close()
		_ = bootstrapConn.Close()
		_ = network.Close()
		_ = closeSIPDiagnosticLogger(sipDump)
		return nil, err
	}
	server, err := sipgo.NewServer(ua)
	if err != nil {
		_ = ua.Close()
		_ = bootstrapConn.Close()
		_ = network.Close()
		_ = closeSIPDiagnosticLogger(sipDump)
		return nil, err
	}
	remoteAddr := net.JoinHostPort(remoteIP.String(), fmt.Sprint(remotePort))
	protectedTCPConnectTimeout := cfg.ProtectedTCPConnectTimeout
	if protectedTCPConnectTimeout <= 0 {
		protectedTCPConnectTimeout = defaultProtectedTCPConnectTimeout
	}
	t := &SIPNetworkTransport{
		ua:                         ua,
		server:                     server,
		network:                    network,
		localIP:                    append(net.IP(nil), localIP...),
		remoteIP:                   append(net.IP(nil), remoteIP...),
		bootstrapRemoteAddr:        remoteAddr,
		registrarCandidates:        append([]string(nil), registrarCandidates...),
		bootstrapConn:              bootstrapConn,
		bootstrapClient:            bootstrapClient,
		activeClient:               bootstrapClient,
		activeRemoteAddr:           remoteAddr,
		activeNetwork:              "udp",
		timeout:                    cfg.Timeout,
		protectedTCPConnectTimeout: protectedTCPConnectTimeout,
		sipDump:                    sipDump,
		bootstrapServeDone:         make(chan struct{}),
		inboundHandlers:            make(map[sip.RequestMethod]InboundHandler),
		serverFlows:                make(map[uint64]*serverFlowConn),
		logger:                     logger,
	}
	if provider, ok := cfg.InnerPacketEndpoint.(outerTransportStatsProvider); ok {
		t.outerStats = provider
	}
	return t, nil
}

func (t *SIPNetworkTransport) Do(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	if t == nil || req == nil {
		return nil, sipRequestNotSent(ErrNoSIPTransport)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if t.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.timeout)
		defer cancel()
	}
	t.mu.RLock()
	network := t.activeNetwork
	started := t.started
	closed := t.closed
	installed := t.installed
	t.mu.RUnlock()
	if closed {
		return nil, sipRequestNotSent(net.ErrClosed)
	}
	if !started {
		return nil, sipRequestNotSent(fmt.Errorf("%w: IMS SIP network transport is not started", ErrNoSIPTransport))
	}
	if !strings.EqualFold(req.Transport(), network) {
		return nil, sipRequestNotSent(fmt.Errorf("%w: IMS SIP request transport %q does not match active %s path", ErrNoSIPTransport, req.Transport(), network))
	}
	if installed && strings.EqualFold(network, "tcp") {
		if err := t.ensureProtectedClientFlow(ctx); err != nil {
			return nil, sipRequestNotSent(fmt.Errorf("IMS protected SIP client flow unavailable: %w", err))
		}
	}
	t.mu.RLock()
	client := t.activeClient
	remoteAddr := t.activeRemoteAddr
	closed = t.closed
	t.mu.RUnlock()
	if closed || client == nil {
		return nil, sipRequestNotSent(net.ErrClosed)
	}
	if err := ctx.Err(); err != nil {
		return nil, sipRequestNotSent(err)
	}
	req.SetDestination(remoteAddr)
	return client.Do(ctx, req)
}

func (t *SIPNetworkTransport) StartInbound(ctx context.Context) error {
	if t == nil || t.server == nil || t.bootstrapConn == nil {
		return ErrNoSIPTransport
	}
	if ctx == nil {
		ctx = context.Background()
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return net.ErrClosed
	}
	if t.started {
		t.mu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	t.serveCancel = cancel
	t.started = true
	t.inboundAddr = t.bootstrapConn.LocalAddr().String()
	done := t.bootstrapServeDone
	t.mu.Unlock()

	errCh := make(chan error, 1)
	serveConn := newServeReadyPacketConn(t.bootstrapConn)
	go func() {
		defer close(done)
		if err := t.server.ServeUDP(serveConn); err != nil && runCtx.Err() == nil {
			errCh <- err
		}
	}()
	go func() {
		<-runCtx.Done()
		_ = t.Close()
	}()
	if err := waitForSIPServeReady(ctx, "udp", serveConn.Ready(), errCh); err != nil {
		cancel()
		return err
	}
	return nil
}

func (t *SIPNetworkTransport) SetInboundHandler(method sip.RequestMethod, handler InboundHandler) {
	if t == nil || t.server == nil || method == "" {
		return
	}
	t.mu.Lock()
	if handler == nil {
		delete(t.inboundHandlers, method)
	} else {
		t.inboundHandlers[method] = handler
	}
	t.mu.Unlock()
	t.server.OnRequest(method, t.handleInboundRequest)
}

func (t *SIPNetworkTransport) InboundAddr() string {
	if t == nil {
		return ""
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.inboundAddr
}

func (t *SIPNetworkTransport) RemoteAddr() string {
	if t == nil {
		return ""
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.bootstrapRemoteAddr
}

func (t *SIPNetworkTransport) RegistrarCandidates() []string {
	if t == nil {
		return nil
	}
	return append([]string(nil), t.registrarCandidates...)
}

// SelectRegistrar returns the transport to its bootstrap UDP path for a new
// same-family P-CSCF. Any installed protected path must be removed first.
func (t *SIPNetworkTransport) SelectRegistrar(_ context.Context, remoteAddr string) error {
	if t == nil {
		return net.ErrClosed
	}
	remoteIP, remotePort, err := parseRequiredSIPAddr(remoteAddr)
	if err != nil {
		return err
	}
	if (t.localIP.To4() == nil) != (remoteIP.To4() == nil) {
		return errors.New("IMS SIP registrar address family differs from local address")
	}
	t.installMu.Lock()
	defer t.installMu.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return net.ErrClosed
	}
	if t.installed {
		return errors.New("IMS SIP protected path must be removed before selecting registrar")
	}
	t.remoteIP = append(net.IP(nil), remoteIP...)
	t.bootstrapRemoteAddr = net.JoinHostPort(remoteIP.String(), fmt.Sprint(remotePort))
	t.activeClient = t.bootstrapClient
	t.activeRemoteAddr = t.bootstrapRemoteAddr
	t.activeNetwork = "udp"
	if t.bootstrapConn != nil {
		t.inboundAddr = t.bootstrapConn.LocalAddr().String()
	}
	return nil
}

func parseRequiredSIPIP(raw, role string) (net.IP, error) {
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(raw), "[]"))
	if ip == nil || ip.IsUnspecified() {
		return nil, fmt.Errorf("IMS SIP %s IP unavailable", role)
	}
	return ip, nil
}

func parseRequiredSIPAddr(raw string) (net.IP, int, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return nil, 0, fmt.Errorf("IMS SIP invalid remote address %q: %w", raw, err)
	}
	ip, err := parseRequiredSIPIP(host, "remote")
	if err != nil {
		return nil, 0, err
	}
	parsedPort, err := strconv.Atoi(port)
	if err != nil || parsedPort <= 0 || parsedPort > 65535 {
		return nil, 0, fmt.Errorf("IMS SIP invalid remote port %q", port)
	}
	return ip, parsedPort, nil
}

func udpNetworkForIP(ip net.IP) string {
	if ip.To4() != nil {
		return "udp4"
	}
	return "udp6"
}

func tcpNetworkForIP(ip net.IP) string {
	if ip.To4() != nil {
		return "tcp4"
	}
	return "tcp6"
}
