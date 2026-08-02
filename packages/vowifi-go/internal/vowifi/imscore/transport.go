package imscore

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
	"github.com/iniwex5/vowifi-go/internal/vowifi/ipsec3gpp"
	imsnet "github.com/iniwex5/vowifi-go/internal/vowifi/netstack"
	"go.uber.org/zap"
)

const (
	sipServeReadyTimeout              = time.Second
	defaultProtectedTCPConnectTimeout = 5 * time.Second
	sipTCPKeepalivePeriod             = 30 * time.Second
	securityAssociationRetireDelay    = 32 * time.Second
	registrarDiscoveryTimeout         = 5 * time.Second
)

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

	mu                      sync.RWMutex
	installMu               sync.Mutex
	clientFlowMu            sync.Mutex
	activeClient            *sipgo.Client
	activeRemoteAddr        string
	activeNetwork           string
	inboundHandlers         map[sip.RequestMethod]SIPInboundHandler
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
		inboundHandlers:            make(map[sip.RequestMethod]SIPInboundHandler),
		serverFlows:                make(map[uint64]*serverFlowConn),
		logger:                     logger,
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
		return nil, sipRequestNotSent(errors.New("IMS SIP network transport is not started"))
	}
	if !strings.EqualFold(req.Transport(), network) {
		return nil, sipRequestNotSent(fmt.Errorf("IMS SIP request transport %q does not match active %s path", req.Transport(), network))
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

func (t *SIPNetworkTransport) SetInboundHandler(method sip.RequestMethod, handler SIPInboundHandler) {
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

func (t *SIPNetworkTransport) InstallIPSec3GPP(ctx context.Context, policy ipsec3gpp.Policy) (func() error, error) {
	if t == nil || t.network == nil {
		return nil, net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	t.installMu.Lock()
	defer t.installMu.Unlock()
	t.mu.RLock()
	started, installed, closed := t.started, t.installed, t.closed
	t.mu.RUnlock()
	if closed {
		return nil, net.ErrClosed
	}
	if !started {
		return nil, errors.New("IMS SIP network transport is not started")
	}
	if installed {
		return nil, errors.New("IMS SIP IPsec3GPP policy already installed")
	}
	if !policy.LocalIP.Equal(t.localIP) || !policy.RemoteIP.Equal(t.remoteIP) {
		return nil, errors.New("IMS SIP IPsec3GPP policy address mismatch")
	}

	removeTransform, err := t.network.InstallIPSec3GPP(ctx, policy)
	if err != nil {
		return nil, err
	}
	var inboundDone chan struct{}
	fail := func(err error, flow *protectedClientFlow, listener net.Listener) (func() error, error) {
		var cleanupErr error
		if flow != nil {
			cleanupErr = errors.Join(cleanupErr, flow.Close())
		}
		if listener != nil {
			cleanupErr = errors.Join(cleanupErr, listener.Close())
			if inboundDone != nil {
				<-inboundDone
			}
			cleanupErr = errors.Join(cleanupErr, t.closeServerFlows())
		}
		cleanupErr = errors.Join(cleanupErr, removeTransform())
		return nil, errors.Join(err, cleanupErr)
	}

	inboundListener, err := t.network.ListenTCPKeepalive(ctx, &net.TCPAddr{IP: t.localIP, Port: policy.FlowS.LocalPort}, sipTCPKeepalivePeriod)
	if err != nil {
		return fail(err, nil, nil)
	}
	var inboundObserver func(sipPacketObservation)
	if t.sipDump != nil {
		inboundObserver = t.sipDump.observe
	}
	inboundListener = &observedListener{Listener: inboundListener, observer: inboundObserver, onAccept: t.observeServerFlow}
	readyInboundListener := newServeReadyListener(inboundListener)
	inboundListener = readyInboundListener
	inboundErrCh := make(chan error, 1)
	inboundDone = make(chan struct{})
	go func() {
		defer close(inboundDone)
		defer close(inboundErrCh)
		if err := t.server.ServeTCP(inboundListener); err != nil {
			inboundErrCh <- err
		}
	}()
	if err := waitForSIPServeReady(ctx, "tcp listener", readyInboundListener.Ready(), inboundErrCh); err != nil {
		return fail(err, nil, inboundListener)
	}

	protectedFlow, err := t.openProtectedClientFlow(ctx, policy.FlowC.LocalPort, policy.FlowC.RemotePort)
	if err != nil {
		return fail(err, nil, inboundListener)
	}
	select {
	case err, ok := <-inboundErrCh:
		if !ok || err == nil {
			err = errors.New("IMS SIP server TCP listener stopped during installation")
		}
		return fail(err, protectedFlow, inboundListener)
	default:
	}
	protectedClient, err := sipgo.NewClient(t.ua,
		sipgo.WithClientHostname(t.localIP.String()),
		sipgo.WithClientPort(policy.FlowC.LocalPort),
		sipgo.WithClientConnectionAddr(protectedFlow.conn.LocalAddr().String()),
		sipgo.WithClientNAT(),
	)
	if err != nil {
		return fail(err, protectedFlow, inboundListener)
	}

	protectedRemote := net.JoinHostPort(t.remoteIP.String(), fmt.Sprint(policy.FlowC.RemotePort))
	var cleanupOnce sync.Once
	var cleanupErr error
	cleanup := func() error {
		cleanupOnce.Do(func() {
			t.clientFlowMu.Lock()
			t.mu.Lock()
			flow := t.protectedFlow
			retiredFlows := append([]*protectedClientFlow(nil), t.retiredProtectedFlows...)
			pending := t.pendingRekey
			transformCleanups := append([]func() error(nil), t.transformCleanups...)
			if len(transformCleanups) == 0 {
				transformCleanups = append(transformCleanups, removeTransform)
			}
			t.protectedFlow = nil
			t.protectedClientPort = 0
			t.protectedRemotePort = 0
			t.activeTransformCleanup = nil
			t.transformCleanups = nil
			t.retiredProtectedFlows = nil
			t.pendingRekey = nil
			t.activeClient = nil
			t.activeRemoteAddr = ""
			t.activeNetwork = ""
			t.inboundAddr = ""
			t.inboundTransportReady = false
			t.serverFlowActive = false
			t.installed = false
			t.mu.Unlock()
			if flow != nil {
				cleanupErr = errors.Join(cleanupErr, flow.Close())
			}
			for _, retired := range retiredFlows {
				if retired != nil && retired != flow {
					cleanupErr = errors.Join(cleanupErr, retired.Close())
				}
			}
			if pending != nil {
				cleanupErr = errors.Join(cleanupErr, pending.cleanupResources())
			}
			t.clientFlowMu.Unlock()
			cleanupErr = errors.Join(cleanupErr, inboundListener.Close())
			<-inboundDone
			cleanupErr = errors.Join(cleanupErr, t.closeServerFlows())
			for _, remove := range transformCleanups {
				if remove != nil {
					cleanupErr = errors.Join(cleanupErr, remove())
				}
			}
		})
		return cleanupErr
	}

	t.mu.Lock()
	if t.closed || t.installed || protectedFlow.Ended() {
		flowEnded := protectedFlow.Ended()
		t.mu.Unlock()
		_ = cleanup()
		_ = protectedFlow.Close()
		if flowEnded {
			return nil, errors.New("IMS protected SIP client flow closed during installation")
		}
		return nil, net.ErrClosed
	}
	t.protectedFlow = protectedFlow
	t.protectedClientPort = policy.FlowC.LocalPort
	t.protectedRemotePort = policy.FlowC.RemotePort
	t.activeTransformCleanup = removeTransform
	t.transformCleanups = append(t.transformCleanups[:0], removeTransform)
	t.activeClient = protectedClient
	t.activeRemoteAddr = protectedRemote
	t.activeNetwork = "tcp"
	t.inboundAddr = inboundListener.Addr().String()
	t.inboundTransportReady = true
	t.installCleanup = cleanup
	t.installed = true
	handler := t.inboundTransportHandler
	t.mu.Unlock()
	go t.monitorInboundListener(inboundErrCh)
	if handler != nil {
		handler(true, nil)
	}
	return cleanup, nil
}

type sipNetworkIPSecRekey struct {
	transport       *SIPNetworkTransport
	policy          ipsec3gpp.Policy
	flow            *protectedClientFlow
	client          *sipgo.Client
	remoteAddr      string
	removeTransform func() error

	mu          sync.Mutex
	state       uint8 // 0=pending, 1=committed, 2=aborted
	cleanupOnce sync.Once
	cleanupErr  error
}

func (t *SIPNetworkTransport) BeginIPSec3GPPRekey(ctx context.Context, policy ipsec3gpp.Policy) (IPSec3GPPRekey, error) {
	if t == nil || t.network == nil {
		return nil, net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	t.installMu.Lock()
	defer t.installMu.Unlock()
	t.mu.RLock()
	started, installed, closed := t.started, t.installed, t.closed
	activeLocalPort := t.protectedClientPort
	activeRemotePort := t.protectedRemotePort
	pending := t.pendingRekey
	t.mu.RUnlock()
	if closed {
		return nil, net.ErrClosed
	}
	if !started || !installed {
		return nil, errors.New("IMS SIP active IPsec3GPP policy unavailable")
	}
	if pending != nil {
		return nil, errors.New("IMS SIP IPsec3GPP rekey already pending")
	}
	if !policy.LocalIP.Equal(t.localIP) || !policy.RemoteIP.Equal(t.remoteIP) {
		return nil, errors.New("IMS SIP IPsec3GPP rekey address mismatch")
	}
	if policy.FlowS.LocalPort <= 0 || policy.FlowS.LocalPort != policy.LocalPortS {
		return nil, errors.New("IMS SIP IPsec3GPP rekey server port unavailable")
	}
	if inboundPort := sipPortFromAddr(t.InboundAddr()); inboundPort != policy.FlowS.LocalPort {
		return nil, fmt.Errorf("IMS SIP IPsec3GPP rekey changed listener port from %d to %d", inboundPort, policy.FlowS.LocalPort)
	}
	if policy.FlowC.LocalPort == activeLocalPort {
		return nil, fmt.Errorf("IMS SIP IPsec3GPP rekey reused protected client port %d", activeLocalPort)
	}
	if policy.FlowC.RemotePort != activeRemotePort {
		return nil, fmt.Errorf("IMS SIP IPsec3GPP rekey changed P-CSCF server port from %d to %d", activeRemotePort, policy.FlowC.RemotePort)
	}

	removeTransform, err := t.network.InstallIPSec3GPP(ctx, policy)
	if err != nil {
		return nil, err
	}
	fail := func(err error, flow *protectedClientFlow) (IPSec3GPPRekey, error) {
		if flow != nil {
			_ = flow.Close()
		}
		_ = removeTransform()
		return nil, err
	}
	flow, err := t.openProtectedClientFlow(ctx, policy.FlowC.LocalPort, policy.FlowC.RemotePort)
	if err != nil {
		return fail(err, nil)
	}
	client, err := sipgo.NewClient(t.ua,
		sipgo.WithClientHostname(t.localIP.String()),
		sipgo.WithClientPort(policy.FlowC.LocalPort),
		sipgo.WithClientConnectionAddr(flow.conn.LocalAddr().String()),
		sipgo.WithClientNAT(),
	)
	if err != nil {
		return fail(err, flow)
	}
	rekey := &sipNetworkIPSecRekey{
		transport:       t,
		policy:          policy,
		flow:            flow,
		client:          client,
		remoteAddr:      net.JoinHostPort(t.remoteIP.String(), fmt.Sprint(policy.FlowC.RemotePort)),
		removeTransform: removeTransform,
	}
	t.mu.Lock()
	if t.closed || !t.installed || t.pendingRekey != nil || flow.Ended() {
		t.mu.Unlock()
		_ = rekey.cleanupResources()
		if flow.Ended() {
			return nil, errors.New("IMS pending rekey client flow closed during setup")
		}
		return nil, net.ErrClosed
	}
	t.pendingRekey = rekey
	t.mu.Unlock()
	return rekey, nil
}

func (r *sipNetworkIPSecRekey) Do(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	if r == nil || r.transport == nil || req == nil {
		return nil, ErrNoSIPTransport
	}
	r.mu.Lock()
	pending := r.state == 0
	client := r.client
	flow := r.flow
	remoteAddr := r.remoteAddr
	r.mu.Unlock()
	if !pending || client == nil || flow == nil || flow.Ended() {
		return nil, errors.New("IMS pending IPsec3GPP rekey path unavailable")
	}
	if !strings.EqualFold(req.Transport(), "tcp") {
		return nil, fmt.Errorf("IMS SIP rekey request transport %q is not TCP", req.Transport())
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if r.transport.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.transport.timeout)
		defer cancel()
	}
	req.SetDestination(remoteAddr)
	return client.Do(ctx, req)
}

func (r *sipNetworkIPSecRekey) Commit() error {
	if r == nil || r.transport == nil {
		return errors.New("IMS pending IPsec3GPP rekey unavailable")
	}
	t := r.transport
	t.installMu.Lock()
	defer t.installMu.Unlock()
	r.mu.Lock()
	if r.state == 1 {
		r.mu.Unlock()
		return nil
	}
	if r.state != 0 {
		r.mu.Unlock()
		return errors.New("IMS pending IPsec3GPP rekey was aborted")
	}
	t.mu.Lock()
	if t.closed || !t.installed || t.pendingRekey != r || r.flow == nil || r.flow.Ended() {
		t.mu.Unlock()
		r.mu.Unlock()
		return net.ErrClosed
	}
	oldFlow := t.protectedFlow
	oldTransformCleanup := t.activeTransformCleanup
	t.protectedFlow = r.flow
	t.protectedClientPort = r.policy.FlowC.LocalPort
	t.protectedRemotePort = r.policy.FlowC.RemotePort
	t.activeClient = r.client
	t.activeRemoteAddr = r.remoteAddr
	t.activeNetwork = "tcp"
	t.activeTransformCleanup = r.removeTransform
	t.transformCleanups = append(t.transformCleanups, r.removeTransform)
	if oldFlow != nil && oldFlow != r.flow {
		t.retiredProtectedFlows = append(t.retiredProtectedFlows, oldFlow)
	}
	t.pendingRekey = nil
	r.state = 1
	t.mu.Unlock()
	r.mu.Unlock()

	if oldFlow != nil || oldTransformCleanup != nil {
		go t.retireSecurityGeneration(oldFlow, oldTransformCleanup)
	}
	t.logger.Info("IMS protected IPsec3GPP generation 已切换",
		zap.String("local", r.flow.conn.LocalAddr().String()),
		zap.String("remote", r.flow.conn.RemoteAddr().String()),
		zap.Duration("old_sa_retire_delay", securityAssociationRetireDelay),
	)
	return nil
}

func (r *sipNetworkIPSecRekey) Abort() error {
	if r == nil || r.transport == nil {
		return nil
	}
	t := r.transport
	t.installMu.Lock()
	r.mu.Lock()
	if r.state == 1 || r.state == 2 {
		r.mu.Unlock()
		t.installMu.Unlock()
		return nil
	}
	r.state = 2
	t.mu.Lock()
	if t.pendingRekey == r {
		t.pendingRekey = nil
	}
	t.mu.Unlock()
	r.mu.Unlock()
	t.installMu.Unlock()
	return r.cleanupResources()
}

func (r *sipNetworkIPSecRekey) cleanupResources() error {
	if r == nil {
		return nil
	}
	r.cleanupOnce.Do(func() {
		if r.flow != nil {
			r.cleanupErr = errors.Join(r.cleanupErr, r.flow.Close())
		}
		if r.removeTransform != nil {
			r.cleanupErr = errors.Join(r.cleanupErr, r.removeTransform())
		}
	})
	return r.cleanupErr
}

func (t *SIPNetworkTransport) retireSecurityGeneration(flow *protectedClientFlow, removeTransform func() error) {
	timer := time.NewTimer(securityAssociationRetireDelay)
	defer timer.Stop()
	<-timer.C
	if flow != nil {
		_ = flow.Close()
	}
	if removeTransform != nil {
		_ = removeTransform()
	}
	t.mu.Lock()
	for i := range t.retiredProtectedFlows {
		if t.retiredProtectedFlows[i] != flow {
			continue
		}
		copy(t.retiredProtectedFlows[i:], t.retiredProtectedFlows[i+1:])
		t.retiredProtectedFlows = t.retiredProtectedFlows[:len(t.retiredProtectedFlows)-1]
		break
	}
	t.mu.Unlock()
}

func sipPortFromAddr(raw string) int {
	_, port, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	parsed, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return parsed
}

func (t *SIPNetworkTransport) openProtectedClientFlow(ctx context.Context, localPort, remotePort int) (*protectedClientFlow, error) {
	statsBefore := t.NetworkStats()
	startedAt := time.Now()
	conn, err := t.dialProtectedClientFlow(ctx, localPort, remotePort)
	if err != nil {
		stats := t.NetworkStats()
		t.logger.Warn("IMS protected client TCP flow 建立失败",
			zap.String("local", (&net.TCPAddr{IP: t.localIP, Port: localPort}).String()),
			zap.String("remote", (&net.TCPAddr{IP: t.remoteIP, Port: remotePort}).String()),
			zap.Duration("connect_timeout", t.protectedTCPConnectTimeout),
			zap.Duration("elapsed", time.Since(startedAt)),
			zap.Uint64("attempt_outbound_packets", stats.OutboundPackets-statsBefore.OutboundPackets),
			zap.Uint64("attempt_inbound_packets", stats.InboundPackets-statsBefore.InboundPackets),
			zap.Uint64("attempt_outbound_errors", stats.OutboundErrors-statsBefore.OutboundErrors),
			zap.Uint64("attempt_inbound_errors", stats.InboundErrors-statsBefore.InboundErrors),
			zap.Error(err),
		)
		return nil, err
	}
	if t.sipDump != nil {
		conn = &observedConn{Conn: conn, observer: t.sipDump.observe}
	}
	framed, err := wrapStableSIPConn(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	t.mu.Lock()
	t.protectedFlowID++
	flowID := t.protectedFlowID
	t.mu.Unlock()
	flow := newProtectedClientFlow(flowID, framed, func(flow *protectedClientFlow, flowErr error) {
		t.recordProtectedClientFlowEnd(flow, flowErr)
	})
	serveErr := make(chan error, 1)
	go func() {
		defer close(flow.serveDone)
		defer close(serveErr)
		if err := t.server.ServeTCP(flow.feed); err != nil {
			serveErr <- err
		}
	}()
	if err := waitForSIPServeReady(ctx, "tcp client flow", flow.feed.Ready(), serveErr); err != nil {
		_ = flow.Close()
		return nil, err
	}
	if flow.Ended() {
		_ = flow.Close()
		return nil, errors.New("IMS protected SIP client flow closed during setup")
	}
	t.logger.Info("IMS protected client TCP flow 已建立",
		zap.Uint64("flow_id", flow.id),
		zap.String("local", flow.conn.LocalAddr().String()),
		zap.String("remote", flow.conn.RemoteAddr().String()),
		zap.Duration("tcp_keepalive_period", sipTCPKeepalivePeriod),
	)
	return flow, nil
}

func (t *SIPNetworkTransport) dialProtectedClientFlow(ctx context.Context, localPort, remotePort int) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	connectTimeout := t.protectedTCPConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = defaultProtectedTCPConnectTimeout
	}
	retryCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	localAddr := &net.TCPAddr{IP: t.localIP, Port: localPort}
	remoteAddr := &net.TCPAddr{IP: t.remoteIP, Port: remotePort}
	delay := time.Millisecond
	attempts := 0
	for {
		conn, err := t.network.DialContextKeepalive(retryCtx, tcpNetworkForIP(t.localIP),
			localAddr, remoteAddr, sipTCPKeepalivePeriod)
		if err == nil {
			if attempts > 0 {
				t.logger.Debug("IMS protected client TCP endpoint released and rebound",
					zap.Int("retries", attempts),
					zap.String("local", localAddr.String()),
					zap.String("remote", remoteAddr.String()),
				)
			}
			return conn, nil
		}
		if !errors.Is(err, imsnet.ErrLocalTCPEndpointBusy) {
			return nil, err
		}
		attempts++
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
			if delay < 50*time.Millisecond {
				delay *= 2
				if delay > 50*time.Millisecond {
					delay = 50 * time.Millisecond
				}
			}
		case <-retryCtx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("IMS protected client TCP endpoint did not become reusable: %w", err)
		}
	}
}

func (t *SIPNetworkTransport) ensureProtectedClientFlow(ctx context.Context) error {
	t.mu.RLock()
	flow := t.protectedFlow
	installed := t.installed
	closed := t.closed
	t.mu.RUnlock()
	if closed {
		return net.ErrClosed
	}
	if !installed {
		return errors.New("IMS SIP IPsec3GPP policy unavailable")
	}
	if flow != nil && !flow.Ended() {
		return nil
	}

	t.clientFlowMu.Lock()
	defer t.clientFlowMu.Unlock()
	t.mu.RLock()
	flow = t.protectedFlow
	localPort := t.protectedClientPort
	remotePort := t.protectedRemotePort
	installed = t.installed
	closed = t.closed
	t.mu.RUnlock()
	if closed {
		return net.ErrClosed
	}
	if !installed || localPort == 0 || remotePort == 0 {
		return errors.New("IMS SIP IPsec3GPP policy unavailable")
	}
	if flow != nil && !flow.Ended() {
		return nil
	}
	if flow != nil {
		if err := flow.Close(); err != nil {
			return fmt.Errorf("close previous IMS protected SIP client flow: %w", err)
		}
	}

	replacement, err := t.openProtectedClientFlow(ctx, localPort, remotePort)
	if err != nil {
		return err
	}
	t.mu.Lock()
	if t.closed || !t.installed || replacement.Ended() {
		flowEnded := replacement.Ended()
		t.mu.Unlock()
		_ = replacement.Close()
		if flowEnded {
			return errors.New("IMS replacement SIP client flow closed during setup")
		}
		return net.ErrClosed
	}
	t.protectedFlow = replacement
	t.mu.Unlock()
	t.logger.Info("IMS protected client TCP flow 已按需重建",
		zap.Uint64("flow_id", replacement.id),
		zap.String("local", replacement.conn.LocalAddr().String()),
		zap.String("remote", replacement.conn.RemoteAddr().String()),
	)
	return nil
}

func (t *SIPNetworkTransport) recordProtectedClientFlowEnd(flow *protectedClientFlow, flowErr error) {
	if t == nil || flow == nil {
		return
	}
	t.mu.RLock()
	current := t.protectedFlow == flow
	closed := t.closed || !t.installed
	t.mu.RUnlock()
	if !current {
		return
	}
	fields := []zap.Field{
		zap.Uint64("flow_id", flow.id),
		zap.String("local", flow.conn.LocalAddr().String()),
		zap.String("remote", flow.conn.RemoteAddr().String()),
	}
	if flowErr != nil {
		fields = append(fields, zap.Error(flowErr))
	}
	if closed {
		t.logger.Info("IMS protected client TCP flow 已关闭", fields...)
		return
	}
	t.logger.Info("IMS protected client TCP flow 已结束，将在下次 SIP 请求前按需重建", fields...)
}

// SendCRLFKeepalive sends an RFC 5626 double-CRLF ping on the protected
// client flow and waits for the peer's single-CRLF pong.
func (t *SIPNetworkTransport) SendCRLFKeepalive(ctx context.Context) error {
	if t == nil {
		return ErrNoSIPTransport
	}
	t.mu.RLock()
	flow := t.protectedFlow
	closed := t.closed
	installed := t.installed
	t.mu.RUnlock()
	if closed {
		return net.ErrClosed
	}
	if !installed || flow == nil || flow.Ended() {
		return errors.New("IMS protected SIP client flow unavailable")
	}
	return flow.keepalive.SendCRLFKeepalive(ctx)
}

func (t *SIPNetworkTransport) NetworkStats() imsnet.BridgeStats {
	if t == nil || t.network == nil {
		return imsnet.BridgeStats{}
	}
	return t.network.Stats()
}

// SetInboundTransportHandler observes protected listener readiness changes.
func (t *SIPNetworkTransport) SetInboundTransportHandler(handler func(bool, error)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.inboundTransportHandler = handler
	ready := t.inboundTransportReady && t.installed && !t.closed
	t.mu.Unlock()
	if ready && handler != nil {
		handler(true, nil)
	}
}

// InboundTransportReady reports whether the protected server-port listener can
// accept a new P-CSCF connection. It intentionally does not depend on whether
// an accepted connection happens to be active at this instant.
func (t *SIPNetworkTransport) InboundTransportReady() bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.inboundTransportReady && t.installed && !t.closed
}

// ServerFlowActive is connection-level telemetry, not registration health.
func (t *SIPNetworkTransport) ServerFlowActive() bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.serverFlowActive && t.inboundTransportReady && t.installed && !t.closed
}

// ClientFlowActive reports whether the current protected client connection is
// usable. A false value is repaired on demand by the next SIP request.
func (t *SIPNetworkTransport) ClientFlowActive() bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.protectedFlow != nil && !t.protectedFlow.Ended() && !t.closed
}

func (t *SIPNetworkTransport) observeServerFlow(conn net.Conn) net.Conn {
	if t == nil || conn == nil {
		return conn
	}
	now := time.Now()
	remote := ""
	local := ""
	if addr := conn.RemoteAddr(); addr != nil {
		remote = addr.String()
	}
	if addr := conn.LocalAddr(); addr != nil {
		local = addr.String()
	}
	t.mu.Lock()
	t.serverFlowID++
	flowID := t.serverFlowID
	t.serverFlowActive = true
	t.serverFlowAccepted = now
	t.serverFlowLastRead = time.Time{}
	t.serverFlowLastMsg = time.Time{}
	t.serverFlowRemote = remote
	flow := newServerFlowConn(
		conn,
		func(n int) { t.recordServerFlowRead(flowID, n) },
		func(err error) { t.recordServerFlowEnd(flowID, err) },
		func() { t.releaseServerFlow(flowID) },
	)
	if t.serverFlows == nil {
		t.serverFlows = make(map[uint64]*serverFlowConn)
	}
	t.serverFlows[flowID] = flow
	t.mu.Unlock()
	t.logger.Info("IMS server TCP flow 已建立",
		zap.Uint64("flow_id", flowID),
		zap.String("local", local),
		zap.String("remote", remote),
		zap.Duration("tcp_keepalive_period", sipTCPKeepalivePeriod),
	)
	return flow
}

func (t *SIPNetworkTransport) releaseServerFlow(flowID uint64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	delete(t.serverFlows, flowID)
	t.mu.Unlock()
}

func (t *SIPNetworkTransport) closeServerFlows() error {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	flows := make([]*serverFlowConn, 0, len(t.serverFlows))
	for _, flow := range t.serverFlows {
		flows = append(flows, flow)
	}
	t.mu.RUnlock()
	var closeErr error
	for _, flow := range flows {
		closeErr = errors.Join(closeErr, flow.Shutdown())
	}
	deadline := time.NewTimer(sipServeReadyTimeout)
	defer deadline.Stop()
	for _, flow := range flows {
		select {
		case <-flow.Closed():
		case <-deadline.C:
			return errors.Join(closeErr, errors.New("IMS SIP server connection owner did not release flow"))
		}
	}
	return closeErr
}

func (t *SIPNetworkTransport) recordServerFlowRead(flowID uint64, bytes int) {
	if t == nil || bytes <= 0 {
		return
	}
	now := time.Now()
	t.mu.Lock()
	if flowID != t.serverFlowID {
		t.mu.Unlock()
		return
	}
	t.serverFlowLastRead = now
	remote := t.serverFlowRemote
	t.mu.Unlock()
	t.logger.Debug("IMS server TCP flow 收到数据",
		zap.Uint64("flow_id", flowID),
		zap.String("remote", remote),
		zap.Int("bytes", bytes),
		zap.Time("last_read", now),
	)
}

func (t *SIPNetworkTransport) recordServerFlowMESSAGE(req *sip.Request) {
	if t == nil {
		return
	}
	now := time.Now()
	t.mu.Lock()
	t.serverFlowLastMsg = now
	flowID := t.serverFlowID
	remote := t.serverFlowRemote
	t.mu.Unlock()
	callID := ""
	if req != nil {
		if header := req.GetHeader("Call-ID"); header != nil {
			callID = strings.TrimSpace(header.Value())
		}
	}
	t.logger.Info("IMS server TCP flow 收到 MT MESSAGE",
		zap.Uint64("flow_id", flowID),
		zap.String("remote", remote),
		zap.String("call_id", callID),
		zap.Time("last_message", now),
	)
}

func (t *SIPNetworkTransport) recordServerFlowEnd(flowID uint64, flowErr error) {
	if t == nil {
		return
	}
	now := time.Now()
	t.mu.Lock()
	if flowID != t.serverFlowID {
		t.mu.Unlock()
		return
	}
	t.serverFlowActive = false
	acceptedAt := t.serverFlowAccepted
	lastRead := t.serverFlowLastRead
	lastMessage := t.serverFlowLastMsg
	remote := t.serverFlowRemote
	closed := t.closed
	t.mu.Unlock()
	fields := []zap.Field{
		zap.Uint64("flow_id", flowID),
		zap.String("remote", remote),
		zap.Time("closed_at", now),
		zap.Time("accepted_at", acceptedAt),
		zap.Time("last_read", lastRead),
		zap.Time("last_message", lastMessage),
	}
	if flowErr != nil {
		fields = append(fields, zap.Error(flowErr))
	}
	if closed {
		t.logger.Info("IMS server TCP flow 已关闭", fields...)
		return
	}
	t.logger.Info("IMS server TCP flow 已结束，listener 继续等待按需连接", fields...)
}

func (t *SIPNetworkTransport) monitorInboundListener(errorsCh <-chan error) {
	if t == nil || errorsCh == nil {
		return
	}
	serveErr, ok := <-errorsCh
	if !ok || serveErr == nil {
		serveErr = errors.New("IMS SIP server TCP listener stopped")
	}
	t.mu.Lock()
	expected := t.closed || !t.installed
	t.inboundTransportReady = false
	handler := t.inboundTransportHandler
	t.mu.Unlock()
	fields := []zap.Field{zap.String("role", "inbound_listener"), zap.Error(serveErr)}
	if expected {
		t.logger.Info("IMS TCP inbound listener 已停止", fields...)
		return
	}
	t.logger.Warn("IMS TCP inbound listener 异常退出", fields...)
	if handler != nil {
		handler(false, fmt.Errorf("inbound_listener: %w", serveErr))
	}
}

func (t *SIPNetworkTransport) Close() error {
	if t == nil {
		return nil
	}
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		cancel := t.serveCancel
		cleanup := t.installCleanup
		started := t.started
		bootstrapDone := t.bootstrapServeDone
		t.installCleanup = nil
		t.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if cleanup != nil {
			t.closeErr = errors.Join(t.closeErr, cleanup())
		}
		if t.bootstrapConn != nil {
			t.closeErr = errors.Join(t.closeErr, t.bootstrapConn.Close())
		}
		if started && bootstrapDone != nil {
			<-bootstrapDone
		}
		if t.ua != nil {
			t.closeErr = errors.Join(t.closeErr, t.ua.Close())
		}
		if t.network != nil {
			t.closeErr = errors.Join(t.closeErr, t.network.Close())
		}
		if err := closeSIPDiagnosticLogger(t.sipDump); err != nil {
			t.logger.Warn("IMS SIP diagnostic logger close failed", zap.Error(err))
		}
	})
	return t.closeErr
}

func (t *SIPNetworkTransport) handleInboundRequest(req *sip.Request, tx sip.ServerTransaction) {
	ctx := context.Background()
	if tx != nil {
		ctx = sip.ServerTransactionContext(tx)
	}
	t.mu.RLock()
	handler := t.inboundHandlers[req.Method]
	t.mu.RUnlock()
	if req.Method == sip.MESSAGE {
		t.recordServerFlowMESSAGE(req)
	}
	var res *sip.Response
	var err error
	if handler == nil {
		res = sip.NewResponseFromRequest(req, sip.StatusServiceUnavailable, "Service Unavailable", nil)
	} else {
		res, err = handler(ctx, req)
	}
	if res == nil {
		if err != nil {
			res = sip.NewResponseFromRequest(req, sip.StatusInternalServerError, "Internal Server Error", nil)
		} else {
			res = sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
		}
	}
	if tx != nil {
		_ = tx.Respond(res)
		return
	}
	_ = t.server.WriteResponse(res)
}

func waitForSIPServeReady(ctx context.Context, role string, ready <-chan struct{}, serveErr <-chan error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if ready == nil {
		return fmt.Errorf("IMS SIP %s readiness signal unavailable", role)
	}
	readyCtx, cancel := context.WithTimeout(ctx, sipServeReadyTimeout)
	defer cancel()
	select {
	case <-ready:
		return nil
	default:
	}
	select {
	case <-ready:
		return nil
	case err, ok := <-serveErr:
		if !ok || err == nil {
			return fmt.Errorf("IMS SIP %s stopped before ready", role)
		}
		return err
	case <-readyCtx.Done():
		return fmt.Errorf("IMS SIP %s did not become ready: %w", role, readyCtx.Err())
	}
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

type protectedClientFlow struct {
	id        uint64
	conn      *clientFlowConn
	keepalive *sipFramingConn
	feed      *singleConnListener
	serveDone chan struct{}
	ended     chan struct{}
	onEnd     func(*protectedClientFlow, error)

	endOnce   sync.Once
	closeOnce sync.Once
	closeErr  error
}

func newProtectedClientFlow(id uint64, keepalive *sipFramingConn, onEnd func(*protectedClientFlow, error)) *protectedClientFlow {
	flow := &protectedClientFlow{
		id:        id,
		keepalive: keepalive,
		serveDone: make(chan struct{}),
		ended:     make(chan struct{}),
		onEnd:     onEnd,
	}
	flow.conn = newClientFlowConn(keepalive, flow.finish)
	flow.feed = newSingleConnListener(flow.conn)
	return flow
}

func (f *protectedClientFlow) Ended() bool {
	if f == nil {
		return true
	}
	select {
	case <-f.ended:
		return true
	default:
		return false
	}
}

func (f *protectedClientFlow) finish(err error) {
	if f == nil {
		return
	}
	f.endOnce.Do(func() {
		close(f.ended)
		_ = f.feed.Close()
		if f.onEnd != nil {
			f.onEnd(f, err)
		}
	})
}

func (f *protectedClientFlow) Close() error {
	if f == nil {
		return nil
	}
	f.closeOnce.Do(func() {
		_ = f.feed.Close()
		f.closeErr = errors.Join(f.closeErr, f.keepalive.Close())
		f.finish(f.closeErr)
		<-f.serveDone
		if f.feed.Registered() {
			timer := time.NewTimer(sipServeReadyTimeout)
			select {
			case <-f.conn.Closed():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-timer.C:
				f.closeErr = errors.Join(f.closeErr, errors.New("IMS SIP client connection owner did not release flow"))
			}
		} else {
			f.closeErr = errors.Join(f.closeErr, f.conn.Close())
		}
	})
	return f.closeErr
}

type clientFlowConn struct {
	net.Conn
	onEnd     func(error)
	endOnce   sync.Once
	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
}

func newClientFlowConn(conn net.Conn, onEnd func(error)) *clientFlowConn {
	return &clientFlowConn{Conn: conn, onEnd: onEnd, closed: make(chan struct{})}
}

func (c *clientFlowConn) Read(buf []byte) (int, error) {
	n, err := c.Conn.Read(buf)
	if err != nil {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			c.finish(err)
		}
	}
	return n, err
}

func (c *clientFlowConn) Write(buf []byte) (int, error) {
	n, err := c.Conn.Write(buf)
	if err != nil {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			c.finish(err)
		}
	}
	return n, err
}

func (c *clientFlowConn) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		c.closeErr = c.Conn.Close()
		c.finish(c.closeErr)
		close(c.closed)
	})
	return c.closeErr
}

func (c *clientFlowConn) Closed() <-chan struct{} {
	if c == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return c.closed
}

func (c *clientFlowConn) finish(err error) {
	if c == nil {
		return
	}
	c.endOnce.Do(func() {
		if c.onEnd != nil {
			c.onEnd(err)
		}
	})
}

type singleConnListener struct {
	mu        sync.Mutex
	conn      net.Conn
	accepted  bool
	closed    bool
	closedCh  chan struct{}
	ready     chan struct{}
	readyOnce sync.Once
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{conn: conn, closedCh: make(chan struct{}), ready: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l == nil {
		return nil, net.ErrClosed
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !l.accepted {
		l.accepted = true
		conn := l.conn
		l.mu.Unlock()
		return conn, nil
	}
	l.readyOnce.Do(func() { close(l.ready) })
	closed := l.closedCh
	l.mu.Unlock()
	<-closed
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.closedCh)
	}
	l.mu.Unlock()
	return nil
}

func (l *singleConnListener) Ready() <-chan struct{} {
	if l == nil {
		return nil
	}
	return l.ready
}

func (l *singleConnListener) Registered() bool {
	if l == nil {
		return false
	}
	select {
	case <-l.ready:
		return true
	default:
		return false
	}
}

func (l *singleConnListener) Addr() net.Addr {
	if l == nil || l.conn == nil {
		return nil
	}
	return l.conn.LocalAddr()
}

type serveReadyPacketConn struct {
	net.PacketConn
	ready     chan struct{}
	readyOnce sync.Once
}

func newServeReadyPacketConn(conn net.PacketConn) *serveReadyPacketConn {
	return &serveReadyPacketConn{PacketConn: conn, ready: make(chan struct{})}
}

func (c *serveReadyPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	c.readyOnce.Do(func() { close(c.ready) })
	return c.PacketConn.ReadFrom(buf)
}

func (c *serveReadyPacketConn) Ready() <-chan struct{} {
	if c == nil {
		return nil
	}
	return c.ready
}

type serveReadyListener struct {
	net.Listener
	ready     chan struct{}
	readyOnce sync.Once
}

func newServeReadyListener(listener net.Listener) *serveReadyListener {
	return &serveReadyListener{Listener: listener, ready: make(chan struct{})}
}

func (l *serveReadyListener) Accept() (net.Conn, error) {
	l.readyOnce.Do(func() { close(l.ready) })
	return l.Listener.Accept()
}

func (l *serveReadyListener) Ready() <-chan struct{} {
	if l == nil {
		return nil
	}
	return l.ready
}

type observedPacketConn struct {
	net.PacketConn
	observer func(sipPacketObservation)
}

func (c *observedPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, source, err := c.PacketConn.ReadFrom(buf)
	if err == nil {
		c.observe("INBOUND", source, c.LocalAddr(), buf[:n])
	}
	return n, source, err
}

func (c *observedPacketConn) WriteTo(buf []byte, destination net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(buf, destination)
	if err == nil {
		c.observe("OUTBOUND", c.LocalAddr(), destination, buf[:n])
	}
	return n, err
}

func (c *observedPacketConn) observe(direction string, source, destination net.Addr, payload []byte) {
	observeSIPPacket(c.observer, direction, "UDP", source, destination, payload)
}

type observedConn struct {
	net.Conn
	observer func(sipPacketObservation)
}

func (c *observedConn) Read(buf []byte) (int, error) {
	n, err := c.Conn.Read(buf)
	if n > 0 {
		observeSIPPacket(c.observer, "INBOUND", "TCP", c.RemoteAddr(), c.LocalAddr(), buf[:n])
	}
	return n, err
}

func (c *observedConn) Write(buf []byte) (int, error) {
	n, err := c.Conn.Write(buf)
	if n > 0 {
		observeSIPPacket(c.observer, "OUTBOUND", "TCP", c.LocalAddr(), c.RemoteAddr(), buf[:n])
	}
	return n, err
}

type observedListener struct {
	net.Listener
	observer func(sipPacketObservation)
	onAccept func(net.Conn) net.Conn
}

func (l *observedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	wrapped, err := wrapStableSIPConn(&observedConn{Conn: conn, observer: l.observer})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	conn = wrapped
	if l.onAccept != nil {
		conn = l.onAccept(conn)
		if conn == nil {
			return nil, errors.New("IMS SIP server flow observer rejected connection")
		}
	}
	return conn, nil
}

type serverFlowConn struct {
	net.Conn
	onRead    func(int)
	onEnd     func(error)
	onClosed  func()
	endOnce   sync.Once
	closeOnce sync.Once
	closed    chan struct{}
	closeErr  error
}

func newServerFlowConn(conn net.Conn, onRead func(int), onEnd func(error), onClosed func()) *serverFlowConn {
	return &serverFlowConn{
		Conn: conn, onRead: onRead, onEnd: onEnd, onClosed: onClosed, closed: make(chan struct{}),
	}
}

func (c *serverFlowConn) Read(buf []byte) (int, error) {
	n, err := c.Conn.Read(buf)
	if n > 0 && c.onRead != nil {
		c.onRead(n)
	}
	if err != nil {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			c.finish(err)
		}
	}
	return n, err
}

func (c *serverFlowConn) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		c.closeErr = c.Conn.Close()
		c.finish(c.closeErr)
		close(c.closed)
		if c.onClosed != nil {
			c.onClosed()
		}
	})
	return c.closeErr
}

func (c *serverFlowConn) Shutdown() error {
	if c == nil || c.Conn == nil {
		return nil
	}
	err := c.Conn.Close()
	c.finish(err)
	return err
}

func (c *serverFlowConn) Closed() <-chan struct{} {
	if c == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return c.closed
}

func (c *serverFlowConn) finish(err error) {
	if c == nil {
		return
	}
	c.endOnce.Do(func() {
		if c.onEnd != nil {
			c.onEnd(err)
		}
	})
}

func observeSIPPacket(observer func(sipPacketObservation), direction, network string, source, destination net.Addr, payload []byte) {
	if observer == nil {
		return
	}
	observation := sipPacketObservation{
		Direction: direction,
		Network:   network,
		Payload:   append([]byte(nil), payload...),
		Timestamp: time.Now().UTC(),
	}
	if source != nil {
		observation.Source = source.String()
	}
	if destination != nil {
		observation.Destination = destination.String()
	}
	func() {
		defer func() { _ = recover() }()
		observer(observation)
	}()
}
