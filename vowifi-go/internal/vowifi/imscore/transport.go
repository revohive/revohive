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
	sipTransportReadyTimeout = time.Second
	sipTCPKeepalivePeriod    = 30 * time.Second
)

type SIPNetworkTransportConfig struct {
	UserAgent           string
	LocalHost           string
	LocalPort           int
	RemoteAddr          string
	Timeout             time.Duration
	InnerPacketEndpoint imsnet.PacketEndpoint
	LogSIPPlaintext     bool
	SIPPlaintextLogPath string
	Logger              *zap.Logger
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
	bootstrapConn       net.PacketConn
	timeout             time.Duration
	sipDump             *sipPlaintextLogger

	mu                 sync.RWMutex
	installMu          sync.Mutex
	activeClient       *sipgo.Client
	activeRemoteAddr   string
	activeNetwork      string
	inboundHandlers    map[sip.RequestMethod]SIPInboundHandler
	inboundAddr        string
	started            bool
	serveCancel        context.CancelFunc
	bootstrapServeDone chan struct{}
	protectedConn      net.Conn
	protectedKeepalive *sipFramingConn
	protectedFeedDone  chan struct{}
	protectedServeDone chan struct{}
	installCleanup     func() error
	installed          bool
	closed             bool
	serverFlowHandler  func(bool, error)
	serverFlowReady    bool
	serverFlowID       uint64
	serverFlowAccepted time.Time
	serverFlowLastRead time.Time
	serverFlowLastMsg  time.Time
	serverFlowRemote   string
	logger             *zap.Logger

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
	remoteIP, remotePort, err := parseRequiredSIPAddr(cfg.RemoteAddr)
	if err != nil {
		return nil, err
	}
	if (localIP.To4() == nil) != (remoteIP.To4() == nil) {
		return nil, errors.New("IMS SIP local and remote address families differ")
	}

	var sipDump *sipPlaintextLogger
	if cfg.LogSIPPlaintext {
		sipDump, err = newSIPPlaintextLogger(cfg.SIPPlaintextLogPath)
		if err != nil {
			return nil, err
		}
	}

	networkCfg := imsnet.Config{Endpoint: cfg.InnerPacketEndpoint}
	if localIP.To4() != nil {
		networkCfg.LocalIPv4 = localIP
	} else {
		networkCfg.LocalIPv6 = localIP
	}
	network, err := imsnet.NewNetwork(context.Background(), networkCfg)
	if err != nil {
		_ = closeSIPPlaintextLogger(sipDump)
		return nil, err
	}
	bootstrapConn, err := network.ListenPacket(context.Background(), udpNetworkForIP(localIP), &net.UDPAddr{
		IP: localIP, Port: cfg.LocalPort,
	})
	if err != nil {
		_ = network.Close()
		_ = closeSIPPlaintextLogger(sipDump)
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
		_ = closeSIPPlaintextLogger(sipDump)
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
		_ = closeSIPPlaintextLogger(sipDump)
		return nil, err
	}
	server, err := sipgo.NewServer(ua)
	if err != nil {
		_ = ua.Close()
		_ = bootstrapConn.Close()
		_ = network.Close()
		_ = closeSIPPlaintextLogger(sipDump)
		return nil, err
	}
	remoteAddr := net.JoinHostPort(remoteIP.String(), fmt.Sprint(remotePort))
	logger := cfg.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	t := &SIPNetworkTransport{
		ua:                  ua,
		server:              server,
		network:             network,
		localIP:             append(net.IP(nil), localIP...),
		remoteIP:            append(net.IP(nil), remoteIP...),
		bootstrapRemoteAddr: remoteAddr,
		bootstrapConn:       bootstrapConn,
		activeClient:        bootstrapClient,
		activeRemoteAddr:    remoteAddr,
		activeNetwork:       "udp",
		timeout:             cfg.Timeout,
		sipDump:             sipDump,
		bootstrapServeDone:  make(chan struct{}),
		inboundHandlers:     make(map[sip.RequestMethod]SIPInboundHandler),
		logger:              logger,
	}
	return t, nil
}

func (t *SIPNetworkTransport) Do(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	if t == nil || req == nil {
		return nil, ErrNoSIPTransport
	}
	t.mu.RLock()
	client := t.activeClient
	remoteAddr := t.activeRemoteAddr
	network := t.activeNetwork
	started := t.started
	closed := t.closed
	t.mu.RUnlock()
	if closed || client == nil {
		return nil, net.ErrClosed
	}
	if !started {
		return nil, errors.New("IMS SIP network transport is not started")
	}
	if !strings.EqualFold(req.Transport(), network) {
		return nil, fmt.Errorf("IMS SIP request transport %q does not match active %s path", req.Transport(), network)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if t.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.timeout)
		defer cancel()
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
	go func() {
		defer close(done)
		if err := t.server.ServeUDP(t.bootstrapConn); err != nil && runCtx.Err() == nil {
			errCh <- err
		}
	}()
	go func() {
		<-runCtx.Done()
		_ = t.Close()
	}()
	if err := waitForSIPConnection(ctx, t.ua, "udp", t.bootstrapConn.LocalAddr().String(), errCh); err != nil {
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
	return t.bootstrapRemoteAddr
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
	fail := func(err error, conn net.Conn, feed *singleConnListener, listener net.Listener) (func() error, error) {
		if feed != nil {
			_ = feed.Close()
		}
		if conn != nil {
			_ = conn.Close()
		}
		if listener != nil {
			_ = listener.Close()
		}
		_ = removeTransform()
		return nil, err
	}

	inboundListener, err := t.network.ListenTCPKeepalive(ctx, &net.TCPAddr{IP: t.localIP, Port: policy.FlowS.LocalPort}, sipTCPKeepalivePeriod)
	if err != nil {
		return fail(err, nil, nil, nil)
	}
	var inboundObserver func(sipPacketObservation)
	if t.sipDump != nil {
		inboundObserver = t.sipDump.observe
	}
	inboundListener = &observedListener{Listener: inboundListener, observer: inboundObserver, onAccept: t.observeServerFlow}
	inboundErrCh := make(chan error, 1)
	inboundDone := make(chan struct{})
	go func() {
		defer close(inboundDone)
		defer close(inboundErrCh)
		if err := t.server.ServeTCP(inboundListener); err != nil {
			inboundErrCh <- err
		}
	}()

	protectedConn, err := t.network.DialContextKeepalive(ctx, tcpNetworkForIP(t.localIP),
		&net.TCPAddr{IP: t.localIP, Port: policy.FlowC.LocalPort},
		&net.TCPAddr{IP: t.remoteIP, Port: policy.FlowC.RemotePort},
		sipTCPKeepalivePeriod,
	)
	if err != nil {
		return fail(err, nil, nil, inboundListener)
	}
	if t.sipDump != nil {
		protectedConn = &observedConn{Conn: protectedConn, observer: t.sipDump.observe}
	}
	stableConn, err := wrapStableSIPConn(protectedConn)
	if err != nil {
		return fail(err, protectedConn, nil, inboundListener)
	}
	protectedConn = stableConn
	feed := newSingleConnListener(protectedConn)
	feedErrCh := make(chan error, 1)
	feedDone := make(chan struct{})
	go func() {
		defer close(feedDone)
		defer close(feedErrCh)
		if err := t.server.ServeTCP(feed); err != nil {
			feedErrCh <- err
		}
	}()
	if err := waitForSIPConnection(ctx, t.ua, "tcp", protectedConn.LocalAddr().String(), feedErrCh); err != nil {
		return fail(err, protectedConn, feed, inboundListener)
	}
	select {
	case err, ok := <-inboundErrCh:
		if !ok || err == nil {
			err = errors.New("IMS SIP server TCP listener stopped during installation")
		}
		return fail(err, protectedConn, feed, inboundListener)
	default:
	}
	protectedClient, err := sipgo.NewClient(t.ua,
		sipgo.WithClientHostname(t.localIP.String()),
		sipgo.WithClientPort(policy.FlowC.LocalPort),
		sipgo.WithClientConnectionAddr(protectedConn.LocalAddr().String()),
		sipgo.WithClientNAT(),
	)
	if err != nil {
		return fail(err, protectedConn, feed, inboundListener)
	}

	protectedRemote := net.JoinHostPort(t.remoteIP.String(), fmt.Sprint(policy.FlowC.RemotePort))
	var cleanupOnce sync.Once
	var cleanupErr error
	cleanup := func() error {
		cleanupOnce.Do(func() {
			t.mu.Lock()
			t.activeClient = nil
			t.activeRemoteAddr = ""
			t.activeNetwork = ""
			t.inboundAddr = ""
			t.protectedKeepalive = nil
			t.mu.Unlock()
			_ = feed.Close()
			cleanupErr = errors.Join(cleanupErr, inboundListener.Close())
			cleanupErr = errors.Join(cleanupErr, removeTransform())
		})
		return cleanupErr
	}

	t.mu.Lock()
	if t.closed || t.installed {
		t.mu.Unlock()
		_ = cleanup()
		_ = protectedConn.Close()
		return nil, net.ErrClosed
	}
	t.protectedConn = protectedConn
	t.protectedKeepalive = stableConn
	t.protectedFeedDone = feedDone
	t.protectedServeDone = inboundDone
	t.activeClient = protectedClient
	t.activeRemoteAddr = protectedRemote
	t.activeNetwork = "tcp"
	t.inboundAddr = inboundListener.Addr().String()
	t.installCleanup = cleanup
	t.installed = true
	t.mu.Unlock()
	go t.monitorTCPServe("server_flow_listener", inboundErrCh)
	go t.monitorTCPServe("client_flow_reader", feedErrCh)
	return cleanup, nil
}

// SendCRLFKeepalive sends an RFC 5626 double-CRLF ping on the protected
// client flow and waits for the peer's single-CRLF pong.
func (t *SIPNetworkTransport) SendCRLFKeepalive(ctx context.Context) error {
	if t == nil {
		return ErrNoSIPTransport
	}
	t.mu.RLock()
	conn := t.protectedKeepalive
	closed := t.closed
	installed := t.installed
	t.mu.RUnlock()
	if closed {
		return net.ErrClosed
	}
	if !installed || conn == nil {
		return errors.New("IMS protected SIP client flow unavailable")
	}
	return conn.SendCRLFKeepalive(ctx)
}

func (t *SIPNetworkTransport) NetworkStats() imsnet.BridgeStats {
	if t == nil || t.network == nil {
		return imsnet.BridgeStats{}
	}
	return t.network.Stats()
}

func (t *SIPNetworkTransport) SetServerFlowHandler(handler func(bool, error)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.serverFlowHandler = handler
	ready := t.serverFlowReady
	t.mu.Unlock()
	if ready && handler != nil {
		handler(true, nil)
	}
}

func (t *SIPNetworkTransport) ServerFlowReady() bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.serverFlowReady && !t.closed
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
	t.serverFlowReady = true
	t.serverFlowAccepted = now
	t.serverFlowLastRead = time.Time{}
	t.serverFlowLastMsg = time.Time{}
	t.serverFlowRemote = remote
	handler := t.serverFlowHandler
	t.mu.Unlock()
	t.logger.Info("IMS server TCP flow 已建立",
		zap.Uint64("flow_id", flowID),
		zap.String("local", local),
		zap.String("remote", remote),
		zap.Duration("tcp_keepalive_period", sipTCPKeepalivePeriod),
	)
	if handler != nil {
		handler(true, nil)
	}
	return &serverFlowConn{
		Conn:   conn,
		onRead: func(n int) { t.recordServerFlowRead(flowID, n) },
		onEnd:  func(err error) { t.recordServerFlowEnd(flowID, err) },
	}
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
	t.serverFlowReady = false
	acceptedAt := t.serverFlowAccepted
	lastRead := t.serverFlowLastRead
	lastMessage := t.serverFlowLastMsg
	remote := t.serverFlowRemote
	closed := t.closed
	handler := t.serverFlowHandler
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
	t.logger.Warn("IMS server TCP flow 异常关闭", fields...)
	if handler != nil {
		handler(false, flowErr)
	}
}

func (t *SIPNetworkTransport) monitorTCPServe(role string, errorsCh <-chan error) {
	if t == nil || errorsCh == nil {
		return
	}
	serveErr, ok := <-errorsCh
	if !ok || serveErr == nil {
		return
	}
	t.mu.Lock()
	closed := t.closed
	if role == "server_flow_listener" {
		t.serverFlowReady = false
	}
	handler := t.serverFlowHandler
	t.mu.Unlock()
	fields := []zap.Field{zap.String("role", role), zap.Error(serveErr)}
	if closed {
		t.logger.Info("IMS TCP serve loop 已停止", fields...)
		return
	}
	t.logger.Warn("IMS TCP serve loop 异常退出", fields...)
	if handler != nil {
		handler(false, fmt.Errorf("%s: %w", role, serveErr))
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
		protectedFeedDone := t.protectedFeedDone
		protectedServeDone := t.protectedServeDone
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
		if t.protectedConn != nil {
			t.closeErr = errors.Join(t.closeErr, t.protectedConn.Close())
		}
		if started && bootstrapDone != nil {
			<-bootstrapDone
		}
		if protectedFeedDone != nil {
			<-protectedFeedDone
		}
		if protectedServeDone != nil {
			<-protectedServeDone
		}
		if t.ua != nil {
			t.closeErr = errors.Join(t.closeErr, t.ua.Close())
		}
		if t.network != nil {
			t.closeErr = errors.Join(t.closeErr, t.network.Close())
		}
		t.closeErr = errors.Join(t.closeErr, closeSIPPlaintextLogger(t.sipDump))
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

func waitForSIPConnection(ctx context.Context, ua *sipgo.UserAgent, network, addr string, serveErr <-chan error) error {
	readyCtx, cancel := context.WithTimeout(ctx, sipTransportReadyTimeout)
	defer cancel()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := ua.TransportLayer().GetConnection(network, addr); err == nil {
			return nil
		}
		select {
		case err := <-serveErr:
			if err == nil {
				return fmt.Errorf("IMS SIP %s transport stopped before ready", network)
			}
			return err
		case <-ticker.C:
		case <-readyCtx.Done():
			return fmt.Errorf("IMS SIP %s transport did not become ready: %w", network, readyCtx.Err())
		}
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

type singleConnListener struct {
	conn      net.Conn
	acceptOne sync.Once
	closed    chan struct{}
	closeOnce sync.Once
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{conn: conn, closed: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var conn net.Conn
	l.acceptOne.Do(func() { conn = l.conn })
	if conn != nil {
		return conn, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	if l == nil || l.conn == nil {
		return nil
	}
	return l.conn.LocalAddr()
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
	if l.onAccept != nil {
		conn = l.onAccept(conn)
		if conn == nil {
			return nil, errors.New("IMS SIP server flow observer rejected connection")
		}
	}
	return wrapStableSIPConn(&observedConn{Conn: conn, observer: l.observer})
}

type serverFlowConn struct {
	net.Conn
	onRead  func(int)
	onEnd   func(error)
	endOnce sync.Once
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
	err := c.Conn.Close()
	c.finish(err)
	return err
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
