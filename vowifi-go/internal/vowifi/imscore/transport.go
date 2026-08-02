package imscore

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/vowifi/ipsec3gpp"
)

type SIPUDPTransportConfig struct {
	UserAgent           string
	LocalHost           string
	LocalPort           int
	RemoteAddr          string
	Timeout             time.Duration
	InnerPacketEndpoint ipsec3gpp.PacketEndpoint
	LogSIPPlaintext     bool
	SIPPlaintextLogPath string
}

type SIPUDPTransport struct {
	ua         *sipgo.UserAgent
	client     *sipgo.Client
	server     *sipgo.Server
	remoteAddr string
	timeout    time.Duration
	localHost  string
	localPort  int
	packetConn *ipsec3gpp.PacketConn
	sipDump    *sipPlaintextLogger

	inboundMu      sync.RWMutex
	inboundHandler SIPInboundMESSAGEHandler
	inboundCancel  context.CancelFunc
	inboundDone    chan struct{}
	inboundAddr    string
}

func NewSIPUDPTransport(cfg SIPUDPTransportConfig) (*SIPUDPTransport, error) {
	localHost := strings.TrimSpace(cfg.LocalHost)
	if localHost == "" {
		localHost = "0.0.0.0"
	}
	uaName := strings.TrimSpace(cfg.UserAgent)
	if uaName == "" {
		uaName = "vowifi-go"
	}
	remoteAddr := normalizeSIPRemoteAddr(cfg.RemoteAddr)
	localPort := cfg.LocalPort
	if cfg.InnerPacketEndpoint != nil && localPort <= 0 {
		localPort = 5060
	}
	var sipDump *sipPlaintextLogger
	var packetObserver ipsec3gpp.PacketObserver
	if cfg.LogSIPPlaintext && cfg.InnerPacketEndpoint != nil {
		var err error
		sipDump, err = newSIPPlaintextLogger(cfg.SIPPlaintextLogPath)
		if err != nil {
			return nil, err
		}
		packetObserver = sipDump.observe
	}
	packetConn, err := newSIPIPSec3GPPPacketConn(cfg.InnerPacketEndpoint, localHost, localPort, remoteAddr, packetObserver)
	if err != nil {
		_ = closeSIPPlaintextLogger(sipDump)
		return nil, err
	}
	ua, err := sipgo.NewUA(
		sipgo.WithUserAgent(uaName),
		sipgo.WithUserAgentHostname(localHost),
	)
	if err != nil {
		_ = closeSIPPlaintextLogger(sipDump)
		return nil, err
	}
	opts := []sipgo.ClientOption{sipgo.WithClientHostname(localHost), sipgo.WithClientNAT()}
	if localPort > 0 {
		opts = append(opts, sipgo.WithClientPort(localPort))
	}
	if packetConn != nil {
		opts = append(opts, sipgo.WithClientConnectionAddr(packetConn.LocalAddr().String()))
	}
	client, err := sipgo.NewClient(ua, opts...)
	if err != nil {
		_ = ua.Close()
		_ = closeSIPPlaintextLogger(sipDump)
		return nil, err
	}
	tx := &SIPUDPTransport{
		ua:         ua,
		client:     client,
		remoteAddr: remoteAddr,
		timeout:    cfg.Timeout,
		localHost:  localHost,
		localPort:  localPort,
		packetConn: packetConn,
		sipDump:    sipDump,
	}
	server, err := sipgo.NewServer(ua)
	if err != nil {
		_ = ua.Close()
		_ = closeSIPPlaintextLogger(sipDump)
		return nil, err
	}
	tx.server = server
	server.OnMessage(tx.handleInboundMESSAGE)
	return tx, nil
}

func (t *SIPUDPTransport) Do(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	if t == nil || t.client == nil {
		return nil, ErrNoSIPTransport
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if t.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.timeout)
		defer cancel()
	}
	if req != nil && t.remoteAddr != "" {
		req.SetDestination(t.remoteAddr)
	}
	if err := t.ensurePacketConnServing(ctx); err != nil {
		return nil, err
	}
	return t.client.Do(ctx, req)
}

func (t *SIPUDPTransport) Close() error {
	if t == nil {
		return nil
	}
	t.inboundMu.Lock()
	cancel := t.inboundCancel
	done := t.inboundDone
	t.inboundCancel = nil
	t.inboundDone = nil
	t.inboundAddr = ""
	t.inboundMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if t.packetConn != nil {
		_ = t.packetConn.Close()
	}
	if done != nil {
		<-done
	}
	if t.server != nil {
		_ = t.server.Close()
	}
	if t.client != nil {
		_ = t.client.Close()
	}
	var closeErr error
	if t.ua != nil {
		closeErr = t.ua.Close()
	}
	if err := closeSIPPlaintextLogger(t.sipDump); closeErr == nil {
		closeErr = err
	}
	return closeErr
}

func (t *SIPUDPTransport) SetInboundMESSAGEHandler(handler SIPInboundMESSAGEHandler) {
	if t == nil {
		return
	}
	t.inboundMu.Lock()
	t.inboundHandler = handler
	t.inboundMu.Unlock()
}

func (t *SIPUDPTransport) StartInbound(ctx context.Context) error {
	if t == nil || t.server == nil {
		return ErrNoSIPTransport
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if t.packetConn != nil {
		return t.ensurePacketConnServing(ctx)
	}
	t.inboundMu.Lock()
	if t.inboundCancel != nil {
		t.inboundMu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	t.inboundCancel = cancel
	t.inboundDone = done
	t.inboundMu.Unlock()

	ready := make(chan string, 1)
	errCh := make(chan error, 1)
	listenCtx := context.WithValue(runCtx, sipgo.ListenReadyCtxKey, sipgo.ListenReadyFuncCtxValue(func(_ string, addr string) {
		ready <- addr
	}))
	go func() {
		defer close(done)
		err := t.server.ListenAndServe(listenCtx, "udp", t.listenAddr())
		if runCtx.Err() == nil {
			errCh <- err
		}
	}()

	select {
	case addr := <-ready:
		t.inboundMu.Lock()
		t.inboundAddr = addr
		t.inboundMu.Unlock()
		return nil
	case err := <-errCh:
		cancel()
		t.inboundMu.Lock()
		if t.inboundDone == done {
			t.inboundCancel = nil
			t.inboundDone = nil
			t.inboundAddr = ""
		}
		t.inboundMu.Unlock()
		if err == nil {
			return errors.New("IMS SIP inbound listener stopped before ready")
		}
		return err
	case <-ctx.Done():
		cancel()
		t.inboundMu.Lock()
		if t.inboundDone == done {
			t.inboundCancel = nil
			t.inboundDone = nil
			t.inboundAddr = ""
		}
		t.inboundMu.Unlock()
		return ctx.Err()
	}
}

func (t *SIPUDPTransport) InboundAddr() string {
	if t == nil {
		return ""
	}
	t.inboundMu.RLock()
	defer t.inboundMu.RUnlock()
	return t.inboundAddr
}

func (t *SIPUDPTransport) RemoteAddr() string {
	if t == nil {
		return ""
	}
	return t.remoteAddr
}

func (t *SIPUDPTransport) SetIPSec3GPPPolicy(policy ipsec3gpp.Policy) error {
	if t == nil || t.packetConn == nil {
		return nil
	}
	transport, err := ipsec3gpp.NewTransport(policy)
	if err != nil {
		return err
	}
	t.packetConn.SetTransport(transport)
	return nil
}

func (t *SIPUDPTransport) IPSec3GPPTransportStats() ipsec3gpp.TransportStats {
	if t == nil || t.packetConn == nil || t.packetConn.Transport() == nil {
		return ipsec3gpp.TransportStats{}
	}
	return t.packetConn.Transport().Stats()
}

func (t *SIPUDPTransport) listenAddr() string {
	host := listenHost(t.localHost)
	if host == "" {
		host = "0.0.0.0"
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(t.localPort))
}

func (t *SIPUDPTransport) ensurePacketConnServing(ctx context.Context) error {
	if t == nil || t.packetConn == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	t.inboundMu.Lock()
	if t.inboundCancel != nil {
		t.inboundMu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	addr := t.packetConn.LocalAddr().String()
	t.inboundCancel = cancel
	t.inboundDone = done
	t.inboundAddr = addr
	t.inboundMu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		<-runCtx.Done()
		_ = t.packetConn.Close()
	}()
	go func() {
		defer close(done)
		err := t.server.ServeUDP(t.packetConn)
		if runCtx.Err() == nil {
			errCh <- err
		}
	}()

	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(time.Second)
	defer timeout.Stop()
	for {
		if _, err := t.ua.TransportLayer().GetConnection("udp", addr); err == nil {
			return nil
		}
		select {
		case err := <-errCh:
			cancel()
			t.clearInboundRun(done)
			if err == nil {
				return errors.New("IMS SIP protected UDP listener stopped before ready")
			}
			return err
		case <-ticker.C:
		case <-timeout.C:
			cancel()
			t.clearInboundRun(done)
			return errors.New("IMS SIP protected UDP listener did not become ready")
		case <-ctx.Done():
			cancel()
			t.clearInboundRun(done)
			return ctx.Err()
		}
	}
}

func (t *SIPUDPTransport) clearInboundRun(done chan struct{}) {
	t.inboundMu.Lock()
	if t.inboundDone == done {
		t.inboundCancel = nil
		t.inboundDone = nil
		t.inboundAddr = ""
	}
	t.inboundMu.Unlock()
}

func listenHost(localHost string) string {
	host := strings.Trim(strings.TrimSpace(localHost), "[]")
	if host == "" {
		return "0.0.0.0"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if strings.EqualFold(host, "localhost") {
			return host
		}
		return "0.0.0.0"
	}
	if ip.IsUnspecified() || ip.IsLoopback() {
		return host
	}
	if ip.To4() != nil {
		return "0.0.0.0"
	}
	return "::"
}

func (t *SIPUDPTransport) handleInboundMESSAGE(req *sip.Request, tx sip.ServerTransaction) {
	ctx := context.Background()
	if tx != nil {
		ctx = sip.ServerTransactionContext(tx)
	}
	handler := t.currentInboundMESSAGEHandler()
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
	if t.server != nil {
		_ = t.server.WriteResponse(res)
	}
}

func (t *SIPUDPTransport) currentInboundMESSAGEHandler() SIPInboundMESSAGEHandler {
	if t == nil {
		return nil
	}
	t.inboundMu.RLock()
	defer t.inboundMu.RUnlock()
	return t.inboundHandler
}

func normalizeSIPRemoteAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(raw)
	if err == nil && strings.TrimSpace(host) != "" && strings.TrimSpace(port) != "" {
		return net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	host = strings.Trim(raw, "[]")
	if host == "" {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(5060))
}

func newSIPIPSec3GPPPacketConn(endpoint ipsec3gpp.PacketEndpoint, localHost string, localPort int, remoteAddr string, observer ipsec3gpp.PacketObserver) (*ipsec3gpp.PacketConn, error) {
	if endpoint == nil {
		return nil, nil
	}
	localIP := net.ParseIP(strings.Trim(strings.TrimSpace(localHost), "[]"))
	if localIP == nil || localIP.IsUnspecified() {
		return nil, errors.New("ipsec3gpp: SIP protected UDP local IP unavailable")
	}
	remoteIP, remotePort, err := parseSIPUDPAddr(remoteAddr)
	if err != nil {
		return nil, err
	}
	return ipsec3gpp.NewPacketConn(ipsec3gpp.PacketConnConfig{
		Endpoint:   endpoint,
		LocalIP:    localIP,
		LocalPort:  localPort,
		RemoteIP:   remoteIP,
		RemotePort: remotePort,
		Observer:   observer,
	})
}

func parseSIPUDPAddr(raw string) (net.IP, int, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return nil, 0, err
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || ip.IsUnspecified() {
		return nil, 0, errors.New("ipsec3gpp: SIP protected UDP remote IP unavailable")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 {
		return nil, 0, errors.New("ipsec3gpp: SIP protected UDP remote port unavailable")
	}
	return ip, p, nil
}
