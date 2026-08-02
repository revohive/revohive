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

	imsnet "github.com/iniwex5/vowifi-go/internal/netstack"
	"go.uber.org/zap"
)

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
	outerBefore := t.outerTransportSnapshot()
	startedAt := time.Now()
	conn, err := t.dialProtectedClientFlow(ctx, localPort, remotePort)
	if err != nil {
		stats := t.NetworkStats()
		fields := []zap.Field{
			zap.String("local", (&net.TCPAddr{IP: t.localIP, Port: localPort}).String()),
			zap.String("remote", (&net.TCPAddr{IP: t.remoteIP, Port: remotePort}).String()),
			zap.Duration("connect_timeout", t.protectedTCPConnectTimeout),
			zap.Duration("elapsed", time.Since(startedAt)),
			zap.Uint64("attempt_outbound_packets", stats.OutboundPackets-statsBefore.OutboundPackets),
			zap.Uint64("attempt_inbound_packets", stats.InboundPackets-statsBefore.InboundPackets),
			zap.Uint64("attempt_outbound_errors", stats.OutboundErrors-statsBefore.OutboundErrors),
			zap.Uint64("attempt_inbound_errors", stats.InboundErrors-statsBefore.InboundErrors),
			zap.Error(err),
		}
		if outerAfter := t.outerTransportSnapshot(); outerAfter != nil {
			fields = append(fields, zap.Any("outer_transport", outerAfter))
			if delta, ok := outerCounterDelta(outerBefore, outerAfter, "sent_esp"); ok {
				fields = append(fields, zap.Uint64("attempt_outer_sent_esp", delta))
			}
			if delta, ok := outerCounterDelta(outerBefore, outerAfter, "received_esp"); ok {
				fields = append(fields, zap.Uint64("attempt_outer_received_esp", delta))
			}
		}
		t.logger.Warn("IMS protected client TCP flow 建立失败", fields...)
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

func (t *SIPNetworkTransport) outerTransportSnapshot() map[string]any {
	if t == nil || t.outerStats == nil {
		return nil
	}
	return t.outerStats.OuterTransportStats()
}

func outerCounterDelta(before, after map[string]any, key string) (uint64, bool) {
	beforeValue, beforeOK := before[key].(uint64)
	afterValue, ok := after[key].(uint64)
	if !beforeOK || !ok || afterValue < beforeValue {
		return 0, false
	}
	return afterValue - beforeValue, true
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
		return fmt.Errorf("%w: IMS SIP IPsec3GPP policy unavailable", ErrNoSIPTransport)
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
		return fmt.Errorf("%w: IMS SIP IPsec3GPP policy unavailable", ErrNoSIPTransport)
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
